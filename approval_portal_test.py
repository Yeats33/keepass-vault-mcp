import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

import approval_portal as portal
import hardware_signing as signing

NOW = int(time.time())
OWNER = "synthetic-owner-token-0123456789abcdef"
SUBJECT = "agent:alpha"
TASK = "task-1"
SESSION = "session-1"
RESOURCE = "synthetic:resource"
FINGERPRINT = "a" * 64
NONCE = "b" * 32
ALGORITHM = "ed25519"
KEY = "synthetic-key"


class FakeExecutor(portal.OperationExecutor):
    def __init__(self):
        self.calls = []
        self.fail = False

    def execute(self, request):
        self.calls.append(request)
        if self.fail:
            raise RuntimeError("synthetic failure")
        return portal.ApprovalResult("simulated", request.request_id, request.operation,
                                     "mock_ok")


class ApprovalPortalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.db = root / "approval.sqlite"
        self.authority = signing.CapabilityAuthority(b"c" * 32)
        self.usage = signing.SqliteUsageStore(root / "spend.sqlite")
        self.gate = portal.OwnerTokenGate.from_token(OWNER.encode())
        self.executor = FakeExecutor()
        self.portal = portal.PortalService(
            str(self.db), self.gate, self.authority, self.usage, self.executor)

    def payload(self, operation="rotate", resource=RESOURCE, fingerprint=FINGERPRINT,
                expires_at=NOW + 120, label="synthetic label"):
        return portal.request_payload(operation, resource, fingerprint, expires_at, label)

    def capability(self, *, budget=7, operation="rotate", resource=RESOURCE,
                   expires_at=NOW + 120, label="synthetic label",
                   subject=SUBJECT, task=TASK, session=SESSION,
                   max_uses=1, max_budget=None, ttl=300, now=NOW, digest=None):
        if digest is None:
            digest = signing.request_digest(
                self.payload(operation, resource, FINGERPRINT, expires_at, label), budget)
        return self.authority.issue(
            subject=subject, task_id=task, session_id=session,
            operation=operation, resource=resource, digest=digest,
            algorithm=ALGORITHM, key_id=KEY, max_uses=max_uses,
            max_budget=budget if max_budget is None else max_budget,
            ttl=ttl, now=now)

    def create(self, *, nonce=NONCE, budget=7, operation="rotate", resource=RESOURCE,
               expires_at=NOW + 120, label="synthetic label", subject=SUBJECT,
               task=TASK, session=SESSION, max_uses=1, max_budget=None,
               token=None, now=NOW):
        token = token or self.capability(
            budget=budget, operation=operation, resource=resource,
            expires_at=expires_at, label=label, subject=subject, task=task,
            session=session, max_uses=max_uses, max_budget=max_budget, now=now)
        return self.portal.request(
            token, nonce, subject, task, session, operation, resource,
            FINGERPRINT, budget, expires_at, label, now=now)

    def test_capability_is_bound_and_consumed_once(self):
        used_token = self.capability()
        request = self.create(token=used_token)
        self.assertEqual(request["state"], "pending")
        self.assertEqual(request["risk"], "high")
        self.assertNotIn("capability", request)
        self.assertNotIn("nonce", request)

        with self.assertRaises(signing.SigningDenied):
            self.create(nonce="d" * 32, token=used_token)

        token = self.capability()
        with self.assertRaises(portal.PortalDenied):
            self.portal.request(
                token, "e" * 32, SUBJECT, TASK, SESSION, "rotate", RESOURCE,
                FINGERPRINT, 8, NOW + 120, "synthetic label", now=NOW)
        self.assertEqual(self.portal.request(
            token, "e" * 32, SUBJECT, TASK, SESSION, "rotate", RESOURCE,
            FINGERPRINT, 7, NOW + 120, "synthetic label", now=NOW)["budget"], 7)

        with self.assertRaises(portal.PortalDenied):
            self.create(nonce="1" * 32, budget=7,
                        token=self.capability(budget=7, max_budget=6))

        with self.assertRaises(portal.PortalDenied):
            self.create(token=self.capability(max_uses=2))

    def test_owner_gate_state_machine_and_execution(self):
        request = self.create()
        rid = request["request_id"]
        for token in (None, "", "wrong"):
            with self.assertRaises(portal.PortalDenied):
                self.portal.list(token)
            with self.assertRaises(portal.PortalDenied):
                self.portal.decide(token, rid, "approve", now=NOW)
        with self.assertRaises(portal.PortalConflict):
            self.portal.execute(OWNER, rid, now=NOW)

        approved = self.portal.decide(OWNER, rid, "approve", now=NOW)
        self.assertEqual(approved["state"], "approved")
        with self.assertRaises(portal.PortalConflict):
            self.portal.decide(OWNER, rid, "approve", now=NOW)
        result = self.portal.execute(OWNER, rid, now=NOW)
        self.assertEqual(result["status"], "executed")
        self.assertEqual(result["request"]["state"], "executed")
        self.assertEqual(len(self.executor.calls), 1)
        safe = self.executor.calls[0]
        self.assertEqual(safe.request_id, rid)
        self.assertEqual(safe.operation, "rotate")
        self.assertNotIn("password", safe.__dataclass_fields__)
        with self.assertRaises(portal.PortalConflict):
            self.portal.execute(OWNER, rid, now=NOW)

        denied_request = self.create(nonce="3" * 32)
        denied_id = denied_request["request_id"]
        self.assertEqual(
            self.portal.decide(OWNER, denied_id, "deny", now=NOW)["state"], "denied")
        with self.assertRaises(portal.PortalConflict):
            self.portal.decide(OWNER, denied_id, "approve", now=NOW)

        revoke_request = self.create(nonce="4" * 32)
        revoke_id = revoke_request["request_id"]
        self.portal.decide(OWNER, revoke_id, "approve", now=NOW)
        self.assertEqual(
            self.portal.decide(OWNER, revoke_id, "revoke", now=NOW)["state"], "revoked")
        with self.assertRaises(portal.PortalConflict):
            self.portal.execute(OWNER, revoke_id, now=NOW)

        expiring = self.create(nonce="5" * 32, expires_at=NOW + 10)
        expired_id = expiring["request_id"]
        with self.assertRaises(portal.PortalConflict):
            self.portal.decide(OWNER, expired_id, "approve", now=NOW + 11)
        self.assertEqual(
            self.portal.status(OWNER, expired_id, now=NOW + 11)["state"], "expired")

        failed = self.create(nonce="6" * 32)
        failed_id = failed["request_id"]
        self.portal.decide(OWNER, failed_id, "approve", now=NOW)
        self.executor.fail = True
        with self.assertRaises(portal.PortalDenied):
            self.portal.execute(OWNER, failed_id, now=NOW)
        self.assertEqual(
            self.portal.status(OWNER, failed_id, now=NOW)["state"], "failed")
        self.executor.fail = False
        with self.assertRaises(portal.PortalConflict):
            self.portal.execute(OWNER, failed_id, now=NOW)

    def test_metadata_audit_and_secret_absence(self):
        request = self.create(label="  <b>synthetic</b>\n label  ")
        rid = request["request_id"]
        self.assertEqual(request["label"], "<b>synthetic</b> label")
        updated = self.portal.update_metadata(
            OWNER, FINGERPRINT, "<script>alert(1)</script>", ["zeta", "alpha", "alpha"],
            now=NOW)
        self.assertEqual(updated["label"], "<script>alert(1)</script>")
        self.assertEqual(updated["tags"], ["alpha", "zeta"])
        with self.assertRaises(portal.PortalDenied):
            self.portal.update_metadata(OWNER, FINGERPRINT, "bad\x01control", [], now=NOW)
        with self.assertRaises(portal.PortalDenied):
            self.portal.update_metadata(OWNER, FINGERPRINT, "ok", ["bad tag"], now=NOW)
        with self.assertRaises(portal.PortalDenied):
            self.portal.update_metadata("wrong", FINGERPRINT, "ok", [], now=NOW)

        self.portal.decide(OWNER, rid, "approve", now=NOW)
        self.portal.execute(OWNER, rid, now=NOW)
        events = [entry["event"] for entry in self.portal.audit(OWNER)]
        self.assertEqual(events, ["requested", "metadata_updated", "approved",
                                  "execute_reserved", "executed"])
        for entry in self.portal.audit(OWNER):
            self.assertEqual(set(entry),
                             {"ts", "request_id", "event", "operation", "entry_fingerprint"})
        raw_db = self.db.read_bytes()
        for absent in (OWNER.encode(), b"synthetic-owner-token", b"capability"):
            self.assertNotIn(absent, raw_db)
        self.assertNotIn("nonce", self.portal.status(OWNER, rid, now=NOW))

    def test_owner_token_file_permissions_and_symlink(self):
        root = Path(tempfile.mkdtemp(dir=self.temp.name))
        path = root / "owner.tok"
        path.write_bytes((OWNER + "\n").encode())
        os.chmod(path, 0o600)
        self.assertTrue(portal.OwnerTokenGate.from_file(path).verify(OWNER))
        self.assertEqual(portal.read_owner_token(path), OWNER)
        os.chmod(path, 0o644)
        with self.assertRaises(portal.PortalDenied):
            portal.OwnerTokenGate.from_file(path)
        os.chmod(path, 0o600)
        link = root / "owner-link"
        link.symlink_to(path)
        with self.assertRaises(portal.PortalDenied):
            portal.read_owner_token(link)

    def test_loopback_http_portal_contract(self):
        server = portal.PortalHTTPServer(("127.0.0.1", 0), self.portal)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        port = server.server_address[1]

        def call(method, path, body=None, headers=None):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                payload = None if body is None else (
                    body if isinstance(body, bytes) else json.dumps(body).encode())
                connection.request(method, path, body=payload, headers=headers or {})
                response = connection.getresponse()
                raw = response.read()
                return response.status, json.loads(raw) if raw else None, raw
            finally:
                connection.close()

        payload = self.payload()
        token = self.capability()
        create_body = {
            "capability": token, "nonce": NONCE, "subject": SUBJECT, "task_id": TASK,
            "session_id": SESSION, "operation": "rotate", "resource": RESOURCE,
            "entry_fingerprint": FINGERPRINT, "budget": 7, "expires_at": NOW + 120,
            "label": payload["label"],
        }
        status, created, raw = call(
            "POST", "/api/requests", create_body, {"Content-Type": "application/json"})
        self.assertEqual(status, 201)
        rid = created["request_id"]
        self.assertEqual(created["state"], "pending")
        self.assertNotIn(token.encode(), raw)
        self.assertNotIn(NONCE.encode(), raw)

        status, _, _ = call("GET", "/api/requests")
        self.assertEqual(status, 403)
        status, listed, raw = call(
            "GET", "/api/requests", headers={"X-KV-Owner-Confirmation": OWNER})
        self.assertEqual(status, 200)
        self.assertEqual(listed["requests"][0]["request_id"], rid)
        self.assertNotIn(OWNER.encode(), raw)

        status, single, _ = call(
            "GET", f"/api/requests/{rid}",
            headers={"X-KV-Owner-Confirmation": OWNER})
        self.assertEqual(status, 200)
        self.assertEqual(single["state"], "pending")

        status, _, _ = call(
            "POST", f"/api/requests/{rid}/decision", {"decision": "approve"},
            {"Content-Type": "application/json", "X-KV-Owner-Confirmation": "wrong"})
        self.assertEqual(status, 403)
        status, decided, _ = call(
            "POST", f"/api/requests/{rid}/decision", {"decision": "approve"},
            {"Content-Type": "application/json", "X-KV-Owner-Confirmation": OWNER})
        self.assertEqual(status, 200)
        self.assertEqual(decided["state"], "approved")

        status, executed, raw = call(
            "POST", f"/api/requests/{rid}/execute", headers={
                "X-KV-Owner-Confirmation": OWNER})
        self.assertEqual(status, 200)
        self.assertEqual(executed["request"]["state"], "executed")
        self.assertNotIn(OWNER.encode(), raw)
        status, _, _ = call(
            "POST", f"/api/requests/{rid}/execute", headers={
                "X-KV-Owner-Confirmation": OWNER})
        self.assertEqual(status, 409)

        status, updated, _ = call(
            "PUT", f"/api/metadata/{FINGERPRINT}", {"label": "synthetic", "tags": ["one"]},
            {"Content-Type": "application/json", "X-KV-Owner-Confirmation": OWNER})
        self.assertEqual(status, 200)
        self.assertEqual(updated["tags"], ["one"])
        status, metadata, _ = call(
            "GET", "/api/metadata", headers={"X-KV-Owner-Confirmation": OWNER})
        self.assertEqual(status, 200)
        self.assertEqual(metadata["metadata"][0]["entry_fingerprint"], FINGERPRINT)
        status, audit, _ = call(
            "GET", "/api/audit", headers={"X-KV-Owner-Confirmation": OWNER})
        self.assertEqual(status, 200)
        self.assertEqual(len(audit["audit"]), 5)

        status, _, _ = call("GET", "/api/unknown")
        self.assertEqual(status, 404)
        status, _, _ = call(
            "GET", "/api/requests?x=1", headers={"X-KV-Owner-Confirmation": OWNER})
        self.assertEqual(status, 403)
        status, _, _ = call(
            "POST", "/api/requests",
            b'{"capability":"x","capability":"y"}',
            {"Content-Type": "application/json"})
        self.assertEqual(status, 403)

        secret = "synthetic-password-SHOULD-NOT-LEAK"
        malicious = dict(create_body)
        malicious["password"] = secret
        malicious["nonce"] = "f" * 32
        status, _, raw = call(
            "POST", "/api/requests", malicious, {"Content-Type": "application/json"})
        self.assertEqual(status, 403)
        self.assertNotIn(secret.encode(), raw)
        self.assertNotIn(secret.encode(), self.db.read_bytes())

        status, _, _ = call(
            "POST", "/api/requests",
            b"x" * (portal.MAX_BODY + 1),
            {"Content-Type": "application/json"})
        self.assertEqual(status, 413)


if __name__ == "__main__":
    unittest.main()
