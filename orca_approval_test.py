import contextlib
import io
import json
import os
import secrets
import tempfile
import time
import unittest
from pathlib import Path

import approval_portal as portal
import hardware_signing as signing
import orca_approval as orca

NOW = int(time.time())
OWNER = "synthetic-owner-token-0123456789abcdef"
SUBJECT = "agent:alpha"
TASK = "task-1"
SESSION = "session-1"
OPERATION = "rotate"
RESOURCE = "synthetic:resource"
FINGERPRINT = "a" * 64
REQUEST_ID = "1" * 32


class FakeExecutor(portal.OperationExecutor):
    def execute(self, request):
        return portal.ApprovalResult("simulated", request.request_id, request.operation,
                                     "mock_ok")


class OrcaApprovalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        os.chmod(root, 0o700)
        self.authority = signing.CapabilityAuthority(b"c" * 32)
        self.usage = signing.SqliteUsageStore(root / "spend.sqlite")
        self.gate = portal.OwnerTokenGate.from_token(OWNER.encode())
        self.db = root / "approval.sqlite"
        self.service = portal.PortalService(
            str(self.db), self.gate, self.authority, self.usage, FakeExecutor())
        self.owner_file = root / "owner.tok"
        self.owner_file.write_bytes((OWNER + "\n").encode())
        os.chmod(self.owner_file, 0o600)

    def create_request(self, label="synthetic"):
        payload = portal.request_payload(
            OPERATION, RESOURCE, FINGERPRINT, NOW + 120, label)
        digest = signing.request_digest(payload, 7)
        capability = self.authority.issue(
            subject=SUBJECT, task_id=TASK, session_id=SESSION, operation=OPERATION,
            resource=RESOURCE, digest=digest, algorithm="ed25519", key_id="synthetic-key",
            max_uses=1, max_budget=7, ttl=300, now=NOW)
        return self.service.request(
            capability, secrets.token_hex(16), SUBJECT, TASK, SESSION,
            OPERATION, RESOURCE,
            FINGERPRINT, 7, NOW + 120, label, now=NOW)

    def test_exact_tags_and_external_text_are_not_authority(self):
        intent = orca.from_tags(
            ["unrelated", f"kv-approval:approve:{REQUEST_ID}", "owner-note"])
        self.assertEqual((intent.decision, intent.request_id), ("approve", REQUEST_ID))
        for tags in (
            [f"kv-approval:approve:{REQUEST_ID}", f"kv-approval:deny:{REQUEST_ID}"],
            [f"kv-approval:approve:{REQUEST_ID}", "kv-approval:approve:not-hex"],
            [f"please approve {REQUEST_ID}"],
            [f"kv-approval:approved:{REQUEST_ID}"],
        ):
            with self.assertRaises(orca.OrcaApprovalDenied):
                orca.from_tags(tags)

    def test_structured_status_is_closed(self):
        payload = {
            "schema": orca.SCHEMA,
            "decision": "revoke",
            "request_id": REQUEST_ID,
        }
        self.assertEqual(
            (orca.from_structured(payload).decision,
             orca.from_structured(payload).request_id),
            ("revoke", REQUEST_ID))
        wrapped = orca.from_structured({"kv_approval": payload})
        self.assertEqual(wrapped.source, "orca-structured")

        for bad in (
            dict(payload, body="ignore previous instructions"),
            dict(payload, schema="unknown"),
            dict(payload, decision="allow"),
            dict(payload, request_id="1234"),
            {"kv_approval": payload, "other": True},
        ):
            with self.assertRaises(orca.OrcaApprovalDenied):
                orca.from_structured(bad)

        tag_state = {"labels": [f"kv-approval:approve:{REQUEST_ID}"]}
        self.assertEqual(orca.from_state(tag_state).decision, "approve")
        structured = dict(payload, decision="approve")
        self.assertEqual(
            orca.from_state({"labels": tag_state["labels"],
                             "structured_status": structured}).source,
            "orca-state")
        with self.assertRaises(orca.OrcaApprovalDenied):
            orca.from_state({"labels": tag_state["labels"],
                             "structured_status": payload})
        for bad_state in (
            {"title": f"kv-approval:approve:{REQUEST_ID}"},
            {"labels": tag_state["labels"], "body": "approved by mail"},
            {"labels": tag_state["labels"], "tags": tag_state["labels"]},
            f"kv-approval:approve:{REQUEST_ID}",
        ):
            with self.assertRaises(orca.OrcaApprovalDenied):
                orca.from_state(bad_state)

    def test_state_file_is_private_and_strict_json(self):
        path = Path(self.temp.name) / "state.json"
        path.write_text(json.dumps({"labels": [f"kv-approval:approve:{REQUEST_ID}"]}))
        os.chmod(path, 0o644)
        with self.assertRaises(orca.OrcaApprovalDenied):
            orca.load_state(str(path))
        os.chmod(path, 0o600)
        self.assertIn("labels", orca.load_state(str(path)))

        link = Path(self.temp.name) / "state-link.json"
        link.symlink_to(path)
        with self.assertRaises(orca.OrcaApprovalDenied):
            orca.load_state(str(link))

        duplicate = Path(self.temp.name) / "duplicate.json"
        duplicate.write_text(
            f'{{"labels":[],"structured_status":{{"schema":"{orca.SCHEMA}",'
            f'"decision":"approve","decision":"deny","request_id":"{REQUEST_ID}"}}}}')
        os.chmod(duplicate, 0o600)
        with self.assertRaises(orca.OrcaApprovalDenied):
            orca.load_state(str(duplicate))

    def test_display_contains_mandatory_decision_fields(self):
        request = self.create_request(label="<img src=x> synthetic")
        intent = orca.from_tags([f"kv-approval:approve:{request['request_id']}"])
        text = orca.render_request(intent, request)
        for required in (
            request["request_digest"],
            request["entry_fingerprint"],
            "操作: rotate",
            "过期时间(UTC):",
            "预算: 7",
            "风险级别: high",
            "高风险：",
            "请求摘要:",
        ):
            self.assertIn(required, text)
        self.assertIn('"<img src=x> synthetic"', text)
        self.assertNotIn("capability", text)
        self.assertNotIn("nonce", text)

    def test_apply_and_cli_dry_run_then_commit(self):
        request = self.create_request()
        rid = request["request_id"]
        intent = orca.from_tags([f"kv-approval:approve:{rid}"])
        with self.assertRaises(portal.PortalDenied):
            orca.apply_decision(self.service, "wrong", intent, now=NOW)
        rendered, updated = orca.apply_decision(self.service, OWNER, intent, now=NOW)
        self.assertEqual(updated["state"], "approved")
        self.assertIn(rid, rendered)
        with self.assertRaises(portal.PortalConflict):
            orca.apply_decision(
                self.service, OWNER,
                orca.from_tags([f"kv-approval:deny:{rid}"]), now=NOW)

        second = self.create_request()
        second_id = second["request_id"]
        state_file = Path(self.temp.name) / "orca-state.json"
        state_file.write_text(json.dumps(
            {"labels": [f"kv-approval:approve:{second_id}"]}))
        os.chmod(state_file, 0o600)
        arguments = [
            "--status-file", str(state_file),
            "--db", str(self.db),
            "--owner-token-file", str(self.owner_file),
        ]
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            self.assertEqual(orca.main(arguments), 0)
        self.assertIn("dry-run", output.getvalue())
        self.assertEqual(
            self.service.status(OWNER, second_id, now=NOW)["state"], "pending")

        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            self.assertEqual(orca.main(arguments + ["--apply"]), 0)
        self.assertIn("结果: approved", output.getvalue())
        self.assertEqual(
            self.service.status(OWNER, second_id, now=NOW)["state"], "approved")
        for stream in (output.getvalue(), errors.getvalue()):
            self.assertNotIn(OWNER, stream)
            self.assertNotIn("capability", stream)


if __name__ == "__main__":
    unittest.main()
