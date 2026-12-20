import base64
import hashlib
import os
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import hardware_signing as signing
import vault
import vault_storage as storage

VLT = "1" * 32
GROUP = "2" * 32
ENTRY = "3" * 32
OTHER = "4" * 32
BOOT = "boot-a"
NOW = 1_900_000_000
KEY = "hardware:wallet:test"
ALGORITHM = "secp256k1-sha256"


class VaultGrantScopeTests(unittest.TestCase):
    def policy(self, **overrides):
        grant = {
            "uid": 1001,
            "group": GROUP,
            "vault": VLT,
            "boot": BOOT,
            "until": NOW + 30,
            "operation": "rotate",
            "entry": ENTRY,
        }
        grant.update(overrides)
        return {"vault": VLT, "agents": {"1001": {"user": "agent", "group": GROUP,
                                                   "role": "read"}}, "grant": grant}

    def test_exact_grant_scope_is_required(self):
        policy = self.policy()
        binding = policy["agents"]["1001"]
        permit = vault.active_grant(1001, policy, binding, BOOT, NOW)
        self.assertEqual(permit["operation"], "rotate")
        self.assertEqual(permit["entry"], ENTRY)
        for overrides in (
            {"operation": None},
            {"operation": "export"},
            {"entry": ""},
            {"entry": "g" * 32},
            {"uid": 1002},
            {"group": OTHER},
            {"vault": OTHER},
            {"boot": "boot-b"},
            {"until": NOW},
            {"until": NOW + 901},
        ):
            self.assertIsNone(vault.active_grant(1001, self.policy(**overrides), binding,
                                                 BOOT, NOW))
        with self.assertRaises(ValueError):
            vault.require_grant_target(permit, "delete", ENTRY)
        with self.assertRaises(ValueError):
            vault.require_grant_target(permit, "rotate", OTHER)
        vault.require_grant_target(permit, "rotate", ENTRY)

    def test_authorize_exposes_only_the_confirmed_operation(self):
        policy = self.policy()
        permit = {"operation": "rotate", "entry": ENTRY, "remaining": 30}
        account = mock.Mock(pw_name="agent")
        with mock.patch.object(vault, "load_policy", return_value=policy), \
                mock.patch.object(vault.pwd, "getpwuid", return_value=account), \
                mock.patch.object(vault, "active_grant", return_value=permit):
            current, binding, allowed = vault.authorize(1001)
        self.assertEqual(current, policy)
        self.assertEqual(binding["role"], "read")
        self.assertEqual(allowed, ("inspect", "rotate"))
        for operation in vault.MANAGE:
            if operation != "rotate":
                self.assertNotIn(operation, allowed)

    def test_broad_or_legacy_grant_grants_no_management(self):
        binding = self.policy()["agents"]["1001"]
        legacy = {"uid": 1001, "group": GROUP, "vault": VLT, "boot": BOOT, "until": NOW + 30}
        self.assertIsNone(vault.active_grant(1001, {"vault": VLT, "grant": legacy},
                                             binding, BOOT, NOW))


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        os.chmod(self.root, 0o700)

    def tearDown(self):
        self.temp.cleanup()

    def test_local_is_default_and_private_atomic(self):
        path = self.root / "vault.kdbx"
        backend = storage.backend_from_config(None, default_local_path=path)
        self.assertIsInstance(backend, storage.LocalFileBackend)
        blob = b"synthetic-encrypted-kdbx"
        snapshot = backend.commit(blob)
        self.assertEqual(snapshot.digest, hashlib.sha256(blob).hexdigest())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(backend.load(snapshot.digest).blob, blob)
        readonly = storage.backend_from_config(
            {"kind": "local", "path": str(path), "read_only": True, "sync": "none"})
        with self.assertRaises(storage.StorageDenied):
            readonly.commit(b"replacement")
        self.assertEqual(path.read_bytes(), blob)

    def test_webdav_schema_rejects_unsafe_or_overbroad_configuration(self):
        base = {"kind": "webdav", "url": "https://vault.invalid/vault.kdbx",
                "digest": "a" * 64, "cache_path": str(self.root / "cache.kdbx")}
        backend = storage.backend_from_config(dict(base, credential_ref="owner-drive"))
        self.assertTrue(backend.config.read_only)
        for change in (
            {"url": "http://vault.invalid/vault.kdbx"},
            {"url": "https://user:password@vault.invalid/vault.kdbx"},
            {"read_only": False},
            {"sync": "push"},
            {"max_bytes": storage.MAX_KDBX_BYTES + 1},
            {"password": "inline-secret"},
        ):
            with self.assertRaises(storage.StorageDenied):
                storage.backend_from_config(dict(base, **change))
        with self.assertRaises(storage.StorageDenied):
            backend.commit(b"not-allowed")
        self.assertFalse((self.root / "cache.kdbx").exists())

    def test_mock_webdav_pull_checks_digest_and_private_cache(self):
        blob = b"synthetic-webdav-kdbx"
        digest = hashlib.sha256(blob).hexdigest()
        credential = "Basic " + base64.b64encode(b"local:only").decode()

        class Credentials(storage.CredentialSource):
            def authorization(self, reference):
                self.reference = reference
                return credential

        class Transport:
            def __init__(self):
                self.calls = []

            def get(self, url, headers, max_bytes, timeout):
                self.calls.append((url, sorted(headers), max_bytes, timeout))
                return blob

        config = {"kind": "webdav", "url": "https://vault.invalid/vault.kdbx",
                  "digest": digest, "cache_path": str(self.root / "cache.kdbx"),
                  "credential_ref": "owner-drive", "read_only": True, "sync": "pull",
                  "max_bytes": 1024, "timeout": 5}
        transport = Transport()
        backend = storage.backend_from_config(config, transport=transport, credentials=Credentials())
        snapshot = backend.load()
        self.assertEqual(snapshot.blob, blob)
        self.assertEqual(snapshot.source, "webdav")
        self.assertEqual(len(transport.calls), 1)
        self.assertNotIn("Authorization", repr(snapshot))
        self.assertEqual((self.root / "cache.kdbx").stat().st_mode & 0o777, 0o600)
        cached = storage.backend_from_config(
            dict(config, sync="cache"), transport=object())
        self.assertEqual(cached.load().blob, blob)

        bad = storage.backend_from_config(dict(config, digest="f" * 64),
                                          transport=Transport(), credentials=Credentials())
        with self.assertRaises(storage.StorageDenied):
            bad.load()
        self.assertEqual((self.root / "cache.kdbx").read_bytes(), blob)

    def test_mock_webdav_rejects_oversize_before_replacement(self):
        blob = b"x" * 33

        class Transport:
            def get(self, url, headers, max_bytes, timeout):
                return blob

        config = {"kind": "webdav", "url": "https://vault.invalid/vault.kdbx",
                  "digest": hashlib.sha256(blob).hexdigest(),
                  "cache_path": str(self.root / "cache.kdbx"), "read_only": True,
                  "sync": "pull", "max_bytes": 32, "timeout": 5}
        backend = storage.backend_from_config(config, transport=Transport())
        with self.assertRaises(storage.StorageDenied):
            backend.load()
        self.assertFalse((self.root / "cache.kdbx").exists())

    def test_mock_https_transport_rejects_redirects_and_keeps_tls_checks(self):
        class Response:
            status = 302

            def getheader(self, _name):
                return None

        class Connection:
            def __init__(self, *_args, **_kwargs):
                self.closed = False

            def request(self, *_args, **_kwargs):
                return None

            def getresponse(self):
                return Response()

            def close(self):
                self.closed = True

        connections = []

        def factory(*args, **kwargs):
            connections.append(Connection(*args, **kwargs))
            return connections[-1]

        transport = storage.HttpsTransport(connection_factory=factory)
        with self.assertRaises(storage.StorageDenied):
            transport.get("https://vault.example.invalid/vault.kdbx", {}, 1024, 2)
        self.assertTrue(connections[0].closed)
        self.assertTrue(transport.context.check_hostname)
        self.assertEqual(transport.context.verify_mode, ssl.CERT_REQUIRED)


class FakeSigner(signing.DeviceSigner):
    def __init__(self, unavailable=False):
        self.unavailable = unavailable
        self.calls = []

    def sign(self, digest, algorithm, key_id):
        self.calls.append((digest, algorithm, key_id))
        if self.unavailable:
            raise RuntimeError("device absent")
        return signing.SignatureResult("ab" * 32, digest.hex(), algorithm, key_id)


class FakeConfirmation(signing.ConfirmationProvider):
    def __init__(self, allow=True):
        self.allow = allow
        self.approvals = []

    def confirm(self, approval):
        self.approvals.append(approval)
        return self.allow


class SigningGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.authority = signing.CapabilityAuthority(b"s" * 32)
        self.store = signing.SqliteUsageStore(Path(self.temp.name) / "spend.sqlite")
        self.payload = {"transaction": {"to": "sim:slot-b", "amount": 7, "unit": "TEST"}}
        self.request = signing.SigningRequest(
            "agent:alpha", "task-1", "session-1", "transfer", "sim:slot-a", self.payload,
            "a" * 32, 7)
        self.digest = signing.request_digest(self.payload, self.request.amount)

    def tearDown(self):
        self.temp.cleanup()

    def token(self, **overrides):
        values = {
            "subject": self.request.subject,
            "task_id": self.request.task_id,
            "session_id": self.request.session_id,
            "operation": self.request.operation,
            "resource": self.request.resource,
            "digest": self.digest,
            "algorithm": ALGORITHM,
            "key_id": KEY,
            "max_uses": 2,
            "max_budget": 10,
            "ttl": 60,
            "now": NOW,
        }
        values.update(overrides)
        return self.authority.issue(**values)

    def gate(self, signer=None, confirmation=None):
        return signing.SigningGate(self.authority, self.store,
                                   signer or FakeSigner(),
                                   confirmation or FakeConfirmation())

    def test_device_gets_only_exact_digest_and_confirmation(self):
        signer, confirmation = FakeSigner(), FakeConfirmation()
        result = self.gate(signer, confirmation).sign(self.token(), self.request, NOW)
        self.assertEqual(result.digest, self.digest)
        self.assertEqual(len(signer.calls), 1)
        self.assertEqual(len(signer.calls[0][0]), 32)
        self.assertEqual(signer.calls[0][0].hex(), self.digest)
        self.assertEqual(signer.calls[0][1:], (ALGORITHM, KEY))
        self.assertEqual(confirmation.approvals[0].digest, self.digest)
        self.assertNotIn("private", {field for field in result.__dataclass_fields__})
        self.assertEqual(set(result.__dataclass_fields__),
                         {"signature", "digest", "algorithm", "key_id"})

    def test_scope_digest_and_confirmation_denials_do_not_consume(self):
        signer, confirmation = FakeSigner(), FakeConfirmation(allow=False)
        gate = self.gate(signer, confirmation)
        token = self.token()
        with self.assertRaises(signing.SigningDenied):
            gate.sign(token, self.request, NOW)
        confirmation.allow = True
        self.assertEqual(gate.sign(token, self.request, NOW).digest, self.digest)

        altered = signing.SigningRequest(
            self.request.subject, "task-2", self.request.session_id, self.request.operation,
            self.request.resource, self.payload, "b" * 32, 7)
        with self.assertRaises(signing.SigningDenied):
            self.gate().sign(self.token(), altered, NOW)
        changed_payload = signing.SigningRequest(
            self.request.subject, self.request.task_id, self.request.session_id,
            self.request.operation, self.request.resource,
            {"transaction": {"to": "attacker", "amount": 7, "unit": "TEST"}}, "c" * 32, 7)
        with self.assertRaises(signing.SigningDenied):
            self.gate().sign(self.token(), changed_payload, NOW)
        changed_amount = signing.SigningRequest(
            self.request.subject, self.request.task_id, self.request.session_id,
            self.request.operation, self.request.resource, self.payload, "d" * 32, 6)
        with self.assertRaises(signing.SigningDenied):
            self.gate().sign(self.token(), changed_amount, NOW)

    def test_nonce_budget_and_use_limit_are_atomic(self):
        gate = self.gate()
        token = self.token(max_uses=2, max_budget=14)
        first = signing.SigningRequest(
            self.request.subject, self.request.task_id, self.request.session_id,
            self.request.operation, self.request.resource, self.payload, "1" * 32, 7)
        second = signing.SigningRequest(
            self.request.subject, self.request.task_id, self.request.session_id,
            self.request.operation, self.request.resource, self.payload, "2" * 32, 7)
        third = signing.SigningRequest(
            self.request.subject, self.request.task_id, self.request.session_id,
            self.request.operation, self.request.resource, self.payload, "3" * 32, 7)
        gate.sign(token, first, NOW)
        with self.assertRaises(signing.SigningDenied):
            gate.sign(token, first, NOW)
        gate.sign(token, second, NOW)
        with self.assertRaises(signing.SigningDenied):
            gate.sign(token, third, NOW)

        budget_token = self.token(max_uses=5, max_budget=8)
        gate.sign(budget_token, signing.SigningRequest(
            self.request.subject, self.request.task_id, self.request.session_id,
            self.request.operation, self.request.resource, self.payload, "4" * 32, 7), NOW)
        with self.assertRaises(signing.SigningDenied):
            gate.sign(budget_token, signing.SigningRequest(
                self.request.subject, self.request.task_id, self.request.session_id,
                self.request.operation, self.request.resource, self.payload, "5" * 32, 7), NOW)

    def test_tamper_expiry_and_unavailable_device_fail_closed(self):
        token = self.token()
        with self.assertRaises(signing.SigningDenied):
            self.gate().sign(token[:-1] + ("A" if token[-1] != "A" else "B"),
                             self.request, NOW)
        with self.assertRaises(signing.SigningDenied):
            self.gate().sign(token, self.request, NOW + 60)
        unavailable = FakeSigner(unavailable=True)
        with self.assertRaises(signing.SigningDenied):
            self.gate(unavailable).sign(token, self.request, NOW)
        self.assertEqual(len(unavailable.calls), 1)
        no_fallback = FakeSigner(unavailable=False)
        with self.assertRaises(signing.SigningDenied):
            self.gate(no_fallback).sign(token, self.request, NOW)
        self.assertEqual(no_fallback.calls, [])

    def test_factory_is_disabled_by_default_and_rejects_key_material(self):
        self.assertIsInstance(signing.signer_from_config(None), signing.UnavailableSigner)
        self.assertIsInstance(
            signing.signer_from_config({"enabled": False, "backend": "disabled"}),
            signing.UnavailableSigner)
        with self.assertRaises(signing.SigningDenied):
            signing.signer_from_config({"enabled": False, "backend": "disabled",
                                        "private_key": "never-store-this"})
        with self.assertRaises(signing.SigningDenied):
            self.authority.issue(
                subject="agent:alpha", task_id="task-1", session_id="session-1",
                operation="transfer", resource="sim:slot-a", digest=self.digest,
                algorithm=ALGORITHM, key_id=KEY, ttl=301, now=NOW)


if __name__ == "__main__":
    unittest.main()
