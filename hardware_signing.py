"""Capability-gated, fail-closed hardware-signing boundary.

This module contains no software private-key fallback. A configured command
adapter may talk to a real hardware wallet or HSM, but it receives only a
32-byte digest plus algorithm/key identifiers. Tests use an injected mock
signer and never contact a device.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import subprocess
import time
from dataclasses import dataclass

MAX_CAPABILITY_SECONDS = 300
MAX_OUTPUT = 16 * 1024
DIGEST = re.compile(r"^[0-9a-f]{64}$")
IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
TOKEN_ID = re.compile(r"^[0-9a-f]{32}$")
NONCE = re.compile(r"^[0-9a-f]{32,128}$")
ALGORITHM = re.compile(r"^[a-z0-9-]{1,32}$")
CLAIMS = {"v", "iss", "aud", "subject", "task_id", "session_id", "operation", "resource",
          "request_digest", "issued_at", "expires_at", "token_id", "max_uses", "max_budget",
          "algorithm", "key_id"}
DEVICE_REQUEST = {"v", "digest", "algorithm", "key_id"}
DEVICE_RESPONSE = {"signature", "algorithm", "key_id"}


class SigningDenied(ValueError):
    """A signing request failed closed. Messages contain no secret material."""


def require(condition):
    if not condition:
        raise SigningDenied("signing operation denied")


def _no_duplicate_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def _strict_value(value):
    if value is None or type(value) in (str, int, bool):
        return
    if type(value) is list:
        for item in value:
            _strict_value(item)
        return
    if type(value) is dict and all(type(key) is str for key in value):
        for item in value.values():
            _strict_value(item)
        return
    raise SigningDenied("signing operation denied")


def canonical_json(value):
    _strict_value(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode()


def request_digest(payload, amount=0):
    require(type(payload) is dict and type(amount) is int and amount >= 0)
    return hashlib.sha256(canonical_json({"amount": amount, "payload": payload})).hexdigest()


def _b64encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _b64decode(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]+", value) is not None)
    padding = "=" * (-len(value) % 4)
    try:
        return base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except Exception:
        raise SigningDenied("signing operation denied")


@dataclass(frozen=True)
class SigningRequest:
    subject: str
    task_id: str
    session_id: str
    operation: str
    resource: str
    payload: dict
    nonce: str
    amount: int = 0


@dataclass(frozen=True)
class Confirmation:
    subject: str
    task_id: str
    session_id: str
    operation: str
    resource: str
    digest: str
    amount: int
    algorithm: str
    key_id: str
    expires_at: int


@dataclass(frozen=True)
class SignatureResult:
    signature: str
    digest: str
    algorithm: str
    key_id: str


def _valid_claims(claims, now, issuer=None, audience=None):
    require(type(claims) is dict and set(claims) == CLAIMS)
    require(type(claims["v"]) is int and claims["v"] == 1)
    require(all(type(claims[name]) is str
                and (IDENTIFIER.fullmatch(claims[name]) if name in {
                    "iss", "aud", "subject", "task_id", "session_id", "operation", "resource",
                    "key_id"} else True)
                for name in ("iss", "aud", "subject", "task_id", "session_id", "operation",
                             "resource", "key_id")))
    require(type(claims["request_digest"]) is str and DIGEST.fullmatch(claims["request_digest"]))
    require(type(claims["token_id"]) is str and TOKEN_ID.fullmatch(claims["token_id"]))
    require(type(claims["algorithm"]) is str and ALGORITHM.fullmatch(claims["algorithm"]))
    require(all(type(claims[name]) is int
                for name in ("issued_at", "expires_at", "max_uses", "max_budget")))
    require(issuer is None or claims["iss"] == issuer)
    require(audience is None or claims["aud"] == audience)
    require(claims["issued_at"] <= now < claims["expires_at"])
    require(0 < claims["expires_at"] - claims["issued_at"] <= MAX_CAPABILITY_SECONDS)
    require(1 <= claims["max_uses"] <= 100)
    require(0 <= claims["max_budget"] <= 2**63 - 1)


class CapabilityAuthority:
    """Issues and verifies opaque, HMAC-authenticated capability claims."""

    def __init__(self, secret, issuer="keepass-vault-mcp", audience="hardware-signer"):
        require(type(secret) is bytes and len(secret) >= 32)
        require(type(issuer) is str and IDENTIFIER.fullmatch(issuer))
        require(type(audience) is str and IDENTIFIER.fullmatch(audience))
        self._secret = secret
        self.issuer = issuer
        self.audience = audience

    def _mac(self, body):
        return hmac.digest(self._secret, b"v1." + body, "sha256")

    def issue(self, *, subject, task_id, session_id, operation, resource, digest, algorithm,
              key_id, max_uses=1, max_budget=0, ttl=60, now=None):
        now = int(time.time()) if now is None else now
        require(type(now) is int and type(ttl) is int and 0 < ttl <= MAX_CAPABILITY_SECONDS)
        claims = {
            "v": 1,
            "iss": self.issuer,
            "aud": self.audience,
            "subject": subject,
            "task_id": task_id,
            "session_id": session_id,
            "operation": operation,
            "resource": resource,
            "request_digest": digest,
            "issued_at": now,
            "expires_at": now + ttl,
            "token_id": secrets.token_hex(16),
            "max_uses": max_uses,
            "max_budget": max_budget,
            "algorithm": algorithm,
            "key_id": key_id,
        }
        _valid_claims(claims, now, self.issuer, self.audience)
        body = _b64encode(canonical_json(claims))
        return "v1." + body + "." + _b64encode(self._mac(body.encode()))

    def verify(self, token, now=None):
        now = int(time.time()) if now is None else now
        require(type(now) is int and type(token) is str and len(token) <= 8192)
        parts = token.split(".")
        require(len(parts) == 3 and parts[0] == "v1")
        body = parts[1]
        mac = _b64decode(parts[2])
        require(_b64encode(mac) == parts[2] and len(mac) == 32
                and hmac.compare_digest(mac, self._mac(body.encode())))
        try:
            body_bytes = _b64decode(body)
            require(_b64encode(body_bytes) == body)
            claims = json.loads(body_bytes.decode(),
                                object_pairs_hook=_no_duplicate_object)
        except SigningDenied:
            raise
        except Exception:
            raise SigningDenied("signing operation denied")
        _valid_claims(claims, now, self.issuer, self.audience)
        return dict(claims)


class UsageStore:
    def consume(self, claims, nonce, amount, now):
        raise NotImplementedError


class SqliteUsageStore(UsageStore):
    """Durable server-side nonce and cumulative token spend accounting."""

    def __init__(self, path):
        self.path = str(path)
        descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        os.close(descriptor)
        connection = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        try:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS signing_token("
                "token_id TEXT PRIMARY KEY, uses INTEGER NOT NULL, budget INTEGER NOT NULL) STRICT")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS signing_nonce("
                "nonce TEXT PRIMARY KEY, token_id TEXT NOT NULL, amount INTEGER NOT NULL, "
                "used_at INTEGER NOT NULL) STRICT")
        finally:
            connection.close()
        os.chmod(self.path, 0o600)

    def consume(self, claims, nonce, amount, now):
        require(type(claims) is dict and type(nonce) is str and NONCE.fullmatch(nonce))
        require(type(amount) is int and 0 <= amount <= claims["max_budget"])
        connection = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            require(connection.execute("SELECT 1 FROM signing_nonce WHERE nonce=?",
                                       (nonce,)).fetchone() is None)
            row = connection.execute("SELECT uses, budget FROM signing_token WHERE token_id=?",
                                     (claims["token_id"],)).fetchone()
            uses, spent = row if row is not None else (0, 0)
            require(uses < claims["max_uses"] and spent + amount <= claims["max_budget"])
            connection.execute(
                "INSERT INTO signing_token(token_id, uses, budget) VALUES (?, ?, ?) "
                "ON CONFLICT(token_id) DO UPDATE SET uses=excluded.uses, budget=excluded.budget",
                (claims["token_id"], uses + 1, spent + amount))
            connection.execute(
                "INSERT INTO signing_nonce(nonce, token_id, amount, used_at) VALUES (?, ?, ?, ?)",
                (nonce, claims["token_id"], amount, now))
            connection.execute("COMMIT")
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        finally:
            connection.close()


class ConfirmationProvider:
    def confirm(self, approval):
        raise NotImplementedError


class DenyAllConfirmation(ConfirmationProvider):
    def confirm(self, approval):
        return False


class DeviceSigner:
    def sign(self, digest, algorithm, key_id):
        raise NotImplementedError


class UnavailableSigner(DeviceSigner):
    def sign(self, digest, algorithm, key_id):
        raise SigningDenied("signing unavailable")


class CommandDeviceSigner(DeviceSigner):
    """Fixed-argv adapter for a separately deployed hardware signer bridge."""

    def __init__(self, command, algorithm, key_id, timeout=15):
        require(type(command) is tuple and 1 <= len(command) <= 16
                and all(type(item) is str and item and len(item) <= 4096 for item in command))
        executable = command[0]
        require(executable.startswith("/") and os.path.isfile(executable)
                and not os.path.islink(executable))
        require(type(algorithm) is str and ALGORITHM.fullmatch(algorithm))
        require(type(key_id) is str and IDENTIFIER.fullmatch(key_id))
        require(type(timeout) is int and 1 <= timeout <= 60)
        self.command = command
        self.algorithm = algorithm
        self.key_id = key_id
        self.timeout = timeout

    def sign(self, digest, algorithm, key_id):
        require(type(digest) is bytes and len(digest) == 32 and algorithm == self.algorithm
                and key_id == self.key_id)
        request = canonical_json({"v": 1, "digest": digest.hex(), "algorithm": algorithm,
                                  "key_id": key_id})
        try:
            result = subprocess.run(
                self.command, input=request, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                stdin=None, timeout=self.timeout, check=False,
                env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C"})
        except Exception:
            raise SigningDenied("signing unavailable")
        require(result.returncode == 0 and 0 < len(result.stdout) <= MAX_OUTPUT)
        try:
            response = json.loads(result.stdout, object_pairs_hook=_no_duplicate_object)
        except Exception:
            raise SigningDenied("signing operation denied")
        require(type(response) is dict and set(response) == DEVICE_RESPONSE)
        require(response["algorithm"] == algorithm and response["key_id"] == key_id)
        signature = response["signature"]
        require(type(signature) is str and re.fullmatch(r"[0-9a-f]{64,8192}", signature))
        return SignatureResult(signature, digest.hex(), algorithm, key_id)


def signer_from_config(raw):
    """Default-disabled factory. Unknown or incomplete configuration denies."""
    if raw is None:
        return UnavailableSigner()
    require(type(raw) is dict and type(raw.get("enabled")) is bool)
    if raw["enabled"] is False:
        require(raw == {"enabled": False, "backend": "disabled"})
        return UnavailableSigner()
    require(raw.get("backend") == "command"
            and set(raw) == {"enabled", "backend", "command", "algorithm", "key_id", "timeout"})
    require(type(raw["command"]) is list)
    return CommandDeviceSigner(tuple(raw["command"]), raw["algorithm"], raw["key_id"],
                               raw["timeout"])


class SigningGate:
    def __init__(self, authority, usage_store, signer, confirmation):
        require(isinstance(authority, CapabilityAuthority)
                and isinstance(usage_store, UsageStore)
                and isinstance(signer, DeviceSigner)
                and isinstance(confirmation, ConfirmationProvider))
        self.authority = authority
        self.usage_store = usage_store
        self.signer = signer
        self.confirmation = confirmation

    def sign(self, token, request, now=None):
        now = int(time.time()) if now is None else now
        require(isinstance(request, SigningRequest))
        require(all(type(value) is str and IDENTIFIER.fullmatch(value)
                    for value in (request.subject, request.task_id, request.session_id,
                                  request.operation, request.resource)))
        require(type(request.nonce) is str and NONCE.fullmatch(request.nonce))
        require(type(request.amount) is int and request.amount >= 0)
        claims = self.authority.verify(token, now)
        digest = request_digest(request.payload, request.amount)
        require(digest == claims["request_digest"]
                and request.subject == claims["subject"]
                and request.task_id == claims["task_id"]
                and request.session_id == claims["session_id"]
                and request.operation == claims["operation"]
                and request.resource == claims["resource"]
                and request.amount <= claims["max_budget"])
        approval = Confirmation(
            request.subject, request.task_id, request.session_id, request.operation,
            request.resource, digest, request.amount, claims["algorithm"], claims["key_id"],
            claims["expires_at"])
        try:
            approved = self.confirmation.confirm(approval)
        except Exception:
            approved = False
        require(approved is True)
        try:
            self.usage_store.consume(claims, request.nonce, request.amount, now)
        except SigningDenied:
            raise
        except Exception:
            raise SigningDenied("signing operation denied")
        try:
            result = self.signer.sign(bytes.fromhex(digest), claims["algorithm"], claims["key_id"])
        except Exception:
            raise SigningDenied("signing unavailable") from None
        require(isinstance(result, SignatureResult)
                and result.digest == digest
                and result.algorithm == claims["algorithm"]
                and result.key_id == claims["key_id"]
                and type(result.signature) is str
                and re.fullmatch(r"[0-9a-f]{64,8192}", result.signature) is not None)
        return result
