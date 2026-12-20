"""Metadata-only approval portal for Magpie and Orca.

This module never accepts, stores, displays, logs, or returns KDBX passwords,
entry passwords, WebDAV credentials, hardware private keys, or raw MCP
payloads. It stores request metadata, consumes capability tokens, records a
secret-free audit trail, and delegates an approved controlled action to an
injected server-side executor. The default executor denies everything.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
import unicodedata
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import hardware_signing as signing

REQUEST_ID = re.compile(r"^[0-9a-f]{32}$")
FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
OPERATION = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
TAG = re.compile(r"^[a-z0-9][a-z0-9-]{0,23}$")
MAX_BODY = 16 * 1024
MAX_REQUESTS = 200
OPERATIONS = {
    "use", "rotate", "delete", "rename", "clear_notes", "reset_username",
    "disable_autotype", "remove_additions", "create", "field", "note",
    "attachment", "version",
}
HIGH_RISK = {"use", "rotate", "delete", "remove_additions", "reset_username"}
PROTECTED_KEYS = {
    "password", "passphrase", "secret", "token", "private_key", "username",
    "notes", "credential", "capability", "nonce",
}


class PortalDenied(ValueError):
    """A portal operation failed closed without including sensitive values."""


class PortalNotFound(PortalDenied):
    pass


class PortalConflict(PortalDenied):
    pass


class PortalTooLarge(PortalDenied):
    pass


def require(condition):
    if not condition:
        raise PortalDenied("approval operation denied")


def _no_duplicate_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def _safe_label(value):
    require(type(value) is str and len(value) <= 80)
    cleaned = " ".join(value.split())
    require(len(cleaned) <= 80)
    require(all(unicodedata.category(char)[0] != "C" for char in cleaned))
    return cleaned


def _safe_tags(value):
    require(type(value) is list and len(value) <= 8
            and all(type(item) is str and TAG.fullmatch(item) for item in value))
    return sorted(set(value))


def risk_for(operation):
    require(operation in OPERATIONS)
    return "high" if operation in HIGH_RISK else "medium"


def request_payload(operation, resource, entry_fingerprint, expires_at, label):
    risk = risk_for(operation)
    return {
        "entry_fingerprint": entry_fingerprint,
        "expires_at": expires_at,
        "label": _safe_label(label),
        "operation": operation,
        "resource": resource,
        "risk": risk,
    }


@dataclass(frozen=True)
class SafeRequest:
    request_id: str
    subject: str
    task_id: str
    session_id: str
    operation: str
    resource: str
    entry_fingerprint: str
    request_digest: str
    budget: int
    risk: str
    expires_at: int
    requested_at: int
    state: str
    label: str


@dataclass(frozen=True)
class ApprovalResult:
    status: str
    request_id: str
    operation: str
    detail_code: str = ""


class OwnerTokenGate:
    """Compares an owner-only confirmation token without keeping the token."""

    def __init__(self, digest):
        require(type(digest) is bytes and len(digest) == 32)
        self._digest = digest

    @classmethod
    def from_token(cls, token):
        require(type(token) is bytes and 24 <= len(token) <= 256)
        return cls(hashlib.sha256(token).digest())

    @classmethod
    def from_file(cls, path):
        path = Path(path)
        require(path.is_absolute())
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            raise PortalDenied("approval operation denied") from None
        try:
            info = os.fstat(descriptor)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and info.st_uid in (0, os.geteuid())
                    and not stat.S_IMODE(info.st_mode) & 0o077
                    and 0 < info.st_size <= 4096)
            token = os.read(descriptor, 4097).strip()
        finally:
            os.close(descriptor)
        return cls.from_token(token)

    def verify(self, token):
        if type(token) is not str or not 1 <= len(token) <= 256:
            return False
        return hmac.compare_digest(hashlib.sha256(token.encode()).digest(), self._digest)


def read_owner_token(path):
    path = Path(path)
    require(path.is_absolute())
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise PortalDenied("approval operation denied") from None
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid in (0, os.geteuid())
                and not stat.S_IMODE(info.st_mode) & 0o077
                and 0 < info.st_size <= 4096)
        token = os.read(descriptor, 4097).strip()
    finally:
        os.close(descriptor)
    require(24 <= len(token) <= 256)
    try:
        return token.decode("ascii")
    except UnicodeDecodeError:
        raise PortalDenied("approval operation denied") from None


class OperationExecutor:
    def execute(self, request):
        raise PortalDenied("execution unavailable")


class DenyAllExecutor(OperationExecutor):
    pass


class PortalService:
    def __init__(self, path, owner_gate, authority, usage_store, executor=None):
        require(isinstance(owner_gate, OwnerTokenGate)
                and (authority is None or isinstance(authority, signing.CapabilityAuthority))
                and (usage_store is None or isinstance(usage_store, signing.UsageStore))
                and (executor is None or isinstance(executor, OperationExecutor)))
        self.path = str(path)
        self.owner_gate = owner_gate
        self.authority = authority
        self.usage_store = usage_store
        self.executor = executor or DenyAllExecutor()
        self._lock = threading.RLock()
        descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        os.close(descriptor)
        os.chmod(self.path, 0o600)
        with self._connection() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS approval_request("
                "request_id TEXT PRIMARY KEY, subject TEXT NOT NULL, task_id TEXT NOT NULL, "
                "session_id TEXT NOT NULL, operation TEXT NOT NULL, resource TEXT NOT NULL, "
                "entry_fingerprint TEXT NOT NULL, request_digest TEXT NOT NULL, "
                "budget INTEGER NOT NULL, risk TEXT NOT NULL, expires_at INTEGER NOT NULL, "
                "requested_at INTEGER NOT NULL, state TEXT NOT NULL, label TEXT NOT NULL) STRICT")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS approval_metadata("
                "entry_fingerprint TEXT PRIMARY KEY, label TEXT NOT NULL, tags TEXT NOT NULL, "
                "updated_at INTEGER NOT NULL) STRICT")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS approval_audit("
                "seq INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, request_id TEXT, "
                "event TEXT NOT NULL, operation TEXT, entry_fingerprint TEXT) STRICT")

    @contextlib.contextmanager
    def _connection(self):
        connection = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
        finally:
            connection.close()

    @staticmethod
    def _audit(connection, now, request_id, event, operation=None,
               entry_fingerprint=None):
        require(event in {"requested", "approved", "denied", "revoked", "expired",
                          "execute_reserved", "executed", "execution_failed",
                          "metadata_updated"})
        require(request_id is None or type(request_id) is str and REQUEST_ID.fullmatch(request_id))
        require(operation is None or operation in OPERATIONS)
        require(entry_fingerprint is None or
                type(entry_fingerprint) is str and FINGERPRINT.fullmatch(entry_fingerprint))
        connection.execute(
            "INSERT INTO approval_audit(ts, request_id, event, operation, entry_fingerprint) "
            "VALUES (?, ?, ?, ?, ?)", (now, request_id, event, operation, entry_fingerprint))

    @staticmethod
    def _view(row):
        keys = ("request_id", "subject", "task_id", "session_id", "operation", "resource",
                "entry_fingerprint", "request_digest", "budget", "risk", "expires_at",
                "requested_at", "state", "label")
        return {key: row[key] for key in keys}

    @staticmethod
    def _row(connection, request_id):
        if type(request_id) is not str or REQUEST_ID.fullmatch(request_id) is None:
            raise PortalNotFound("request not found")
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT * FROM approval_request WHERE request_id=?", (request_id,)).fetchone()
        if row is None:
            raise PortalNotFound("request not found")
        return dict(row)

    def _owner(self, token):
        require(self.owner_gate.verify(token))

    def _expire(self, connection, now, only=None):
        query = ("SELECT request_id, operation, entry_fingerprint FROM approval_request "
                 "WHERE state IN ('pending','approved') AND expires_at<=?")
        arguments = [now]
        if only is not None:
            query += " AND request_id=?"
            arguments.append(only)
        rows = [dict(row) for row in connection.execute(query, arguments)]
        for row in rows:
            connection.execute(
                "UPDATE approval_request SET state='expired' WHERE request_id=? "
                "AND state IN ('pending','approved')", (row["request_id"],))
            self._audit(connection, now, row["request_id"], "expired", row["operation"],
                        row["entry_fingerprint"])
        return rows

    def request(self, capability, nonce, subject, task_id, session_id, operation,
                resource, entry_fingerprint, budget, expires_at, label="", now=None):
        now = int(time.time()) if now is None else now
        require(isinstance(self.authority, signing.CapabilityAuthority)
                and isinstance(self.usage_store, signing.UsageStore))
        require(type(now) is int and type(budget) is int and 0 <= budget <= 2**31 - 1
                and type(expires_at) is int and now < expires_at <= now + 300)
        require(type(subject) is str and signing.IDENTIFIER.fullmatch(subject)
                and type(task_id) is str and signing.IDENTIFIER.fullmatch(task_id)
                and type(session_id) is str and signing.IDENTIFIER.fullmatch(session_id)
                and type(resource) is str and signing.IDENTIFIER.fullmatch(resource))
        require(operation in OPERATIONS and type(entry_fingerprint) is str
                and FINGERPRINT.fullmatch(entry_fingerprint))
        safe_label = _safe_label(label)
        payload = request_payload(operation, resource, entry_fingerprint, expires_at, safe_label)
        digest = signing.request_digest(payload, budget)
        claims = self.authority.verify(capability, now)
        require(claims["request_digest"] == digest
                and claims["subject"] == subject
                and claims["task_id"] == task_id
                and claims["session_id"] == session_id
                and claims["operation"] == operation
                and claims["resource"] == resource
                and budget <= claims["max_budget"]
                and expires_at <= claims["expires_at"]
                and claims["max_uses"] == 1)
        self.usage_store.consume(claims, nonce, budget, now)
        request_id = secrets.token_hex(16)
        risk = risk_for(operation)
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO approval_request VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (request_id, subject, task_id, session_id, operation, resource,
                 entry_fingerprint, digest, budget, risk, expires_at, now, "pending", safe_label))
            self._audit(connection, now, request_id, "requested", operation, entry_fingerprint)
            return self._view(self._row(connection, request_id))

    def list(self, owner_token, now=None):
        now = int(time.time()) if now is None else now
        self._owner(owner_token)
        with self._connection() as connection:
            self._expire(connection, now)
            rows = connection.execute(
                "SELECT * FROM approval_request ORDER BY requested_at DESC, request_id LIMIT ?",
                (MAX_REQUESTS,)).fetchall()
            return [self._view(dict(row)) for row in rows]

    def status(self, owner_token, request_id, now=None):
        now = int(time.time()) if now is None else now
        self._owner(owner_token)
        with self._connection() as connection:
            self._expire(connection, now, request_id)
            return self._view(self._row(connection, request_id))

    def decide(self, owner_token, request_id, decision, now=None):
        now = int(time.time()) if now is None else now
        require(decision in ("approve", "deny", "revoke"))
        self._owner(owner_token)
        with self._connection() as connection:
            self._expire(connection, now, request_id)
            row = self._row(connection, request_id)
            state = row["state"]
            if decision == "approve":
                if state != "pending":
                    raise PortalConflict("request state conflict")
                target, event = "approved", "approved"
            elif decision == "deny":
                if state != "pending":
                    raise PortalConflict("request state conflict")
                target, event = "denied", "denied"
            else:
                if state not in ("pending", "approved"):
                    raise PortalConflict("request state conflict")
                target, event = "revoked", "revoked"
            connection.execute("UPDATE approval_request SET state=? WHERE request_id=?",
                               (target, request_id))
            self._audit(connection, now, request_id, event, row["operation"],
                        row["entry_fingerprint"])
            return self._view(self._row(connection, request_id))

    def execute(self, owner_token, request_id, now=None):
        now = int(time.time()) if now is None else now
        self._owner(owner_token)
        with self._connection() as connection:
            self._expire(connection, now, request_id)
            row = self._row(connection, request_id)
            if row["state"] != "approved":
                raise PortalConflict("request state conflict")
            connection.execute("UPDATE approval_request SET state='executing' WHERE request_id=?",
                               (request_id,))
            self._audit(connection, now, request_id, "execute_reserved", row["operation"],
                        row["entry_fingerprint"])
            safe = self._view(row)
        try:
            result = self.executor.execute(SafeRequest(**safe))
            require(isinstance(result, ApprovalResult))
            require(result.status == "simulated" and result.request_id == request_id
                    and result.operation == row["operation"]
                    and (result.detail_code == ""
                         or re.fullmatch(r"[a-z0-9_.-]{1,64}", result.detail_code)))
        except Exception:
            with self._connection() as connection:
                connection.execute("UPDATE approval_request SET state='failed' WHERE request_id=?",
                                   (request_id,))
                self._audit(connection, now, request_id, "execution_failed", row["operation"],
                            row["entry_fingerprint"])
            raise PortalDenied("execution unavailable") from None
        with self._connection() as connection:
            connection.execute("UPDATE approval_request SET state='executed' WHERE request_id=? "
                               "AND state='executing'", (request_id,))
            self._audit(connection, now, request_id, "executed", row["operation"],
                        row["entry_fingerprint"])
        return {
            "status": "executed",
            "request": {"request_id": request_id, "operation": row["operation"],
                        "state": "executed"},
            "execution": {"status": result.status, "detail_code": result.detail_code},
        }

    def update_metadata(self, owner_token, entry_fingerprint, label, tags, now=None):
        now = int(time.time()) if now is None else now
        self._owner(owner_token)
        require(type(entry_fingerprint) is str and FINGERPRINT.fullmatch(entry_fingerprint))
        safe_label = _safe_label(label)
        safe_tags = _safe_tags(tags)
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO approval_metadata VALUES (?, ?, ?, ?) "
                "ON CONFLICT(entry_fingerprint) DO UPDATE SET "
                "label=excluded.label, tags=excluded.tags, updated_at=excluded.updated_at",
                (entry_fingerprint, safe_label, json.dumps(safe_tags, sort_keys=True), now))
            self._audit(connection, now, None, "metadata_updated", None, entry_fingerprint)
            return {"entry_fingerprint": entry_fingerprint, "label": safe_label,
                    "tags": safe_tags, "updated_at": now}

    def metadata(self, owner_token):
        self._owner(owner_token)
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            return [{"entry_fingerprint": row["entry_fingerprint"], "label": row["label"],
                     "tags": json.loads(row["tags"]), "updated_at": row["updated_at"]}
                    for row in connection.execute(
                        "SELECT * FROM approval_metadata ORDER BY entry_fingerprint LIMIT ?",
                        (MAX_REQUESTS,))]

    def audit(self, owner_token):
        self._owner(owner_token)
        with self._connection() as connection:
            connection.row_factory = sqlite3.Row
            return [dict(row) for row in connection.execute(
                "SELECT ts, request_id, event, operation, entry_fingerprint "
                "FROM approval_audit ORDER BY seq LIMIT 1000")]


def owner_header(handler):
    values = handler.headers.get_all("X-KV-Owner-Confirmation", failobj=[])
    require(len(values) == 1)
    return values[0]


class PortalHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, portal):
        require(type(address) is tuple and len(address) == 2 and address[0] == "127.0.0.1"
                and type(address[1]) is int and 0 <= address[1] <= 65535)
        self.portal = portal
        super().__init__(address, PortalHandler)


class PortalHandler(BaseHTTPRequestHandler):
    server_version = "kv-approval"
    sys_version = ""

    def log_message(self, format, *args):
        return

    def _body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise PortalDenied("approval operation denied")
        if length > MAX_BODY:
            raise PortalTooLarge("approval request too large")
        require(0 < length)
        raw = self.rfile.read(length)
        require(len(raw) == length)
        try:
            value = json.loads(raw, object_pairs_hook=_no_duplicate_object)
        except PortalDenied:
            raise
        except Exception:
            raise PortalDenied("approval operation denied")
        require(type(value) is dict)
        return value

    def _reply(self, status, value):
        data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True

    def _dispatch(self, method):
        try:
            path = self.path
            require(path.startswith("/api/") and "?" not in path and "#" not in path)
            portal = self.server.portal
            if method == "POST" and path == "/api/requests":
                body = self._body()
                require(set(body) == {
                    "capability", "nonce", "subject", "task_id", "session_id", "operation",
                    "resource", "entry_fingerprint", "budget", "expires_at", "label"})
                result = portal.request(**body)
                return self._reply(201, result)
            if method == "GET" and path == "/api/requests":
                return self._reply(200, {"requests": portal.list(owner_header(self))})
            match = re.fullmatch(r"/api/requests/([0-9a-f]{32})", path)
            if method == "GET" and match:
                return self._reply(
                    200, portal.status(owner_header(self), match.group(1)))
            if method == "GET" and path == "/api/metadata":
                return self._reply(200, {"metadata": portal.metadata(owner_header(self))})
            if method == "GET" and path == "/api/audit":
                return self._reply(200, {"audit": portal.audit(owner_header(self))})
            match = re.fullmatch(r"/api/requests/([0-9a-f]{32})/(decision|execute)", path)
            if method == "POST" and match:
                request_id, action = match.groups()
                if action == "decision":
                    body = self._body()
                    require(set(body) == {"decision"})
                    result = portal.decide(owner_header(self), request_id, body["decision"])
                else:
                    require(self.headers.get("Content-Length", "0") == "0")
                    result = portal.execute(owner_header(self), request_id)
                return self._reply(200, result)
            match = re.fullmatch(r"/api/metadata/([0-9a-f]{64})", path)
            if method == "PUT" and match:
                body = self._body()
                require(set(body) == {"label", "tags"})
                result = portal.update_metadata(
                    owner_header(self), match.group(1), body["label"], body["tags"])
                return self._reply(200, result)
            raise PortalNotFound("not found")
        except PortalNotFound:
            self._reply(404, {"status": "not_found"})
        except PortalConflict:
            self._reply(409, {"status": "conflict"})
        except PortalTooLarge:
            self._reply(413, {"status": "too_large"})
        except Exception:
            self._reply(403, {"status": "denied"})

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")


def serve(portal, host="127.0.0.1", port=18766):
    require(host == "127.0.0.1")
    server = PortalHTTPServer((host, port), portal)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def _secret_file(path):
    path = Path(path)
    require(path.is_absolute())
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise PortalDenied("approval operation denied") from None
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid in (0, os.geteuid())
                and not stat.S_IMODE(info.st_mode) & 0o077
                and 0 < info.st_size <= 4096)
        data = os.read(descriptor, 4097).strip()
    finally:
        os.close(descriptor)
    require(len(data) >= 32)
    return data


def main():
    parser = argparse.ArgumentParser(description="metadata-only KeePass approval portal")
    parser.add_argument("--db", required=True)
    parser.add_argument("--owner-token-file", required=True)
    parser.add_argument("--capability-secret-file", required=True)
    parser.add_argument("--port", type=int, default=18766)
    arguments = parser.parse_args()
    require(os.path.isabs(arguments.db) and 1 <= arguments.port <= 65535)
    gate = OwnerTokenGate.from_file(arguments.owner_token_file)
    secret = _secret_file(arguments.capability_secret_file)
    authority = signing.CapabilityAuthority(secret, issuer="kv-approval", audience="owner-review")
    usage = signing.SqliteUsageStore(arguments.db + ".spend")
    portal = PortalService(arguments.db, gate, authority, usage)
    serve(portal, port=arguments.port)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Portal refused to start")
