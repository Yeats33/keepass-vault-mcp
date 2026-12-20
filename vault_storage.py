"""Optional encrypted-KDBX storage backends.

The default remains a local file. WebDAV support is pull-only: it accepts an
HTTPS URL and a non-secret SHA-256 pin, downloads the encrypted KDBX with a
strict size limit, verifies its digest, and atomically replaces a private
0600 cache file. Credentials come from an injected credential source and are
never part of configuration, snapshots, exceptions, or logs.
"""
from __future__ import annotations

import hashlib
import http.client
import os
import re
import ssl
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

MAX_KDBX_BYTES = 16 * 1024 * 1024
DIGEST = re.compile(r"^[0-9a-f]{64}$")
CREDENTIAL_REF = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class StorageDenied(ValueError):
    """A storage operation failed closed. Messages contain no secret material."""


def require(condition):
    if not condition:
        raise StorageDenied("storage operation denied")


@dataclass(frozen=True)
class LocalBackendConfig:
    kind: str
    path: Path
    read_only: bool = False
    sync: str = "none"


@dataclass(frozen=True)
class WebDavBackendConfig:
    kind: str
    url: str
    digest: str
    cache_path: Path
    credential_ref: str | None = None
    read_only: bool = True
    sync: str = "pull"
    max_bytes: int = MAX_KDBX_BYTES
    timeout: int = 15


@dataclass(frozen=True)
class Snapshot:
    blob: bytes
    digest: str
    source: str


def validate_https_url(url):
    require(type(url) is str and len(url) <= 2048)
    parts = urlsplit(url)
    require(parts.scheme == "https" and parts.hostname and not parts.username
            and parts.password is None and not parts.query and not parts.fragment)
    try:
        port = parts.port
    except ValueError:
        raise StorageDenied("storage operation denied")
    require(port is None or 1 <= port <= 65535)
    return parts


def parse_backend_config(raw, default_local_path=None):
    """Parse a closed storage schema; omit ``raw`` to keep the local default."""
    if raw is None:
        require(default_local_path is not None)
        path = Path(default_local_path)
        require(path.is_absolute())
        return LocalBackendConfig("local", path)
    require(type(raw) is dict and type(raw.get("kind")) is str)
    kind = raw["kind"]
    if kind == "local":
        require(set(raw) <= {"kind", "path", "read_only", "sync"})
        require("path" in raw and type(raw["path"]) is str and raw["path"])
        path = Path(raw["path"])
        read_only = raw.get("read_only", False)
        sync = raw.get("sync", "none")
        require(path.is_absolute() and type(read_only) is bool and sync == "none")
        return LocalBackendConfig(kind, path, read_only, sync)
    require(kind == "webdav")
    require(set(raw) <= {"kind", "url", "digest", "cache_path", "credential_ref", "read_only",
                         "sync", "max_bytes", "timeout"})
    require({"url", "digest", "cache_path"} <= set(raw))
    validate_https_url(raw["url"])
    require(type(raw["digest"]) is str and DIGEST.fullmatch(raw["digest"]))
    require(type(raw["cache_path"]) is str and raw["cache_path"])
    cache_path = Path(raw["cache_path"])
    credential_ref = raw.get("credential_ref")
    read_only = raw.get("read_only", True)
    sync = raw.get("sync", "pull")
    max_bytes = raw.get("max_bytes", MAX_KDBX_BYTES)
    timeout = raw.get("timeout", 15)
    require(cache_path.is_absolute()
            and (credential_ref is None
                 or type(credential_ref) is str and CREDENTIAL_REF.fullmatch(credential_ref)))
    require(read_only is True and sync in ("pull", "cache"))
    require(type(max_bytes) is int and 0 < max_bytes <= MAX_KDBX_BYTES)
    require(type(timeout) is int and 1 <= timeout <= 60)
    return WebDavBackendConfig(kind, raw["url"], raw["digest"], cache_path, credential_ref,
                               read_only, sync, max_bytes, timeout)


def _check_parent(path):
    parent = path.parent
    require(parent.is_dir() and not parent.is_symlink())
    info = parent.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and not stat.S_IMODE(info.st_mode) & 0o077)


def _read_file(path, max_bytes, private=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as failure:
        raise StorageDenied("storage operation denied") from failure
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= max_bytes)
        if private:
            require(info.st_uid == os.geteuid() and not stat.S_IMODE(info.st_mode) & 0o077)
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = None
            blob = stream.read(max_bytes + 1)
        require(len(blob) == info.st_size and len(blob) <= max_bytes)
        return blob
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _atomic_private(path, blob):
    require(0 < len(blob) <= MAX_KDBX_BYTES)
    _check_parent(path)
    if path.exists() or path.is_symlink():
        require(path.is_file() and not path.is_symlink())
        info = path.lstat()
        require(info.st_uid == os.geteuid() and info.st_nlink == 1
                and not stat.S_IMODE(info.st_mode) & 0o077)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".vault-", delete=False) as output:
        temp = Path(output.name)
        try:
            os.fchmod(output.fileno(), 0o600)
            output.write(blob)
            output.flush()
            os.fsync(output.fileno())
            require(_read_file(temp, len(blob), private=True) == blob)
            os.replace(temp, path)
        finally:
            if temp.exists():
                temp.unlink()
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


class LocalFileBackend:
    def __init__(self, config):
        require(isinstance(config, LocalBackendConfig))
        self.config = config

    def load(self, expected_digest=None):
        blob = _read_file(self.config.path, MAX_KDBX_BYTES)
        digest = hashlib.sha256(blob).hexdigest()
        if expected_digest is not None:
            require(DIGEST.fullmatch(expected_digest) and digest == expected_digest)
        return Snapshot(blob, digest, "local")

    def commit(self, blob):
        require(not self.config.read_only)
        _atomic_private(self.config.path, blob)
        return Snapshot(blob, hashlib.sha256(blob).hexdigest(), "local")


class CredentialSource:
    def authorization(self, reference):
        raise NotImplementedError


class HttpsTransport:
    """Strict HTTPS GET transport: certificate/host verification, no redirects."""

    def __init__(self, context=None, connection_factory=http.client.HTTPSConnection):
        self.context = context or ssl.create_default_context()
        self.connection_factory = connection_factory

    def get(self, url, headers, max_bytes, timeout):
        parts = validate_https_url(url)
        connection = self.connection_factory(parts.hostname, parts.port or 443, timeout=timeout,
                                             context=self.context)
        try:
            connection.request("GET", parts.path or "/", headers=headers)
            response = connection.getresponse()
            require(response.status == 200)
            require((response.getheader("Content-Encoding") or "identity").casefold() == "identity")
            declared = response.getheader("Content-Length")
            if declared is not None:
                require(declared.isdigit() and int(declared) <= max_bytes)
            blob = response.read(max_bytes + 1)
            require(len(blob) <= max_bytes and (declared is None or len(blob) == int(declared)))
            return blob
        finally:
            connection.close()


class WebDavBackend:
    def __init__(self, config, transport=None, credentials=None):
        require(isinstance(config, WebDavBackendConfig))
        validate_https_url(config.url)
        require(config.read_only)
        require(config.credential_ref is None or credentials is None
                or isinstance(credentials, CredentialSource))
        self.config = config
        self.transport = transport or HttpsTransport()
        self.credentials = credentials

    @staticmethod
    def _verify(blob, max_bytes, expected_digest):
        require(0 < len(blob) <= max_bytes)
        digest = hashlib.sha256(blob).hexdigest()
        require(digest == expected_digest)
        return digest

    def load(self):
        if self.config.sync == "cache":
            blob = _read_file(self.config.cache_path, self.config.max_bytes, private=True)
            digest = self._verify(blob, self.config.max_bytes, self.config.digest)
            return Snapshot(blob, digest, "webdav-cache")
        headers = {"Accept-Encoding": "identity"}
        if self.config.credential_ref is not None:
            require(isinstance(self.credentials, CredentialSource))
            headers["Authorization"] = self.credentials.authorization(self.config.credential_ref)
        blob = self.transport.get(self.config.url, headers, self.config.max_bytes,
                                  self.config.timeout)
        digest = self._verify(blob, self.config.max_bytes, self.config.digest)
        _atomic_private(self.config.cache_path, blob)
        return Snapshot(blob, digest, "webdav")

    def commit(self, blob):
        require(False)


def backend_from_config(raw, default_local_path=None, transport=None, credentials=None):
    config = parse_backend_config(raw, default_local_path)
    if isinstance(config, LocalBackendConfig):
        return LocalFileBackend(config)
    return WebDavBackend(config, transport=transport, credentials=credentials)
