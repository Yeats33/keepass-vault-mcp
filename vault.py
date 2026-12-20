import base64
import configparser
import fcntl
import hashlib
import hmac
import io
import json
import logging
import os
import pwd
import re
import secrets
import socket
import stat
import struct
import subprocess
import tempfile
import time
import unicodedata
from pathlib import Path

from lxml import etree
from pykeepass import PyKeePass
from pykeepass.kdbx_parsing import common

logging.disable(logging.CRITICAL)
ROOT = Path("/var/lib/kv100")
CONFIG = Path("/etc/kv100")
SOCKET = Path("/run/kv100/service")
MAGPIE = 988
LIMIT = 16 * 1024 * 1024
READ = ("inspect", "use")
ADD = ("create", "field", "note", "attachment", "version")
MANAGE = ("rotate", "delete", "rename", "clear_notes", "reset_username", "disable_autotype",
          "remove_additions")


def require(condition):
    if not condition:
        raise ValueError()


def strict_xml(self, data, context, path):
    require(b"<!DOCTYPE" not in data and len(data) <= LIMIT)
    tree = etree.parse(io.BytesIO(data), etree.XMLParser(resolve_entities=False, no_network=True))
    require(not tree.docinfo.doctype and tree.getroot().tag == "KeePassFile")
    return tree


def strict_unprotect(self, tree, context, path):
    cipher = self.get_cipher(self.protected_stream_key(context))
    for node in tree.xpath("//*[@Protected]"):
        require(node.tag == "Value" and not len(node) and node.get("Protected") in ("True", "False"))
        if node.get("Protected") == "True" and node.text:
            node.text = cipher.decrypt(base64.b64decode(node.text, validate=True)).decode()
    return tree


common.XML._decode = strict_xml
common.UnprotectedStream._decode = strict_unprotect


def read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= LIMIT)
        return stream.read(LIMIT + 1)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def atomic(path, blob, replace=False, guard=lambda: None):
    require(len(blob) <= LIMIT)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temp = Path(output.name)
        try:
            output.write(blob)
            output.flush()
            os.fsync(output.fileno())
            require(read(temp) == blob)
            guard()
            if replace:
                os.replace(temp, path)
            else:
                os.link(temp, path)
        finally:
            temp.unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def lock():
    handle = os.fdopen(os.open(ROOT / "lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "r+")
    fcntl.flock(handle, fcntl.LOCK_EX)
    return handle


def fetch(mode):
    if mode == "local":
        return read(ROOT / "vault.kdbx")
    config = "/dev/null"
    flags = []
    if mode == "fixture":
        source = ROOT / "remote.kdbx"
        require(source.is_file() and not source.is_symlink() and source.stat().st_nlink == 1)
    else:
        require(mode == "drive")
        config = CONFIG / "drive.conf"
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(read(config).decode())
        require(parser.sections() == ["bound"] and not parser.defaults())
        remote = parser["bound"]
        require(set(remote) == {"type", "root_folder_id", "scope", "token"})
        require(remote["type"] == "drive" and remote["scope"] == "drive.readonly")
        require(re.fullmatch("[a-zA-Z0-9_-]{10,128}", remote["root_folder_id"]))
        json.loads(remote["token"])
        source = "bound:vault.kdbx"
        flags = ["--drive-skip-shortcuts"]
    command = ["/usr/local/bin/rclone", "cat", "--config", config, "--retries", "1",
               "--low-level-retries", "1", "--count", str(LIMIT + 1), *flags, "--", source]
    result = subprocess.run(command, env={"HOME": "/nonexistent"}, timeout=12, check=True,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    require(0 < len(result.stdout) <= LIMIT)
    return result.stdout


def unlock_database(blob):
    return PyKeePass(io.BytesIO(blob), password=read(CONFIG / "unlock").decode())


def open_db(blob):
    require(blob[:12] in (bytes.fromhex("03d9a29a67fb4bb500000400"), bytes.fromhex("03d9a29a67fb4bb501000400")))
    database = unlock_database(blob)
    header = database.kdbx.header.value.dynamic_header
    require(set(header) == {"cipher_id", "compression_flags", "master_seed", "encryption_iv", "kdf_parameters", "end"})
    require(set(header.kdf_parameters.data.dict) == {"$UUID", "M", "I", "P", "V", "S"})
    require(set(database.payload.inner_header) == {"binary", "protected_stream_id", "protected_stream_key", "end"})
    require(database.payload.inner_header.protected_stream_id.data == "chacha20")
    require(database.encryption_algorithm in ("aes256", "chacha20"))
    identifiers = [item.uuid.hex for item in database.groups + database.entries]
    require(len(identifiers) == len(set(identifiers)))
    return database


def semantic(database):
    header = database.kdbx.header.value.dynamic_header
    return (database.version, database.encryption_algorithm, header.compression_flags.data,
            {name: item.value for name, item in header.kdf_parameters.data.dict.items() if name != "S"},
            etree.tostring(database.tree, method="c14n"),
            [item.data for item in database.payload.inner_header.binary])


def serialize(database):
    before = semantic(database)
    stream = io.BytesIO()
    database.save(stream)
    blob = stream.getvalue()
    require(semantic(open_db(blob)) == before)
    return blob


def backup(blob):
    path = ROOT / ("backup-" + digest(blob) + ".kdbx")
    if not path.exists():
        atomic(path, blob)
    require(read(path) == blob)
    return path


def normalize(text):
    return unicodedata.normalize("NFKC", text or "").strip().casefold()


def mutate(database, group, entry, operation):
    for value in database.tree.xpath("//String/Value|//DefaultSequence|//KeystrokeSequence|//OverrideURL"):
        require(not re.search(r"\{\s*(?:ref|s|field|pickfield|cmd|newpassword|notes|title|username|password|url|"
                              r"pickchars|pickfield|pickcharacters)\s*[:}]", normalize(value.text)))
    if entry:
        keys = [normalize(node.text) for node in entry._element.xpath("./String/Key|./Binary/Key")]
        require(len(keys) == len(set(keys)))
    suffix = secrets.token_hex(16)
    title = "Record-" + suffix
    require(all(normalize(item.title) != normalize(title) for item in database.entries))
    if operation in ("create", "version"):
        created = database.add_entry(group, title, "", secrets.token_urlsafe(32))
        created.autotype_enabled = False
        if operation == "version":
            created.set_custom_property("KV100-Origin", entry.uuid.hex, protect=True)
        return created.uuid.hex
    if operation in ADD:
        key = "KV100-" + operation + "-" + suffix
        require(not any(normalize(node.text) == normalize(key) for node in entry._element.xpath("./*/Key")))
        if operation == "attachment":
            entry.add_attachment(database.add_binary(b"reviewed"), key)
        else:
            entry.set_custom_property(key, "reviewed" if operation == "note" else "present", protect=True)
    elif operation == "delete":
        database.delete_entry(entry)
        return None
    else:
        entry.save_history()
        if operation == "rotate":
            entry.password = secrets.token_urlsafe(32)
        elif operation == "rename":
            entry.title = title
        elif operation == "clear_notes":
            entry.notes = ""
        elif operation == "reset_username":
            entry.username = "user-" + suffix
        elif operation == "disable_autotype":
            entry.autotype_enabled = False
        elif operation == "remove_additions":
            for node in entry._element.xpath("./String|./Binary"):
                if re.fullmatch("KV100-(field|note|attachment)-[0-9a-f]{32}", node.findtext("Key") or ""):
                    entry._element.remove(node)
        else:
            raise ValueError()
    return entry.uuid.hex


def load_policy():
    return json.loads(read(CONFIG / "policy.json"))


def active_grant(uid, policy, binding, boot_id=None, now_boot=None):
    grant = policy.get("grant")
    if type(grant) is not dict:
        return None
    operation = grant.get("operation")
    entry = grant.get("entry")
    if (grant.get("uid") != uid or grant.get("group") != binding.get("group")
            or grant.get("vault") != policy.get("vault")
            or operation not in MANAGE
            or type(entry) is not str or re.fullmatch("[0-9a-f]{32}", entry) is None):
        return None
    boot_id = boot_id if boot_id is not None else Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    now_boot = now_boot if now_boot is not None else time.clock_gettime(time.CLOCK_BOOTTIME)
    until = grant.get("until")
    if type(until) not in (int, float) or type(now_boot) not in (int, float):
        return None
    remaining = until - now_boot
    if grant.get("boot") != boot_id or not 0 < remaining <= 900:
        return None
    return {"operation": operation, "entry": entry, "remaining": remaining}


def require_grant_target(permit, operation, entry):
    if operation in MANAGE:
        require(permit is not None and permit["operation"] == operation and permit["entry"] == entry)


def authorize(uid):
    require(uid not in (0, MAGPIE, os.getuid()))
    policy = load_policy()
    binding = policy["agents"][str(uid)]
    require(pwd.getpwuid(uid).pw_name == binding["user"])
    role = binding.get("role", "append")
    require(role in ("read", "append"))
    proof_enabled = policy.get("synthetic") is True and policy["target"]["group"] == binding["group"]
    operations = READ if proof_enabled else ("inspect",)
    if role == "append":
        operations += ADD
    permit = active_grant(uid, policy, binding)
    if permit is not None:
        operations = tuple(dict.fromkeys(operations + (permit["operation"],)))
    return policy, binding, operations


def schema(operation, vault, group):
    properties = {"vault": {"const": vault, "type": "string"}, "group": {"const": group, "type": "string"}}
    if operation != "create":
        properties["entry"] = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
    if operation != "inspect":
        properties["revision"] = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
    return {"name": "kv100_" + operation, "inputSchema": {"type": "object", "properties": properties,
            "required": list(properties), "additionalProperties": False}}


def execute(uid, method, params):
    with lock():
        policy, binding, allowed = authorize(uid)
        scope = binding["group"]
        vault = policy["vault"]
        require(re.fullmatch("[0-9a-f]{32}", vault) and re.fullmatch("[0-9a-f]{32}", scope))
        tools = [schema(operation, vault, scope) for operation in allowed]
        if method == "tools/list":
            require(params == {})
            return {"tools": tools}
        require(method == "tools/call" and set(params) == {"name", "arguments"})
        tool = next(tool for tool in tools if tool["name"] == params["name"])
        args = params["arguments"]
        require(set(args) == set(tool["inputSchema"]["required"]))
        require(args["vault"] == vault and args["group"] == scope)
        operation = tool["name"].removeprefix("kv100_")
        require_grant_target(active_grant(uid, policy, binding), operation, args.get("entry"))
        if operation != "create":
            require(re.fullmatch("[0-9a-f]{32}", args["entry"]))
        if operation != "inspect":
            require(re.fullmatch("[0-9a-f]{64}", args["revision"]))
        mode = policy["mode"]
        blob = fetch(mode)
        database = open_db(blob)
        require(database.root_group.uuid.hex == vault)
        group = next(group for group in database.groups if group.uuid.hex == scope)
        entry = None
        if operation != "create":
            entry = next(item for item in group.entries if item.uuid.hex == args["entry"])
            require(entry.parentgroup.uuid.hex == scope)
        revision = digest(blob)

        def recheck():
            require(authorize(uid) == (policy, binding, allowed))

        if operation == "inspect":
            recheck()
            return {"status": "present", "revision": revision, "entry": entry.uuid.hex}
        if args["revision"] != revision:
            return {"status": "conflict"}
        if operation == "use":
            require(policy.get("synthetic") is True)
            target = policy["target"]
            require(target["entry"] == entry.uuid.hex and target["group"] == scope and entry.url == "https://proof.invalid/")
            recheck()
            proof = hmac.digest(entry.password.encode(), b"kv100-local-synthetic-proof", "sha256")
            require(hmac.compare_digest(proof, read(CONFIG / "verifier")))
            return {"status": "verified"}
        reference = mutate(database, group, entry, operation)
        candidate = serialize(database)
        backup(blob)

        def guard():
            if fetch(mode) != blob:
                raise FileExistsError()
            recheck()

        try:
            if mode != "local":
                path = ROOT / ("pending-" + revision + "-" + digest(candidate) + ".kdbx")
                atomic(path, candidate, guard=guard)
                return {"status": "pending_merge"}
            atomic(ROOT / "vault.kdbx", candidate, True, guard)
            return {"status": "saved", "revision": digest(candidate), "entry": reference}
        except FileExistsError:
            return {"status": "conflict"}


def respond(uid, method, params):
    try:
        result = execute(uid, method, params)
    except Exception:
        result = {"status": "denied"}
    if method == "tools/list":
        return result if "tools" in result else {"tools": []}
    return {"content": [{"type": "text", "text": json.dumps(result)}],
            "isError": result["status"] in ("denied", "conflict")}


def serve(ready=None):
    os.umask(0o077)
    with socket.socket(socket.AF_UNIX) as server:
        SOCKET.unlink(missing_ok=True)
        server.bind(str(SOCKET))
        os.chmod(SOCKET, 0o660)
        server.listen(16)
        if ready:
            ready()
        while True:
            client, _ = server.accept()
            with client:
                try:
                    client.settimeout(3)
                    _, uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    with client.makefile("rb") as stream:
                        method, params = json.loads(stream.readline(16384))
                    client.sendall(json.dumps(respond(uid, method, params)).encode() + b"\n")
                except Exception:
                    continue


if __name__ == "__main__":
    serve()
