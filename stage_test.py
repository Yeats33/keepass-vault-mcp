import hashlib
import io
import json
import os
import pty
import secrets
import select
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

from pykeepass import create_database, PyKeePass

BASE = Path("/var/lib/kv100-trial")
POLICY = Path("/etc/kv100-trial")
UNIT = "kv100-bound@trial.service"
CLIENT = "kv100-trial-client"
CONTROL = "/opt/kv100-stage/boundctl"
SNAPSHOT = BASE / "source.kdbx"
PENDING = Path("/var/lib/kv100-pending-trial")


def check(condition):
    if not condition:
        raise RuntimeError()


def control(action, *inputs, args=(), valid=True):
    pid, terminal = pty.fork()
    if not pid:
        os.execv(CONTROL, [CONTROL, "trial", action, *args])
    transcript = b""
    try:
        for value in inputs:
            data = b""
            while not data.endswith(b": "):
                check(select.select([terminal], [], [], 10)[0])
                data += os.read(terminal, 2048)
            transcript += data
            os.write(terminal, value + b"\n")
        while select.select([terminal], [], [], 105)[0]:
            try:
                data = os.read(terminal, 2048)
            except OSError:
                break
            if not data:
                break
            transcript += data
        _, status = os.waitpid(pid, 0)
        check(all(value not in transcript for value in inputs if len(value) > 5))
        check((status == 0) == valid)
    finally:
        os.close(terminal)


def rpc(operation=None, hub=False, **args):
    request = dict(jsonrpc="2.0", id=1, method="tools/list", params={})
    if operation:
        name = ("kv100__" if hub else "") + "kv100_" + operation
        request.update(method="tools/call", params={"name": name, "arguments": args})
    output = subprocess.run(["runuser", "-u", CLIENT, "--", "/usr/bin/python3", "-IB",
                             "/opt/kv100-stage/private_hub.py" if hub else "/opt/kv100-stage/bound_client.py"],
                            input=json.dumps(request).encode(),
                            capture_output=True, timeout=60, check=True)
    check(not output.stderr and b"SYNTHETIC-" not in output.stdout)
    result = json.loads(output.stdout)["result"]
    if not operation:
        return [tool["name"] for tool in result["tools"]]
    return json.loads(result["content"][0]["text"])["status"]


def exercise(key):
    password = secrets.token_urlsafe(36)
    database = create_database(io.BytesIO(), password=password, keyfile=io.BytesIO(key) if key else None)
    database.kdbx.header.value.minor_version = 1
    database.root_group.uuid = uuid.uuid4()
    group = database.add_group(database.root_group, "Test")
    entry = database.add_entry(group, "Demo", "", "SYNTHETIC-" + secrets.token_hex(18))
    data = io.BytesIO()
    database.save(data)
    blob = data.getvalue()
    revision = hashlib.sha256(blob).hexdigest()
    SNAPSHOT.write_bytes(blob)
    (BASE / "binding.json").write_text(json.dumps({"Digest": revision}))
    control("prepare")
    with tempfile.TemporaryDirectory(dir="/run") as temp:
        location = Path(temp) / "key"
        if key:
            location.write_bytes(key)
        path = str(location).encode() if key else b""
        control("unlock", secrets.token_hex(16).encode(), path, valid=False)
        if key:
            control("unlock", password.encode(), b"", valid=False)
        control("unlock", password.encode(), path)
    check(rpc() == [])
    subprocess.run(["systemctl", "start", "kv100-bound-hub@trial"], check=True)
    time.sleep(0.3)
    check(rpc(hub=True) == [])
    control("bind", group.uuid.hex.encode())
    check("kv100_note" in rpc() and "kv100_rotate" not in rpc())
    payload = dict(vault=database.root_group.uuid.hex, group=group.uuid.hex, entry=entry.uuid.hex)
    check("kv100__kv100_note" in rpc(hub=True))
    check(rpc("inspect", hub=True, **payload) == "present")
    check(rpc("note", hub=True, **payload, revision="0" * 64) == "conflict")
    check(rpc("note", hub=True, **payload, revision=revision) == "pending_merge")
    check(SNAPSHOT.read_bytes() == blob)
    pending = list(PENDING.glob("pending-" + revision + "-*.kdbx"))
    check(len(pending) == 1)
    reopened = PyKeePass(io.BytesIO(pending[0].read_bytes()), password=password, keyfile=io.BytesIO(key) if key else None)
    check("reviewed" in reopened.entries[0].custom_properties.values())
    control("grant", b"ALLOW", args=("rotate", entry.uuid.hex))
    check(rpc() == ["kv100_inspect", "kv100_rotate"])
    control("revoke")
    check("kv100_rotate" not in rpc())
    control("unbind")
    check(rpc(hub=True) == [])
    control("lock")
    check(not Path("/run/kv100-magpie-kv100-trial-client/mcp").exists())
    subprocess.run(["systemctl", "start", "kv100-bound-hub@trial"], capture_output=True)
    for unit in (UNIT, "kv100-bound-hub@trial"):
        check(subprocess.check_output(["systemctl", "show", unit, "-p", "ActiveState", "--value"]).strip()
              in (b"inactive", b"failed"))
    SNAPSHOT.write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
    control("unlock", valid=False)
    print("PASS trial 4.1", "password+key" if key else "password", "hidden TTY, wrong inputs, auth, private Magpie, policy, stale, pending, locked hub refused, changed snapshot refused", flush=True)


def main():
    os.umask(0o077)
    check(subprocess.check_output(["systemctl", "show", UNIT, "-p", "ActiveState", "--value"]).strip()
          in (b"inactive", b"failed"))
    for key in (b"", secrets.token_bytes(32)):
        files = [SNAPSHOT, BASE / "binding.json", POLICY / "pinned", POLICY / "policy.json"]
        check(all(not item.exists() for item in files))
        previous = set(PENDING.glob("*.kdbx"))
        try:
            exercise(key)
        finally:
            subprocess.run(["systemctl", "stop", UNIT], check=True)
            for item in files + list(set(PENDING.glob("*.kdbx")) - previous):
                item.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as failure:
        trace = failure.__traceback__
        lines = []
        while trace:
            lines.append(trace.tb_lineno)
            trace = trace.tb_next
        sys.exit(f"Stopped {type(failure).__name__} at {lines}")
