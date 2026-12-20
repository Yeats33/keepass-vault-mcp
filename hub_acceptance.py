import concurrent.futures
import json
import os
import pwd
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "/opt/kv100")
import operator_cli
import vault

ADD = "kv100-add"
READ = "kv100-read"
OTHER = "kv100-other"
USERS = (ADD, READ, OTHER)
LIVE = vault.ROOT / "vault.kdbx"
POLICY = vault.CONFIG / "policy.json"
PREFIX = "kv100__kv100_"
CLIENT = "/opt/kv100/private_hub.py"
SENTINELS = [b"SYNTHETIC-", b"PRIVATE KEY", b"fixture.bin"]
SAVED = []


def check(condition, label):
    if not condition:
        raise RuntimeError(label)


def system(*args):
    return subprocess.run(["systemctl", *args], capture_output=True, timeout=20, check=True).stdout.strip()


def unit(user):
    return "kv100-magpie@" + user + ".service"


def request(user, method, params):
    message = dict(jsonrpc="2.0", id=1, method=method, params=params)
    process = subprocess.run(["runuser", "-u", user, "--", "/usr/bin/python3", "-IB", CLIENT],
                             input=json.dumps(message).encode() + b"\n", capture_output=True, timeout=100)
    check(not process.stderr and not any(value in process.stdout for value in SENTINELS), "sentinel")
    answer = json.loads(process.stdout)
    check(answer["id"] == 1, "id")
    return answer


def tools(user):
    reply = request(user, "tools/list", {})
    names = [item["name"] for item in reply["result"]["tools"]]
    check(all(name.startswith(PREFIX) for name in names), "scope")
    return [name.removeprefix(PREFIX) for name in names]


def call(user, operation, status, **args):
    reply = request(user, "tools/call", {"name": PREFIX + operation, "arguments": args})
    if status == "blocked":
        check("error" in reply, "input refused")
        return
    result = reply["result"]
    body = json.loads(result["content"][0]["text"])
    check(body["status"] == status and result["isError"] == (status in ("denied", "conflict")), operation)
    if status == "saved":
        SAVED.append(body["revision"])
    return body


def verify_network():
    namespaces = {os.readlink("/proc/self/ns/net")}
    for user in USERS:
        pid = int(system("show", unit(user), "-p", "MainPID", "--value"))
        namespaces.add(os.readlink(f"/proc/{pid}/ns/net"))
        check(Path(f"/proc/{pid}").stat().st_uid == pwd.getpwnam(user).pw_uid, "uid")
        check([line.split(":")[0].strip() for line in Path(f"/proc/{pid}/net/dev").read_text().splitlines()[2:]]
              == ["lo"], "loopback only")
    check(len(namespaces) == 4, "netns")
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        attempt = pool.submit(tools, ADD)
        pid = int(system("show", unit(ADD), "-p", "MainPID", "--value"))
        observed = False
        while not attempt.done():
            lines = Path(f"/proc/{pid}/net/tcp").read_text().splitlines()[1:]
            if any(line.split()[1] == f"0100007F:{18425:04X}" and line.split()[3] == "0A" for line in lines):
                with socket.socket() as channel:
                    check(channel.connect_ex(("127.0.0.1", 18425)) != 0, "shared loopback")
                observed = True
                break
            time.sleep(0.005)
        check(attempt.result() and observed, "private listener")
    for user in (READ, OTHER, "magpie"):
        test = subprocess.run(["runuser", "-u", user, "--", "/usr/bin/python3", "-IB", "-c",
                               'import socket; socket.socket(socket.AF_UNIX).connect("/run/kv100-magpie-kv100-add/mcp")'],
                              capture_output=True)
        check(test.returncode != 0 and b"PermissionError" in test.stderr, "cross uid socket")
    print("PASS 3 distinct UID/netns, lo only, private listener observed, shared loopback and cross-UID IPC denied", flush=True)


def exercise(policy, initial):
    database = vault.open_db(initial)
    target = dict(policy["target"], vault=policy["vault"])
    entry = next(item for item in database.entries if item.uuid.hex == target["entry"])
    other = next(item for item in database.entries if item.parentgroup.uuid.hex != target["group"])
    SENTINELS.extend([entry.password.encode(), entry.get_custom_property("KPEX_PASSKEY_USER_HANDLE").encode()])
    check(request(ADD, "initialize", {})["result"]["capabilities"] == {"tools": {}}, "initialize")
    verify_network()
    check(tools(ADD) == list(vault.READ + vault.ADD) and tools(READ) == list(vault.READ) and tools(OTHER) == [],
          "discovery")
    revision = vault.digest(initial)
    check(call(READ, "inspect", "present", **target)["revision"] == revision, "revision")
    call(READ, "use", "verified", **target, revision=revision)
    call(OTHER, "inspect", "denied", **target)
    call(READ, "field", "denied", **target, revision=revision)
    call(ADD, "rotate", "denied", **target, revision=revision)
    call(ADD, "field", "blocked", **target, revision=revision, key="Password", value="SYNTHETIC-marker")
    call(READ, "field", "blocked", **target, revision=revision, agent=ADD)
    check(vault.read(LIVE) == initial, "denied writes")
    print("PASS true Magpie initialize/list, append 7, read 2, unknown 0, credential proof, denied overwrite and read-only writes", flush=True)
    group = dict(vault=target["vault"], group=target["group"])
    created = call(ADD, "create", "saved", **group, revision=revision)
    payload = dict(group, entry=created["entry"])
    check(call(READ, "inspect", "present", **payload)["revision"] == created["revision"], "created")
    result = call(ADD, "field", "saved", **payload, revision=created["revision"])
    call(ADD, "field", "conflict", **payload, revision=created["revision"])
    for action in ("note", "attachment"):
        result = call(ADD, action, "saved", **payload, revision=result["revision"])
    check(call(READ, "inspect", "present", **payload)["revision"] == result["revision"], "readback")
    updated = vault.open_db(vault.read(LIVE))
    after = next(item for item in updated.entries if item.uuid.hex == payload["entry"])
    check(sorted(after.custom_properties.values()) == ["present", "reviewed"] and after.attachments[0].data == b"reviewed",
          "saved fields")
    check(next(item for item in updated.entries if item.uuid == entry.uuid).password == entry.password, "preserved")
    print("PASS true Magpie create, field, stale conflict, note, attachment, cross-client revision readback and KDBX reopen", flush=True)
    other_args = dict(vault=target["vault"], group=other.parentgroup.uuid.hex, entry=other.uuid.hex)
    operator_cli.run("bind", OTHER, other_args["group"], "read")
    check(tools(OTHER) == ["inspect"], "other group")
    call(OTHER, "inspect", "present", **other_args)
    call(OTHER, "inspect", "denied", **target)
    call(ADD, "inspect", "denied", **other_args)
    call(ADD, "inspect", "denied", **group, entry=other.uuid.hex)
    operator_cli.run("unbind", OTHER)
    check(tools(OTHER) == [], "revoked group")
    call(OTHER, "inspect", "denied", **other_args)
    operator_cli.run("grant", ADD, "30")
    check("rotate" in tools(ADD) and "rotate" not in tools(READ), "grant")
    result = call(ADD, "rotate", "saved", **payload, revision=result["revision"])
    operator_cli.run("revoke")
    call(ADD, "rotate", "denied", **payload, revision=result["revision"])
    operator_cli.run("grant", ADD, "1")
    time.sleep(1.05)
    check("rotate" not in tools(ADD), "expired discovery")
    call(ADD, "rotate", "denied", **payload, revision=result["revision"])
    operator_cli.run("unbind", ADD)
    check(tools(ADD) == [], "unbound")
    call(ADD, "note", "denied", **payload, revision=result["revision"])
    check(result["revision"] == vault.digest(vault.read(LIVE)), "no mutation")
    print("PASS true Magpie group binding, cross-group denial, scoped rotation, revoke, expiry, unbind and stale discovery removal", flush=True)


def main():
    os.umask(0o077)
    policy = json.loads(vault.read(POLICY))
    check(policy.get("synthetic") is True and "grant" not in policy and policy["mode"] == "local", "fixture only")
    check(set(policy["agents"]) == {str(pwd.getpwnam(user).pw_uid) for user in (ADD, READ)}, "test identities")
    initial = vault.read(LIVE)
    SAVED.append(vault.digest(initial))
    check(all(system("show", unit(user), "-p", "ActiveState", "--value") == b"inactive" for user in USERS),
          "units already in use")
    try:
        system("start", *(unit(user) for user in USERS))
        time.sleep(0.3)
        exercise(policy, initial)
    finally:
        system("stop", *(unit(user) for user in USERS))
        with vault.lock():
            current = json.loads(vault.read(POLICY))
            add_uid = str(pwd.getpwnam(ADD).pw_uid)
            other_uid = str(pwd.getpwnam(OTHER).pw_uid)
            restored = dict(current, agents=dict(current["agents"]))
            grant = restored.pop("grant", None)
            check(not grant or (str(grant["uid"]) == add_uid and grant["group"] == policy["target"]["group"]
                                and grant["vault"] == policy["vault"]), "grant changed")
            other = restored["agents"].pop(other_uid, None)
            check(not other or (other["user"] == OTHER and other["role"] == "read"), "other changed")
            restored["agents"].setdefault(add_uid, policy["agents"][add_uid])
            check(restored == policy, "policy changed")
            if current != policy:
                operator_cli.save_policy(policy)
        if vault.read(LIVE) != initial:
            check(vault.digest(vault.read(LIVE)) == SAVED[-1], "concurrent writer")
            subprocess.run(["runuser", "-u", "kv100", "--", "/opt/kv100/venv/bin/python", "-IB",
                            "/opt/kv100/operator_cli.py", "restore", SAVED[-1], vault.digest(initial)],
                           capture_output=True, check=True)
        check(vault.read(LIVE) == initial and json.loads(vault.read(POLICY)) == policy, "restore")
        print("PASS temporary services stopped and synthetic baseline restored", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as failure:
        trace = failure.__traceback__
        while trace.tb_next:
            trace = trace.tb_next
        sys.exit(f"Stopped {type(failure).__name__} at line {trace.tb_lineno}")
