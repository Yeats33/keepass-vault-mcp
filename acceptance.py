import concurrent.futures
import json
import multiprocessing
import os
import pwd
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault
import operator_cli
from Cryptodome.PublicKey import ECC

ADD = "kv100-add"
READ = "kv100-read"
UNKNOWN = "kv100-other"
LIVE = vault.ROOT / "vault.kdbx"
POLICY = vault.CONFIG / "policy.json"
SENSITIVE = []


def check(condition, stage):
    if not condition:
        raise SystemExit("Failed " + stage)


def request(user, operation=None, **args):
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    if operation:
        message.update(method="tools/call", params={"name": "kv100_" + operation, "arguments": args})
    result = subprocess.run(["runuser", "-u", user, "--", "/usr/bin/python3", "-I", "/opt/kv100/bridge.py", "private"],
                            input=json.dumps(message).encode() + b"\n", capture_output=True, timeout=50)
    check(not result.stderr and not any(value in result.stdout for value in SENSITIVE), "leak guard")
    answer = json.loads(result.stdout)
    if "error" in answer:
        return {"status": "transport_denied"}
    if not operation:
        return [tool["name"].removeprefix("kv100_") for tool in answer["result"]["tools"]]
    return json.loads(answer["result"]["content"][0]["text"])


def restore(previous):
    result = subprocess.run(["runuser", "-u", "kv100", "--", "/opt/kv100/venv/bin/python", "-IB",
                             "/opt/kv100/operator_cli.py", "restore", vault.digest(vault.read(LIVE)), previous],
                            capture_output=True)
    check(result.returncode == 0 and vault.digest(vault.read(LIVE)) == previous, "restore")


def validate_passkey(entry):
    private = entry.get_custom_property("KPEX_PASSKEY_PRIVATE_KEY_PEM")
    check(ECC.import_key(private).has_private() and entry.is_custom_property_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM"),
          "protected passkey")
    check(entry.get_custom_property("KPEX_PASSKEY_RELYING_PARTY") == "proof.invalid"
          and entry.get_custom_property("KPEX_PASSKEY_USERNAME") == entry.username
          and entry.attachments[0].data == entry.password.encode() and entry.history[0].password == entry.password
          and entry._element.findtext("FutureExtension") == entry.password, "preservation")


def local(policy, blob, args):
    database = vault.open_db(blob)
    entry = next(item for item in database.entries if item.uuid.hex == args["entry"])
    other = next(item for item in database.entries if item.parentgroup.uuid.hex != args["group"])
    validate_passkey(entry)
    SENSITIVE.extend([entry.password.encode(), b"SYNTHETIC-", b"PRIVATE KEY", vault.read(vault.CONFIG / "unlock"),
                      entry.get_custom_property("KPEX_PASSKEY_USER_HANDLE").encode()])
    check(request(UNKNOWN) == [] and request(UNKNOWN, "inspect", **args)["status"] == "denied", "unknown")
    check(request("magpie") == {"status": "transport_denied"}, "shared")
    check(request(READ) == list(vault.READ) and request(ADD) == list(vault.READ + vault.ADD), "discovery")
    check(request(READ, "inspect", **args)["status"] == "present", "read")
    revision = vault.digest(blob)
    change = dict(args, revision=revision)
    check(request(READ, "use", **change)["status"] == "verified", "proof")
    for user, action, payload in [(READ, "note", change), (ADD, "rotate", change),
                                  (ADD, "inspect", dict(args, entry=other.uuid.hex)),
                                  (ADD, "inspect", dict(args, vault="0" * 32)),
                                  (ADD, "inspect", dict(args, group=other.parentgroup.uuid.hex)),
                                  (ADD, "field", dict(change, key="pAssword", value=entry.password)),
                                  (ADD, "version", dict(change, origin=other.uuid.hex)),
                                  (ADD, "attachment", dict(change, name="fixture.bin")),
                                  (ADD, "use", dict(change, url=entry.password)),
                                  (ADD, "note", dict(change, agent=READ, value="{REF:P}"))]:
        check(request(user, action, **payload)["status"] == "denied", "negative " + action)
    check(vault.read(LIVE) == blob, "no changes")
    print("PASS discovery, proof, unknown, forged, read, group, vault, aliases, injection", flush=True)
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        statuses = list(pool.map(lambda _: request(ADD, "field", **change)["status"], range(2)))
    check(sorted(statuses) == ["conflict", "saved"], "race")
    for operation in ("note", "attachment", "version", "create"):
        payload = dict(args, revision=vault.digest(vault.read(LIVE)))
        if operation == "create":
            del payload["entry"]
        result = request(ADD, operation, **payload)
        check(result["status"] == "saved" and result["revision"] == vault.digest(vault.read(LIVE)), operation)
    updated = vault.open_db(vault.read(LIVE))
    after = next(item for item in updated.entries if item.uuid == entry.uuid)
    validate_passkey(after)
    check(entry.custom_properties.items() <= after.custom_properties.items()
          and len(after.attachments) == 2 and after.attachments[1].data == b"reviewed"
          and after.password == entry.password and after.url == entry.url and after.notes == entry.notes
          and len(after.custom_properties) == len(entry.custom_properties) + 2
          and sum(item.custom_properties.get("KV100-Origin") == entry.uuid.hex for item in updated.entries) == 1,
          "append only")
    print("PASS race, stale, field, note, attachment, version, create, passkey round trip", flush=True)
    created = dict(args, entry=result["entry"])
    operator_cli.run("grant", ADD, "30")
    check("rotate" in request(ADD) and "rotate" not in request(READ), "grant")
    for operation in ("rename", "rotate", "clear_notes", "reset_username", "disable_autotype",
                      "remove_additions", "delete"):
        result = request(ADD, operation, **created, revision=result["revision"])
        check(result["status"] == "saved", operation)
    operator_cli.run("revoke")
    check("rotate" not in request(ADD), "revoke")
    operator_cli.run("grant", ADD, "1")
    time.sleep(1.1)
    check("rotate" not in request(ADD) and request(ADD, "rotate", **change)["status"] == "denied", "expiry")
    operator_cli.run("unbind", ADD)
    check(request(ADD) == [] and request(ADD, "inspect", **args)["status"] == "denied", "revoked")
    operator_cli.save_policy(policy)
    restore(revision)
    print("PASS bounded management, revoke, expiry, unbind, validated rollback", flush=True)


def race_work(call):
    return vault.execute(*call)["status"]


def isolated(policy, blob, args):
    with tempfile.TemporaryDirectory() as folder:
        vault.ROOT = Path(folder)
        vault.CONFIG = Path(folder)
        vault.atomic(vault.CONFIG / "unlock", SENSITIVE[3])
        remote = vault.ROOT / "remote.kdbx"
        vault.atomic(remote, blob)
        policy = dict(policy, mode="fixture")
        vault.atomic(vault.CONFIG / "policy.json", json.dumps(policy).encode())
        uid = pwd.getpwnam(ADD).pw_uid
        params = dict(name="kv100_field", arguments=dict(args, revision=vault.digest(blob)))
        call = (uid, "tools/call", params)
        check(vault.fetch("fixture") == blob and race_work(call) == "pending_merge", "rclone")
        pending = list(vault.ROOT.glob("pending-*.kdbx"))
        check(len(pending) == 1 and vault.read(remote) == blob and vault.open_db(vault.read(pending[0])), "pending")
        with patch.object(vault, "fetch", side_effect=[blob, vault.read(pending[0])]):
            check(race_work(call) == "conflict", "remote conflict")
        remote.unlink()
        for state in ("missing", "symlink", "corrupt"):
            if state == "symlink":
                remote.symlink_to(pending[0])
            if state == "corrupt":
                remote.unlink()
                vault.atomic(remote, SENSITIVE[0])
            error = vault.respond(*call)
            check(error["isError"] and SENSITIVE[0] not in json.dumps(error).encode(), state)
        print("PASS real rclone local read, encrypted pending, simulated drift, unavailable, symlink, corrupt", flush=True)
        live = vault.ROOT / "vault.kdbx"
        vault.atomic(live, blob)
        policy["mode"] = "local"
        vault.atomic(vault.CONFIG / "policy.json", json.dumps(policy).encode(), True)
        with patch.object(os, "replace", side_effect=OSError(SENSITIVE[0])):
            error = vault.respond(*call)
            check(error["isError"] and SENSITIVE[0] not in json.dumps(error).encode() and vault.read(live) == blob,
                  "failed replacement")
        for invalid in [b"invalid", blob[:8] + bytes.fromhex("02000400") + blob[12:]]:
            try:
                vault.open_db(invalid)
            except ValueError:
                continue
            raise SystemExit("Unsupported format accepted")
        database = vault.open_db(blob)
        database.kdbx.header.value.minor_version = 1
        check(vault.open_db(vault.serialize(database)).version == (4, 1), "KDBX 4.1")
        print("PASS synthetic KDBX 4.1 round trip", flush=True)
        original = database.entries[0]
        original.notes = "{REF:P@I:00000000000000000000000000000000}"
        try:
            vault.mutate(database, original.parentgroup, original, "note")
        except ValueError:
            pass
        else:
            raise SystemExit("Unsafe reference accepted")
        print("PASS unsupported formats and indirect references refused", flush=True)
        check(vault.respond(uid, "tools/list", {"agent": READ}) == {"tools": []}, "forged discovery")
        damaged = vault.ROOT / ("backup-" + vault.digest(blob) + ".kdbx")
        vault.atomic(damaged, b"damaged", True)
        check(vault.respond(*call)["isError"] and vault.read(live) == blob, "backup checksum")
        damaged.unlink()
        print("PASS forged discovery and damaged backup refused", flush=True)
        with multiprocessing.get_context("fork").Pool(2) as pool:
            check(sorted(pool.map(race_work, [call, call])) == ["conflict", "saved"], "flock")
        print("PASS injected commit failure, interprocess flock and revision guard", flush=True)


def main():
    os.umask(0o077)
    policy = json.loads(vault.read(POLICY))
    check(policy.get("synthetic") is True and "grant" not in policy and policy["mode"] == "local", "fixture only")
    blob = vault.read(LIVE)
    args = dict(policy["target"], vault=policy["vault"])
    try:
        local(policy, blob, args)
    finally:
        operator_cli.save_policy(policy)
    isolated(policy, blob, args)


if __name__ == "__main__":
    try:
        main()
    except Exception as failure:
        sys.exit("Stopped " + type(failure).__name__)
