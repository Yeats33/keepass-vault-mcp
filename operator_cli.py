import getpass
import grp
import hmac
import io
import json
import os
import pwd
import re
import secrets
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault
from Cryptodome.PublicKey import ECC
from lxml import etree
from pykeepass import create_database


def configure(name, value, replace=False):
    dest = vault.CONFIG / name
    vault.atomic(dest, value, replace)
    os.chown(dest, 0, grp.getgrnam("kv100").gr_gid)
    os.chmod(dest, 0o640)


def save_policy(policy, replace=True):
    configure("policy.json", json.dumps(policy).encode(), replace)


def binding(user, group, role):
    account = pwd.getpwnam(user)
    vault.require(account.pw_uid not in (0, vault.MAGPIE, pwd.getpwnam("kv100").pw_uid))
    vault.require(user in grp.getgrnam("kv100-ipc").gr_mem and role in ("read", "append"))
    vault.require(re.fullmatch("[a-f0-9]{32}", group))
    return str(account.pw_uid), {"user": user, "group": group, "role": role}


def fixture():
    unlock = secrets.token_urlsafe(48)
    configure("unlock", unlock.encode())
    database = create_database(io.BytesIO(), password=unlock)
    database.root_group.uuid = uuid.uuid4()
    group = database.add_group(database.root_group, "Synthetic")
    other = database.add_group(database.root_group, "Other")
    sentinel = "SYNTHETIC-" + secrets.token_hex(24)
    entry = database.add_entry(group, "Demo", sentinel, sentinel, url="https://proof.invalid/", notes=sentinel)
    entry.autotype_enabled = False
    database.add_entry(other, "Demo", "", secrets.token_hex(32))
    fields = {"PRIVATE_KEY_PEM": ECC.generate(curve="P-256").export_key(format="PEM", use_pkcs8=True),
              "RELYING_PARTY": "proof.invalid", "USERNAME": sentinel, "CREDENTIAL_ID": secrets.token_urlsafe(32),
              "USER_HANDLE": secrets.token_urlsafe(16), "FLAG_BE": "1", "FLAG_BS": "0", "PRF": secrets.token_urlsafe(32)}
    for key, value in fields.items():
        entry.set_custom_property("KPEX_PASSKEY_" + key, value, protect=True)
    entry.add_attachment(database.add_binary(sentinel.encode()), "fixture.bin")
    etree.SubElement(entry._element, "FutureExtension", kind="opaque").text = sentinel
    entry.save_history()
    entry.set_custom_property("after-history", sentinel, protect=True)
    blob = vault.serialize(database)
    configure("verifier", hmac.digest(sentinel.encode(), b"kv100-local-synthetic-proof", "sha256"))
    dest = vault.ROOT / "vault.kdbx"
    vault.atomic(dest, blob)
    os.chown(dest, pwd.getpwnam("kv100").pw_uid, grp.getgrnam("kv100").gr_gid)
    scope = group.uuid.hex
    policy = {"vault": database.root_group.uuid.hex, "mode": "local", "synthetic": True,
              "target": {"entry": entry.uuid.hex, "group": scope},
              "agents": dict([binding("kv100-add", scope, "append"), binding("kv100-read", scope, "read")])}
    save_policy(policy, False)


def restore(expected, revision):
    vault.require(os.getuid() == pwd.getpwnam("kv100").pw_uid)
    vault.require(re.fullmatch("[a-f0-9]{64}", revision))
    with vault.lock():
        policy = json.loads(vault.read(vault.CONFIG / "policy.json"))
        vault.require(policy["mode"] == "local")
        dest = vault.ROOT / "vault.kdbx"
        current = vault.read(dest)
        vault.require(vault.digest(current) == expected)
        previous = vault.read(vault.ROOT / ("backup-" + revision + ".kdbx"))
        vault.require(vault.digest(previous) == revision)
        database = vault.open_db(previous)
        vault.require(database.root_group.uuid.hex == policy["vault"])
        vault.backup(current)
        vault.atomic(dest, previous, True, lambda: vault.require(vault.read(dest) == current))
        vault.require(vault.read(dest) == previous)


def run(action, *args):
    os.umask(0o077)
    if action == "restore":
        return restore(*args)
    vault.require(os.getuid() == 0)
    if action == "fixture":
        return fixture()
    if action == "init":
        mode, identifier = args
        vault.require(mode in ("drive", "local") and re.fullmatch("[a-f0-9]{32}", identifier))
        vault.require(sys.stdin.isatty() and sys.stderr.isatty())
        password = getpass.getpass()
        vault.require(password and password == getpass.getpass("Repeat: "))
        configure("unlock", password.encode())
        return save_policy({"mode": mode, "vault": identifier, "agents": {}}, False)
    with vault.lock():
        policy = json.loads(vault.read(vault.CONFIG / "policy.json"))
        policy.pop("grant", None)
        if action == "bind":
            uid, record = binding(*args)
            policy["agents"][uid] = record
        elif action == "unbind":
            policy["agents"].pop(str(pwd.getpwnam(args[0]).pw_uid))
        elif action == "grant":
            vault.require(len(args) == 4)
            user, seconds, operation, entry = args
            uid = pwd.getpwnam(user).pw_uid
            record = policy["agents"][str(uid)]
            seconds = int(seconds)
            vault.require(record["user"] == user and 1 <= seconds <= 900)
            vault.require(operation in vault.MANAGE)
            vault.require(re.fullmatch("[0-9a-f]{32}", entry))
            policy["grant"] = {"uid": uid, "group": record["group"], "vault": policy["vault"],
                               "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                               "until": time.clock_gettime(time.CLOCK_BOOTTIME) + seconds,
                               "operation": operation, "entry": entry}
        else:
            vault.require(action == "revoke")
        save_policy(policy)


if __name__ == "__main__":
    try:
        run(*sys.argv[1:])
    except Exception:
        sys.exit("Operation refused")
