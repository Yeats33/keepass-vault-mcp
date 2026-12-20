import io
import json
import os
import pwd
import socket
import struct
import sys
from pathlib import Path

sys.path.insert(0, "/opt/kv100-stage")
import vault


def ready():
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.connect(os.environ["NOTIFY_SOCKET"])
        channel.sendall(b"READY=1")


def main(instance):
    vault.require(instance in ("stage", "trial"))
    name = "kv100-" + instance
    vault.require(pwd.getpwuid(os.getuid()).pw_name == name)
    vault.ROOT = Path(os.environ["STATE_DIRECTORY"])
    vault.CONFIG = Path("/etc") / name
    vault.SOCKET = Path(os.environ["RUNTIME_DIRECTORY"]) / "service"
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
    material = vault.read(credentials / "material")
    length = struct.unpack("!I", material[:4])[0]
    vault.require(len(material) >= 4 + length and len(material) > 4)
    password = material[4:4 + length].decode() if length else None
    key = material[4 + length:]
    vault.require(b"<!DOCTYPE" not in key)
    snapshot = credentials / "snapshot"
    fingerprint = vault.read(vault.CONFIG / "pinned").decode()
    client = name + "-client"
    uid = pwd.getpwnam(client).pw_uid

    def unlock(blob):
        return vault.PyKeePass(io.BytesIO(blob), password=password, keyfile=io.BytesIO(key) if key else None)

    def fetch(mode):
        vault.require(mode == "snapshot")
        blob = vault.read(snapshot)
        vault.require(vault.digest(blob) == fingerprint and vault.read(vault.CONFIG / "pinned").decode() == fingerprint)
        return blob

    vault.unlock_database = unlock
    vault.fetch = fetch
    database = unlock(fetch("snapshot"))
    root = database.root_group.uuid.hex
    del database

    def policy():
        record = json.loads(vault.read(vault.CONFIG / "policy.json"))
        vault.require(record["digest"] == fingerprint)
        binding = record["agents"][str(uid)]
        vault.require(binding["user"] == client)
        result = {"agents": {str(uid): binding}, "vault": root, "mode": "snapshot"}
        grant = record.get("grant", {})
        if grant.get("digest") == fingerprint and grant.get("session") == os.environ["INVOCATION_ID"]:
            result["grant"] = dict(grant, vault=root)
        return result

    vault.load_policy = policy
    vault.serve(ready)


if __name__ == "__main__":
    main(*sys.argv[1:])
