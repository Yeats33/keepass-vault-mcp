"""合成 KDBX 生成进程（短生命周期、mlockall、seccomp make 角色）。

- 主密码与条目口令随机生成，只经私有管道交给测试控制端（扮演主人与测试判定方）；
- 服务只拿到密封 memfd 包：非秘密范围信息 + 每个条目的 HMAC 校验值 + 已加密 KDBX；
- 条目：绑定组内 3 个候选白名单条目、1 个不在白名单的条目；另一组 1 个条目。URL 统一为
  https://proof.invalid/，校验值沿用 approval_lab：HMAC-SHA256(条目口令, kv100-local-synthetic-proof)。
"""
import hashlib
import hmac
import io
import json
import os
import secrets
import struct
import sys
import uuid

import reuse
import secure

PROOF = b"kv100-local-synthetic-proof"
HEADER = struct.Struct("<II")
URL = "https://proof.invalid/"


def make():
    secure.harden_process()
    reuse.require(secure.lock_all())
    config = json.loads(sys.stdin.buffer.readline())
    bundle = config["bundle_fd"]
    from pykeepass import create_database
    reuse.restrict("make")
    master = secrets.token_urlsafe(32)
    database = create_database(io.BytesIO(), password=master)
    database.root_group.uuid = uuid.uuid4()
    group = database.add_group(database.root_group, "Lab")
    group.uuid = uuid.uuid4()
    other = database.add_group(database.root_group, "Other")
    other.uuid = uuid.uuid4()
    passwords = {}

    def entry(parent, title):
        password = secrets.token_urlsafe(32)
        created = database.add_entry(parent, title, "fixture-" + secrets.token_hex(4), password, url=URL)
        created.uuid = uuid.uuid4()
        passwords[created.uuid.hex] = password
        return created.uuid.hex

    candidates = sorted(entry(group, f"Synthetic-{index}") for index in range(3))
    unlisted = entry(group, "Synthetic-unlisted")
    outside = entry(other, "Synthetic-outside")
    stream = io.BytesIO()
    database.save(stream)
    blob = stream.getvalue()
    scope = {"vault": database.root_group.uuid.hex, "group": group.uuid.hex, "other_group": other.uuid.hex,
             "candidates": candidates, "unlisted": unlisted, "outside": outside,
             "revision": hashlib.sha256(blob).hexdigest(),
             "verifiers": {name: hmac.digest(value.encode(), PROOF, "sha256").hex()
                           for name, value in passwords.items()}}
    encoded = json.dumps(scope, sort_keys=True).encode()
    payload = HEADER.pack(len(encoded), len(blob)) + encoded + blob
    reuse.require(os.pwrite(bundle, payload, 0) == len(payload))
    os.close(bundle)
    sys.stdout.write(json.dumps({"scope": scope, "secrets": {"master": master, "entries": passwords},
                                 "memory": secure.process_evidence()}) + "\n")
    sys.stdout.flush()


def load(descriptor):
    """服务端读取密封包：核对四种封印齐全后才信任其内容。"""
    import fcntl
    seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    reuse.require(fcntl.fcntl(descriptor, fcntl.F_GET_SEALS) == seals)
    scope_length, blob_length = HEADER.unpack(os.pread(descriptor, HEADER.size, 0))
    scope = json.loads(os.pread(descriptor, scope_length, HEADER.size))
    blob = os.pread(descriptor, blob_length, HEADER.size + scope_length)
    reuse.require(len(blob) == blob_length and hashlib.sha256(blob).hexdigest() == scope["revision"])
    return scope, blob
