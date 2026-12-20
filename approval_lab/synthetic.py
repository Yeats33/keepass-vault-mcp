import ast
import base64
import contextlib
import fcntl
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sys
import uuid

from lxml import etree
from pykeepass import PyKeePass, create_database
from pykeepass.kdbx_parsing import common

from protocol import parse, require, wire

SOURCE_SHA256 = "3ee89dc3728ab6d3382d51cdb95d26f6651ba8bd079d2b7c78fc43d563fb223b"
LIMIT = 16 * 1024 * 1024
BUNDLE_FD = 3
SCOPE_SIZE = 512
MASTER_SIZE = 64
VERIFIER_OFFSET = SCOPE_SIZE + MASTER_SIZE
VERIFIER_SIZE = 32
DATABASE_OFFSET = VERIFIER_OFFSET + VERIFIER_SIZE
PROOF = b"kv100-local-synthetic-proof"


def load_vault_functions():
    with open("/app/vault.source", "rb") as source:
        code = source.read()
    require(hashlib.sha256(code).hexdigest() == SOURCE_SHA256)
    names = {"require", "strict_xml", "strict_unprotect", "digest", "open_db",
             "schema", "active_grant", "require_grant_target", "execute", "respond"}
    nodes = [node for node in ast.parse(code).body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    require({node.name for node in nodes} == names)
    namespace = dict(base64=base64, hashlib=hashlib, hmac=hmac, io=io, etree=etree,
                     LIMIT=LIMIT, re=re, json=json,
                     MANAGE=("rotate", "delete", "rename", "clear_notes", "reset_username",
                             "disable_autotype", "remove_additions"))
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "vault.source", "exec"), namespace)
    common.XML._decode = namespace["strict_xml"]
    common.UnprotectedStream._decode = namespace["strict_unprotect"]
    return namespace


def create():
    public_key = parse(sys.stdin.buffer.readline())
    require(re.fullmatch("04[0-9a-f]{128}", public_key))
    master = secrets.token_hex(32)
    password = secrets.token_urlsafe(32)
    database = create_database(io.BytesIO(), password=master)
    database.root_group.uuid = uuid.uuid4()
    group = database.add_group(database.root_group, "Lab")
    group.uuid = uuid.uuid4()
    entry = database.add_entry(group, "Synthetic", "fixture", password, url="https://proof.invalid/")
    entry.uuid = uuid.uuid4()
    stream = io.BytesIO()
    database.save(stream)
    blob = stream.getvalue()
    scope = dict(key=public_key, vault=database.root_group.uuid.hex, group=group.uuid.hex,
                 entry=entry.uuid.hex, revision=hashlib.sha256(blob).hexdigest())
    verifier = hmac.digest(password.encode(), PROOF, "sha256")
    bundle = wire(scope).ljust(SCOPE_SIZE) + master.encode() + verifier + blob
    require(len(wire(scope)) <= SCOPE_SIZE and os.write(BUNDLE_FD, bundle) == len(bundle))
    sys.stdout.buffer.write(wire(scope))


def scope_from_fd():
    required_seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    require(fcntl.fcntl(BUNDLE_FD, fcntl.F_GET_SEALS) == required_seals)
    return parse(os.pread(BUNDLE_FD, SCOPE_SIZE, 0))


def use(scope, recheck):
    namespace = load_vault_functions()
    target = {field: scope[field] for field in ("entry", "group")}
    policy = {"mode": "fixture", "vault": scope["vault"], "target": target, "synthetic": True}

    def authorize(identity):
        require(identity is token)
        recheck()
        return policy, {"group": scope["group"]}, ["use"]

    def fetch(mode):
        require(mode == "fixture")
        blob = os.pread(BUNDLE_FD, LIMIT, DATABASE_OFFSET)
        require(namespace["digest"](blob) == scope["revision"])
        return blob

    def verifier(name):
        require(name == "verifier")
        with open("/scratch/proof-count", "ab") as counter:
            require(counter.write(b".") == 1)
        return os.pread(BUNDLE_FD, VERIFIER_SIZE, VERIFIER_OFFSET)

    def unlock_database(blob):
        master = os.pread(BUNDLE_FD, MASTER_SIZE, SCOPE_SIZE).decode()
        return PyKeePass(io.BytesIO(blob), password=master)

    class Config:
        def __truediv__(self, name):
            require(name == "verifier")
            return name

    token = object()
    namespace.update(lock=contextlib.nullcontext, authorize=authorize, fetch=fetch,
                     unlock_database=unlock_database, CONFIG=Config(), read=verifier)
    fields = ("vault", "group", "entry", "revision")
    params = {"name": "kv100_use", "arguments": {field: scope[field] for field in fields}}
    reply = namespace["respond"](token, "tools/call", params)
    require(reply == {"content": [{"type": "text", "text": '{"status": "verified"}'}],
                      "isError": False})
    return {"status": "verified"}
