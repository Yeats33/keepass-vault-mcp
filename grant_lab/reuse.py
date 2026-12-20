"""只读复用 approval_lab 与 vault.py。

原文件以只读方式挂载到沙箱 /approval，加载前逐个核对 SHA-256，任何改动都会拒绝运行：
- crypto / protocol / reviewer：EIP-191 personal_sign（Keccak-256、低 s、v=27/28）与规范 JSON 展示；
- main.restrict：approval_lab 的 seccomp 隔离（禁 socket/ptrace/process_vm_*/exec 等）；
- vault.py：按 AST 只抽取纯函数（严格 XML、open_db 头部检查、semantic/serialize 往返核对、
  mutate 新增/追加/管理语义、schema 工具描述），不执行其模块级配置和服务代码。
"""
import ast
import base64
import functools
import hashlib
import hmac
import io
import json
import re
import secrets
import sys
import types
import unicodedata

ROOT = "/approval"
PINS = {
    "crypto": "5d82b7067f7c912ac47515d22c465a7fee629605954d3460bcb59420fd083e95",
    "protocol": "3e235d54774d2929e6501b0d565110327679b36de143053e0f959f2acb856966",
    "reviewer": "12819fcfc5565e6707f0c5c3289c58446f514271cc353d203923a35f0c4d2cd5",
    "main": "e2009a591d9e28ffe1d69736b37bb85f1a0403abbe4dab62bd9c0460ee35b300",
}
VAULT_SHA256 = "3ee89dc3728ab6d3382d51cdb95d26f6651ba8bd079d2b7c78fc43d563fb223b"
VAULT_FUNCTIONS = ("require", "strict_xml", "strict_unprotect", "digest", "open_db", "semantic",
                   "serialize", "normalize", "mutate", "schema")
LIMIT = 16 * 1024 * 1024


def require(ok):
    if not ok:
        raise ValueError


def pinned(path, expected):
    with open(path, "rb") as handle:
        code = handle.read()
    require(hashlib.sha256(code).hexdigest() == expected)
    return code


def module(name):
    """按钉住的哈希加载 approval_lab 模块；以原名登记，使 reviewer 的 from crypto import 生效。"""
    alias = "approval_main" if name == "main" else name
    if alias in sys.modules:
        return sys.modules[alias]
    path = f"{ROOT}/{name}.py"
    code = pinned(path, PINS[name])
    loaded = types.ModuleType(alias)
    loaded.__file__ = path
    sys.modules[alias] = loaded
    try:
        exec(compile(code, path, "exec"), loaded.__dict__)
    except BaseException:
        del sys.modules[alias]
        raise
    return loaded


def signing():
    """返回 (crypto, protocol, reviewer)。"""
    return module("crypto"), module("protocol"), module("reviewer")


def restrict(role):
    """approval_lab 原 seccomp 规则；角色名沿用原实现（test/reviewer/make/server）。"""
    module("main").restrict(role)


def vault_functions(unlock):
    """抽取 vault.py 纯函数。unlock(blob) 由调用方提供（口令或派生密钥），替换原实现中读取 /etc 的版本。"""
    from lxml import etree
    from pykeepass.kdbx_parsing import common

    code = pinned(f"{ROOT}/vault.source", VAULT_SHA256)
    nodes = [node for node in ast.parse(code).body
             if isinstance(node, ast.FunctionDef) and node.name in VAULT_FUNCTIONS]
    require(sorted(node.name for node in nodes) == sorted(VAULT_FUNCTIONS))
    namespace = dict(base64=base64, hashlib=hashlib, hmac=hmac, io=io, json=json, re=re, etree=etree,
                     secrets=secrets, unicodedata=unicodedata, LIMIT=LIMIT,
                     ADD=("create", "field", "note", "attachment", "version"), unlock_database=unlock)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "vault.source", "exec"), namespace)
    common.XML._decode = namespace["strict_xml"]
    common.UnprotectedStream._decode = namespace["strict_unprotect"]
    return namespace


def keyed_save(database, transformed_key):
    """让 vault.serialize 中的 database.save(stream) 使用派生密钥保存：
    pykeepass 在 transformed_key 非空时不轮换 KDF 盐，因此无需口令也不改变派生密钥。"""
    database.save = functools.partial(type(database).save, database, transformed_key=transformed_key)
    return database
