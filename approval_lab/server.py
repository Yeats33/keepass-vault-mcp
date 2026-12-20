import json
import re
import sqlite3
import sys
import time
from contextlib import contextmanager, closing

import synthetic
from crypto import verify
from protocol import ACTIONS, CALLER, CUSTOM, SIM, USE, display, fresh, parse, require, tool, wire, validate

STATE_URI = "file:/scratch/state.sqlite?mode=rw"
MCP_VERSION = "2025-03-26"


@contextmanager
def transaction():
    with closing(sqlite3.connect(STATE_URI, uri=True, timeout=1)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA synchronous=FULL")
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            yield connection


def check_grant(connection, scope, caller, action, approval):
    grant = connection.execute("SELECT enabled, epoch, caller, permission, revision, signer "
                       "FROM grants WHERE action=?", (action,)).fetchone()
    require(caller == CALLER)
    require(grant == (1, approval["authorization_version"], caller, ACTIONS[action][1],
                      scope["revision"], scope["key"]))
    fresh(approval)


def perform(action, approval, connection, scope, recheck):
    if action == USE:
        return synthetic.use(scope, recheck)
    if action == SIM:
        params = approval["parameters"]
        amount = params["amount"]
        version = params["expected_ledger_version"]
        require(type(amount) is int and 0 < amount <= 10)
        changed = connection.execute(
            "UPDATE simulation SET origin=origin-?, destination=destination+?, version=version+1 "
            "WHERE slot=1 AND version=? AND origin>=?",
            (amount, amount, version, amount))
        require(changed.rowcount == 1)
        return {"status": "SIMULATION_ONLY", "unit": "TEST_POINTS",
                "moved": amount, "ledger_version": version + 1}
    if action == CUSTOM:
        params = approval["parameters"]
        require(params["task"] == "count_below_threshold" and params["dataset_version"] == 1)
        inventory = (2, 8, 3, 5, 11)
        return {"status": "SYNTHETIC_ONLY", "below_threshold":
                sum(quantity < params["threshold"] for quantity in inventory)}
    raise ValueError


def call(params, caller, scope, allowed):
    require(set(params) == {"name", "arguments"})
    action, arguments = params["name"], params["arguments"]
    require(action in allowed and set(arguments) == {"approval", "signature"})
    approval, signature = arguments["approval"], arguments["signature"]
    validate(scope, action, approval)
    require(re.fullmatch("0x[0-9a-f]{130}", signature))
    verify(bytes.fromhex(scope["key"]), display(approval), bytes.fromhex(signature[2:]))
    deadline = time.monotonic() + (approval["expires_at"] - time.time())
    nonce = approval["nonce"]
    with transaction() as connection:
        check_grant(connection, scope, caller, action, approval)
        connection.execute("INSERT INTO spent VALUES (?, ?, 0)", (nonce, action))
    with transaction() as connection:
        def recheck():
            require(time.monotonic() < deadline)
            check_grant(connection, scope, caller, action, approval)

        recheck()
        require(connection.execute("UPDATE spent SET complete=1 WHERE nonce=? AND action=? AND complete=0",
                           (nonce, action)).rowcount == 1)
        result = perform(action, approval, connection, scope, recheck)
        recheck()
    return result


def content(result, error=False):
    return {"content": [{"type": "text", "text": json.dumps(result)}], "isError": error}


def serve(role):
    scope = synthetic.scope_from_fd()
    caller = CALLER if role == "server" else "lab:client:untrusted"
    allowed = tuple(ACTIONS)[:int(sys.argv[2])]
    stage = "new"
    while line := sys.stdin.buffer.readline(16385):
        if len(line) > 16384 or not line.endswith(b"\n"):
            return
        reply = {"jsonrpc": "2.0", "id": None}
        try:
            request = parse(line)
            require(type(request) is dict and request["jsonrpc"] == "2.0")
            if "id" not in request:
                if stage == "init" and request == {
                        "jsonrpc": "2.0", "method": "notifications/initialized"}:
                    stage = "ready"
                continue
            require(type(request["id"]) is int and 0 <= request["id"] < 2**53)
            reply["id"] = request["id"]
            require(set(request) == {"jsonrpc", "id", "method", "params"})
            method, params = request["method"], request["params"]
            require(type(params) is dict)
            if stage == "new" and method == "initialize":
                require(params["protocolVersion"] == MCP_VERSION)
                stage = "init"
                result = {"protocolVersion": MCP_VERSION, "capabilities": {"tools": {}},
                          "serverInfo": {"name": "kv100-offline-lab", "version": "1.0"}}
            elif stage == "ready" and method == "tools/list" and params == {}:
                visible = allowed if caller == CALLER else ()
                result = {"tools": [tool(scope, action_name) for action_name in visible]}
            elif stage == "ready" and method == "tools/call":
                try:
                    result = content(call(params, caller, scope, allowed))
                except Exception:
                    result = content({"status": "denied"}, True)
            else:
                raise ValueError
            reply["result"] = result
        except Exception:
            reply["error"] = {"code": -32600, "message": "Denied"}
        sys.stdout.buffer.write(wire(reply))
        sys.stdout.buffer.flush()
