import fcntl
import json
import os
import sqlite3
import subprocess
import sys
import threading
from cffi import FFI
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from copy import deepcopy

from crypto import CURVE_ORDER, digest
from protocol import ACTIONS, CALLER, CUSTOM, SIM, USE, display, parse, require, tool, wire
from server import MCP_VERSION, content, transaction

DENIED = content({"status": "denied"}, True)
VERIFIED = content({"status": "verified"})
SIMULATED = content({"status": "SIMULATION_ONLY", "unit": "TEST_POINTS",
                     "moved": 7, "ledger_version": 2})
COUNTED = content({"status": "SYNTHETIC_ONLY", "below_threshold": 2})
TOTAL = {}


def passed(case, count=1):
    TOTAL[case] = TOTAL.get(case, 0) + count


def cross_check(public_key, arguments):
    ffi = FFI()
    ffi.cdef("""
        const char *gcry_check_version(const char *);
        int gcry_sexp_new(void **, const void *, size_t, int);
        void gcry_sexp_release(void *);
        int gcry_pk_verify(void *, void *, void *);
    """)
    gcrypt = ffi.dlopen("libgcrypt.so.20")
    require(gcrypt.gcry_check_version(ffi.NULL) != ffi.NULL)

    def expression(text):
        pointer = ffi.new("void **")
        require(gcrypt.gcry_sexp_new(pointer, text.encode(), len(text), 1) == 0)
        return ffi.gc(pointer[0], gcrypt.gcry_sexp_release)

    encoded = arguments["signature"][2:]
    point = expression(f"(public-key(ecc(curve secp256k1)(q #{public_key}#)))")
    signature = expression(f"(sig-val(ecdsa(r #00{encoded[:64]}#)(s #00{encoded[64:128]}#)))")
    for suffix in (b"", b" "):
        message_hash = digest(display(arguments["approval"]) + suffix).hex()
        data = expression(f"(data(flags raw)(value #00{message_hash}#))")
        require((gcrypt.gcry_pk_verify(signature, data, point) == 0) == (suffix == b""))
        passed("libgcrypt_cross_check")


def child(stack, role, arguments=(), descriptors=()):
    process = subprocess.Popen([sys.executable, "-IBS", "/app/main.py", role, *map(str, arguments)],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, pass_fds=descriptors)

    def finish():
        process.stdin.close()
        process.stdout.close()
        if process.wait(timeout=5) != 0:
            raise RuntimeError
    stack.callback(finish)
    return process


def send(process, value):
    process.stdin.write(wire(value))
    process.stdin.flush()
    return parse(process.stdout.readline())


def initialize_state(connection, scope, allowed):
    connection.executescript("""
        CREATE TABLE grants(action TEXT PRIMARY KEY, enabled INTEGER, epoch INTEGER,
                            caller TEXT, permission TEXT, revision TEXT, signer TEXT) STRICT;
        CREATE TABLE spent(nonce TEXT PRIMARY KEY, action TEXT, complete INTEGER) STRICT;
    """)
    if SIM in allowed:
        connection.execute("""CREATE TABLE simulation (
            slot INTEGER PRIMARY KEY CHECK(slot=1), origin INTEGER NOT NULL, destination INTEGER NOT NULL,
            version INTEGER NOT NULL, CHECK(origin>=0 AND destination>=0 AND origin+destination=100)) STRICT""")
        connection.execute("INSERT INTO simulation VALUES(1,100,0,1)")
    for action in allowed:
        connection.execute("INSERT INTO grants VALUES(?,1,1,?,?,?,?)",
                           (action, CALLER, ACTIONS[action][1], scope["revision"], scope["key"]))
    connection.commit()


class Client:
    def __init__(self, stack, level, foreign=False):
        server = child(stack, "foreign" if foreign else "server", (level,), (3,))
        descriptors = (server.stdin.fileno(), server.stdout.fileno())
        self.process = child(stack, "caller", descriptors, descriptors)
        require("error" in self.rpc("tools/list", {}))
        info = self.rpc("initialize", {"protocolVersion": MCP_VERSION, "capabilities": {},
                                       "clientInfo": {"name": CALLER, "version": "1"}})
        require(info["result"]["protocolVersion"] == MCP_VERSION)
        self.encoded(b'{"jsonrpc":"2.0","method":"notifications/initialized"}' + b"\n", False)

    def encoded(self, data, reply=True):
        self.process.stdin.write((b"?" if reply else b"!") + data)
        self.process.stdin.flush()
        if reply:
            return parse(self.process.stdout.readline())

    def rpc(self, method, params):
        response = self.encoded(wire({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        require(response["id"] == 1 and response["jsonrpc"] == "2.0")
        return response

    def call(self, name, arguments):
        return self.rpc("tools/call", {"name": name, "arguments": arguments})["result"]


def completed(action):
    with transaction() as connection:
        return connection.execute("SELECT count(*) FROM spent WHERE action=? AND complete=1",
                          (action,)).fetchone()[0]


def race(clients, action, arguments, expected):
    barrier = threading.Barrier(len(clients))
    def attempt(client):
        barrier.wait(timeout=5)
        return client.call(action, arguments)
    with ThreadPoolExecutor(len(clients)) as pool:
        results = list(pool.map(attempt, clients))
    require(results.count(expected) == 1 and results.count(DENIED) == len(clients) - 1)


def denial_cases(client, reviewer, scope, foreign):
    valid = send(reviewer, [USE, "ok"])
    cross_check(scope["key"], valid)
    for field in valid["approval"]:
        tampered = deepcopy(valid)
        approval = tampered["approval"]
        if field in ("issued_at", "expires_at"):
            approval["issued_at"] -= 1
            approval["expires_at"] -= 1 if field == "issued_at" else 2
        elif field == "nonce":
            approval[field] = ("1" if approval[field][0] == "0" else "0") + approval[field][1:]
        else:
            approval[field] = True if field == "authorization_version" else "substitution"
        require(client.call(USE, tampered) == DENIED)
        passed("field_tampering")
    for case in ("foreign", "expired", "future", "long", "scope", "parameters", "wrong_domain"):
        require(client.call(USE, send(reviewer, [USE, case])) == DENIED)
        passed("signed_negative")
    signature = bytes.fromhex(valid["signature"][2:])
    recovery_byte = bytes([55 - signature[-1]])
    high_s = (CURVE_ORDER - int.from_bytes(signature[32:64])).to_bytes(32)
    for wrong in (signature[:-1] + recovery_byte, signature[:32] + high_s + recovery_byte,
                  signature[:-1], bytes(65), signature[:-1] + b"\x00"):
        require(client.call(USE, dict(valid, signature="0x" + wrong.hex())) == DENIED)
        passed("signature_negative")
    encoded = {field: scope[field] for field in ("vault", "group", "entry", "revision")}
    for name, arguments in [("kv100_use", encoded), ("kv100_use", valid), ("kv100_inspect", encoded),
                       ("sign", valid), (USE, encoded), (USE, {}), (USE, dict(valid, caller=CALLER)),
                       (USE, dict(valid, path="fixture")), (USE, dict(valid, command="fixture")),
                       (USE, dict(valid, url="fixture"))]:
        require(client.call(name, arguments) == DENIED)
        passed("bypass_negative")
    require("error" in client.rpc("sign", valid))
    require("error" in client.encoded(b'{"id":1,"id":2,"jsonrpc":"2.0","method":"tools/call"}\n'))
    require(foreign.rpc("tools/list", {})["result"] == {"tools": []})
    require(foreign.call(USE, valid) == DENIED)
    passed("protocol_and_caller", 4)
    for column, value in (("enabled", 0), ("epoch", 2), ("permission", "other"),
                          ("revision", "conflict"), ("signer", "other"), ("caller", "other")):
        with transaction() as connection:
            previous = connection.execute(f"SELECT {column} FROM grants WHERE action=?", (USE,)).fetchone()[0]
            connection.execute(f"UPDATE grants SET {column}=? WHERE action=?", (value, USE))
        require(client.call(USE, valid) == DENIED)
        with transaction() as connection:
            connection.execute(f"UPDATE grants SET {column}=? WHERE action=?", (previous, USE))
        passed("policy_negative")
    with transaction() as connection:
        require(connection.execute("SELECT count(*) FROM spent").fetchone() == (0,))
        require(client.call(USE, valid) == DENIED)
    passed("lock_timeout")
    return valid


def fail_after_reservation(client, reviewer):
    arguments = send(reviewer, [USE, "ok"])
    with transaction() as connection:
        connection.execute("""CREATE TRIGGER fault BEFORE UPDATE ON spent BEGIN
                      SELECT RAISE(ABORT, 'fixture'); END""")
    require(client.call(USE, arguments) == DENIED)
    with transaction() as connection:
        connection.execute("DROP TRIGGER fault")
        require(connection.execute("SELECT complete FROM spent WHERE nonce=?",
                           (arguments["approval"]["nonce"],)).fetchone() == (0,))
    require(client.call(USE, arguments) == DENIED)
    passed("burn_on_failure", 2)


def simulation_state():
    with transaction() as connection:
        return connection.execute("SELECT origin,destination,version FROM simulation").fetchone()


def revoke_after_insert(client, reviewer):
    for column, value in (("enabled", 0), ("epoch", 2)):
        arguments = send(reviewer, [USE, "ok"])
        with transaction() as connection:
            connection.execute(f"""CREATE TRIGGER revoke AFTER INSERT ON spent BEGIN
                           UPDATE grants SET {column}={value} WHERE action=NEW.action;
                           END""")
        require(client.call(USE, arguments) == DENIED)
        with transaction() as connection:
            connection.execute("DROP TRIGGER revoke")
            require(connection.execute(f"SELECT {column} FROM grants WHERE action=?",
                               (USE,)).fetchone() == (value,))
            require(connection.execute("SELECT complete FROM spent WHERE nonce=?",
                               (arguments["approval"]["nonce"],)).fetchone() == (0,))
            connection.execute(f"UPDATE grants SET {column}=1 WHERE action=?", (USE,))
        require(client.call(USE, arguments) == DENIED)
        passed("revoked_after_reservation", 2)


def rollback_simulation(client, reviewer):
    arguments = send(reviewer, [SIM, "ok"])
    with transaction() as connection:
        connection.execute("""CREATE TABLE fault (
            slot INTEGER REFERENCES simulation(slot) DEFERRABLE INITIALLY DEFERRED)""")
        connection.execute("""CREATE TRIGGER after_effect AFTER UPDATE ON simulation BEGIN
                      INSERT INTO fault VALUES(2); END""")
    try:
        with transaction() as connection:
            connection.execute("UPDATE simulation SET origin=93,destination=7,version=2")
            require(connection.execute("SELECT origin,destination,version FROM simulation").fetchone() == (93, 7, 2))
            require(connection.execute("PRAGMA foreign_key_check").fetchone() is not None)
    except sqlite3.IntegrityError as failure:
        require(failure.sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY)
    else:
        raise RuntimeError
    require(client.call(SIM, arguments) == DENIED)
    with transaction() as connection:
        connection.execute("DROP TRIGGER after_effect")
        require(connection.execute("SELECT count(*) FROM fault").fetchone() == (0,))
        connection.execute("DROP TABLE fault")
        require(connection.execute("SELECT complete FROM spent WHERE nonce=?",
                           (arguments["approval"]["nonce"],)).fetchone() == (0,))
    require(simulation_state() == (100, 0, 1) and completed(SIM) == 0)
    require(client.call(SIM, arguments) == DENIED)
    require(simulation_state() == (100, 0, 1))
    passed("simulation_commit_rollback", 5)
    return arguments


def simulation(clients, reviewer):
    client = clients[0]
    rolled_back = rollback_simulation(client, reviewer)
    valid = send(reviewer, [SIM, "ok"])
    for field, value in (("unit", "OTHER"), ("amount", -1), ("amount", 8),
                         ("amount", True), ("amount", "7"), ("simulation_only", False),
                         ("source", "sim:other"), ("expected_ledger_version", True)):
        tampered = deepcopy(valid)
        tampered["approval"]["parameters"][field] = value
        require(client.call(SIM, tampered) == DENIED)
        passed("simulation_parameters")
    for case in ("expired", "foreign", "wrong_domain", "parameters"):
        require(client.call(SIM, send(reviewer, [SIM, case])) == DENIED)
        passed("simulation_signed_negative")
    tampered = deepcopy(valid)
    tampered["approval"]["destination"] = "sim:other"
    require(client.call(SIM, tampered) == DENIED)
    require(client.call(USE, valid) == DENIED)
    require(client.call(SIM, send(reviewer, [USE, "ok"])) == DENIED)
    require(simulation_state() == (100, 0, 1) and completed(SIM) == 0)
    passed("simulation_scope", 4)
    other = send(reviewer, [SIM, "ok"])
    require(valid["approval"]["nonce"] != other["approval"]["nonce"])
    barrier = threading.Barrier(4)
    def attempt(pair):
        worker, arguments = pair
        barrier.wait(timeout=5)
        return worker.call(SIM, arguments)
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(attempt, zip(clients, [valid, other] * 2)))
    require(results.count(SIMULATED) == 1 and results.count(DENIED) == 3)
    require(completed(SIM) == 1 and simulation_state() == (93, 7, 2))
    require(client.call(SIM, send(reviewer, [SIM, "ok"])) == DENIED)
    passed("simulation_race_and_conflict", 6)
    return valid, other, rolled_back


def custom_task(clients, reviewer):
    client = clients[0]
    valid = send(reviewer, [CUSTOM, "ok"])
    for field, value in (("threshold", 6), ("dataset_version", True), ("task", "unknown"),
                         ("path", "fixture"), ("command", "fixture"), ("url", "fixture"),
                         ("module", "fixture"), ("arguments", [])):
        tampered = deepcopy(valid)
        tampered["approval"]["parameters"][field] = value
        require(client.call(CUSTOM, tampered) == DENIED)
        passed("custom_parameters")
    for case in ("expired", "foreign", "wrong_domain", "parameters", "scope"):
        require(client.call(CUSTOM, send(reviewer, [CUSTOM, case])) == DENIED)
        passed("custom_signed_negative")
    for action in (SIM, USE):
        require(client.call(action, valid) == DENIED)
        require(client.call(CUSTOM, send(reviewer, [action, "ok"])) == DENIED)
        passed("custom_scope", 2)
    require(client.call("count_below_threshold", valid) == DENIED)
    require(completed(CUSTOM) == 0)
    race(clients, CUSTOM, valid, COUNTED)
    require(client.call(CUSTOM, valid) == DENIED and completed(CUSTOM) == 1)
    require(simulation_state() == (93, 7, 2) and completed(USE) == 2)
    passed("custom_bypass_race_and_replay", 8)
    return valid


def run(level):
    require(level in (1, 2, 3))
    allowed = tuple(ACTIONS)[:level]
    require(digest(b"Hello World").hex() ==
            "a1de988600a42c4b4ab089b619297c17d53cffae5d5120d82d8a92d0bb3b78f2")
    require(digest(b"").hex() ==
            "5f35dce98ba4fba25530a026ed80b2cecdaa31091ba4958b99b52ea1d068adad")
    passed("personal_sign_digest_vectors", 2)
    with ExitStack() as stack:
        bundle_fd = os.memfd_create("lab", os.MFD_ALLOW_SEALING)
        stack.callback(os.close, bundle_fd)
        require(bundle_fd == 3)
        reviewer = child(stack, "reviewer")
        public_key = parse(reviewer.stdout.readline())
        with ExitStack() as making:
            scope = send(child(making, "make", descriptors=(bundle_fd,)), public_key)
        fcntl.fcntl(bundle_fd, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        reviewer.stdin.write(wire(scope))
        reviewer.stdin.flush()
        with closing(sqlite3.connect("/scratch/state.sqlite")) as connection:
            initialize_state(connection, scope, allowed)
        with ExitStack() as running:
            initial = running.enter_context(ExitStack())
            client = Client(initial, level)
            require(client.rpc("tools/list", {})["result"] ==
                    {"tools": [tool(scope, name) for name in allowed]})
            passed("mcp_catalog")
            valid = denial_cases(client, reviewer, scope, Client(running, level, True))
            fail_after_reservation(client, reviewer)
            revoke_after_insert(client, reviewer)
            require(not os.path.exists("/scratch/proof-count"))
            passed("no_unapproved_proof")
            require(client.call(USE, valid) == VERIFIED)
            require(client.call(USE, valid) == DENIED)
            passed("proof_and_replay", 2)
            initial.close()
            clients = [Client(running, level) for _ in range(4)]
            require(clients[0].call(USE, valid) == DENIED)
            passed("restart_before_fresh_approval")
            parallel = send(reviewer, [USE, "ok"])
            race(clients, USE, parallel, VERIFIED)
            require(completed(USE) == 2)
            passed("proof_race", len(clients))
            if level >= 2:
                transfers = simulation(clients, reviewer)
            if level >= 3:
                task = custom_task(clients, reviewer)
        restarted = Client(stack, level)
        require(restarted.call(USE, valid) == restarted.call(USE, parallel) == DENIED)
        require(completed(USE) == 2)
        passed("proof_restart", 2)
        if level >= 2:
            for arguments in transfers:
                require(restarted.call(SIM, arguments) == DENIED)
            require(completed(SIM) == 1 and simulation_state() == (93, 7, 2))
            passed("simulation_restart", 4)
        if level >= 3:
            require(restarted.call(CUSTOM, task) == DENIED and completed(CUSTOM) == 1)
            passed("custom_restart")
        with open("/scratch/proof-count", "rb") as counter:
            credential_uses = len(counter.read())
        require(credential_uses == completed(USE) == 2)
        passed("proof_counter")
        simulated_transfers = completed(SIM)
        custom_tasks = completed(CUSTOM)
        require(simulated_transfers == int(level >= 2) and custom_tasks == int(level >= 3))
    print(json.dumps({"round": level, "passed": TOTAL, "checks": sum(TOTAL.values()),
                      "credential_uses": credential_uses, "simulated_transfers": simulated_transfers,
                      "custom_tasks": custom_tasks,
                      "result": "PASS"}, sort_keys=True))
