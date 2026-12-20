import json
import re
import time

CALLER = "lab:client:fixed-stdio"
USE = "kv100_approved_use"
SIM = "kv100_simulate_transfer"
CUSTOM = "kv100_allowlisted_task"
ACTIONS = {
    USE: ("lab.credential.v1", "credential.local_proof.once", "synthetic-entry",
          {"purpose": "offline-hmac-check"}),
    SIM: ("lab.simulation.finance.v1", "simulation.transfer.once", "sim:slot-b",
          {"simulation_only": True, "source": "sim:slot-a", "unit": "TEST_POINTS",
           "amount": 7, "expected_ledger_version": 1}),
    CUSTOM: ("lab.custom.v1", "fixture.inventory.count.once", "sim:inventory-a",
             {"task": "count_below_threshold", "dataset_version": 1, "threshold": 5}),
}


def require(ok):
    if not ok:
        raise ValueError


def unique(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def invalid(_):
    raise ValueError


def parse(encoded):
    return json.loads(encoded.decode("utf-8"), object_pairs_hook=unique,
                      parse_float=invalid, parse_constant=invalid)


def wire(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"


def display(value):
    return json.dumps(value, sort_keys=True, indent=2, allow_nan=False).encode("ascii")


def statement(scope, action, issued, expires, nonce):
    domain, right, destination, params = ACTIONS[action]
    return {
        "domain": domain, "audience": "lab:kv100:offline-only",
        "caller": CALLER, "approver": "lab:reviewer:01",
        "approver_key": scope["key"], "authorization_version": 1,
        "vault": scope["vault"], "group": scope["group"], "entry": scope["entry"],
        "revision": scope["revision"], "destination": destination,
        "operation": action, "parameters": params.copy(), "permission": right,
        "issued_at": issued, "expires_at": expires, "nonce": nonce,
    }


def validate(scope, action, approval):
    issued, expires, nonce = (approval[field] for field in ("issued_at", "expires_at", "nonce"))
    require(type(issued) is type(expires) is int and 0 < expires - issued <= 60)
    require(re.fullmatch("[0-9a-f]{64}", nonce))
    require(display(approval) == display(statement(scope, action, issued, expires, nonce)))
    fresh(approval)


def fresh(approval):
    require(approval["issued_at"] <= time.time() < approval["expires_at"])


def closed(properties):
    return {"type": "object", "properties": properties,
            "required": list(properties), "additionalProperties": False}


def tool(scope, name):
    example = statement(scope, name, 0, 0, "")
    fields = {field: {"const": value} for field, value in example.items()}
    fields.update(issued_at={"type": "integer"}, expires_at={"type": "integer"},
                  nonce={"type": "string", "pattern": "^[0-9a-f]{64}$"})
    return {"name": name, "description": "OFFLINE SYNTHETIC ONLY. One signed approval.",
            "inputSchema": closed({"approval": closed(fields),
                                   "signature": {"type": "string", "pattern": "^0x[0-9a-f]{130}$"}})}
