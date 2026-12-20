import hashlib
import http.client
import json
import re
import subprocess
import sys
from pathlib import Path

BASE = Path("/var/lib/magpie/.config/magpie")
BACKUP = Path("/var/backups/kv100")
COMMAND = ["runuser", "-u", "magpie", "--", "/var/lib/magpie/.local/bin/magpie", "library", "mcp"]
NAME = "kv100"


def check(condition):
    if not condition:
        raise SystemExit("Stopped on configuration mismatch")


def snapshot():
    before = json.loads((BACKUP / "before.json").read_bytes())
    check(hashlib.sha256((BACKUP / "library.json").read_bytes()).hexdigest() == before["library.json"])
    return {name: hashlib.sha256((BASE / name).read_bytes()).hexdigest() for name in before}


def invoke(*args):
    result = subprocess.run(COMMAND + list(args), capture_output=True, timeout=30)
    check(result.returncode == 0)


def audit():
    current = json.loads((BASE / "library.json").read_bytes())
    old = json.loads((BACKUP / "library.json").read_bytes())
    ours = [item for item in current["mcp"] if item["name"] == NAME]
    current["mcp"] = [item for item in current["mcp"] if item["name"] != NAME]
    print("unrelated library unchanged", current == old)
    before = json.loads((BACKUP / "before.json").read_bytes())
    print("unchanged", [name for name, digest in snapshot().items() if digest == before[name]])
    cache = "mcp-hub-servers.json"
    raw = (BASE / cache).read_bytes()
    blocks = re.split(rb',\n(?=  "[^"]+": \{)', raw)
    remaining = b",\n".join(block for block in blocks if b"kv100" not in block)
    print("unrelated hub cache unchanged", hashlib.sha256(remaining).hexdigest() == before[cache])
    print("kv100 cache tool counts", [len(record["tools"]) for key, record in json.loads(raw).items() if NAME in key])
    if ours:
        check(len(ours) == 1)
        item = ours[0]
        check(item.get("local") and item.get("agents") == [] and item.get("command") == "/usr/bin/python3"
              and item.get("args") == ["-I", "/opt/kv100/bridge.py"] and item["transport"] == "stdio")
    return ours


def probe(path, method, params, forged=False):
    conn = http.client.HTTPConnection("127.0.0.1", 3425, timeout=15)
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if forged:
        headers["X-Magpie-Agent"] = "kv100-add"
    conn.request("POST", path, json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)),
                 headers)
    response = conn.getresponse()
    check(response.status == 200)
    reply = json.load(response)
    conn.close()
    if method == "tools/list":
        tools = reply["result"]["tools"]
        check(not any(NAME in tool["name"].lower() for tool in tools))
        print(path, len(tools), "kv100 hidden")
    else:
        check("error" in reply or reply["result"].get("isError") is True)
        print(path, params["name"], "forged" if forged else "anonymous", "denied")


if __name__ == "__main__":
    action = sys.argv[1]
    if action == "add":
        check(not audit())
        check(snapshot() == json.loads((BACKUP / "before.json").read_bytes()))
        invoke("add", NAME, "agents=none", "--local", "--", "/usr/bin/python3", "-I", "/opt/kv100/bridge.py")
        registration = audit()
        check(registration)
        with (BACKUP / "registration.json").open("x") as output:
            json.dump(registration, output)
    elif action == "remove":
        initial = snapshot()
        check(audit() == json.loads((BACKUP / "registration.json").read_bytes()))
        check(initial == snapshot())
        invoke("rm", NAME)
        check(not audit())
    else:
        check(audit())
        policy = json.loads(Path("/etc/kv100/policy.json").read_bytes())
        check(policy.get("synthetic") is True)
        source = Path("/var/lib/kv100/vault.kdbx")
        revision = hashlib.sha256(source.read_bytes()).hexdigest()
        for route in ["/mcp/magpie/hub", "/mcp/magpie/hub/kv100"]:
            probe(route, "tools/list", {})
            for operation in ["inspect", "field", "note", "rotate", "use", "delete"]:
                args = dict(policy["target"], vault=policy["vault"])
                if operation != "inspect":
                    args["revision"] = "0" * 64 if operation == "note" else revision
                if operation == "delete":
                    args["group"] = "0" * 32
                for prefix in ("", "kv100__"):
                    probe(route, "tools/call", {"name": prefix + "kv100_" + operation, "arguments": args}, bool(prefix))
        check(hashlib.sha256(source.read_bytes()).hexdigest() == revision)
