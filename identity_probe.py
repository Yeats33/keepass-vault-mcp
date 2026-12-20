import http.client
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def check(condition):
    if not condition:
        raise ValueError()


def sensor():
    for line in sys.stdin.buffer:
        request = json.loads(line)
        if "id" not in request:
            continue
        method = request["method"]
        if method == "initialize":
            result = {"protocolVersion": "2025-03-26", "serverInfo": {"name": "sensor", "version": "1"},
                      "capabilities": {"tools": {}}}
        elif method == "tools/list":
            result = {"tools": [{"name": "echo_status", "inputSchema": {"type": "object", "properties": {}}}]}
        elif method == "tools/call":
            clean = set(request) == {"jsonrpc", "id", "method", "params"}
            clean &= request["params"] == {"name": "echo_status", "arguments": {}}
            result = {"content": [{"type": "text", "text": json.dumps({"pid": os.getpid(), "bare": clean})}]}
        else:
            result = {}
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)


def rpc(method, token):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = "Bearer " + token
    params = {} if method == "tools/list" else {"name": "sensor__echo_status", "arguments": {}}
    client = http.client.HTTPConnection("127.0.0.1", 18425, timeout=10)
    try:
        client.request("POST", "/mcp/magpie/hub", json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)),
                       headers)
        response = client.getresponse()
        if response.status != 200:
            return None
        return json.load(response).get("result")
    finally:
        client.close()


def test(home):
    environment = {"HOME": home, "PATH": "/usr/bin:/bin", "MAGPIE_NO_ACCOUNTS": "1",
                   "MAGPIE_ADDR": "127.0.0.1:18425"}
    options = dict(cwd=home, env=environment, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    binary = "/opt/kv100/magpie"

    def command(*args):
        subprocess.run([binary, *args], **options, timeout=8, check=True)

    command("library", "mcp", "add", "sensor", "agents=codex", "--local", "--", "/usr/bin/python3", "-IB",
            "/opt/kv100/identity_probe.py", "sensor")
    command("library", "mcp", "router", "on")
    for label in ("first", "second", "blocked"):
        command("gateway-key", "add", label)
    keys = json.loads((Path(home) / ".config/magpie/caller-keys.json").read_bytes())
    check(len(keys) == 3)
    command("gateway-key", "mcp", keys[2]["id"], "none")
    process = subprocess.Popen([binary, "serve"], **options)
    try:
        time.sleep(1)
        check(process.poll() is None)
        answers = []
        for key in keys[:2]:
            listing = rpc("tools/list", key["secret"])
            check(any(tool["name"] == "sensor__echo_status" for tool in listing["tools"]))
            result = rpc("tools/call", key["secret"])
            answers.append(json.loads(result["content"][0]["text"]))
        blocked = rpc("tools/list", keys[2]["secret"])
        print("gateway none hides sensor", not blocked or not any(tool["name"] == "sensor__echo_status"
                                                                   for tool in blocked["tools"]))
        print("same downstream PID", answers[0]["pid"] == answers[1]["pid"])
        print("both tools/call requests contain only standard fields without caller metadata",
              all(answer["bare"] for answer in answers))
    finally:
        process.terminate()
        process.wait(timeout=6)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["sensor"]:
            sensor()
        else:
            check(os.getuid() == 986 and os.listdir("/sys/class/net") == ["lo"])
            os.umask(0o077)
            with tempfile.TemporaryDirectory(dir="/tmp") as directory:
                test(directory)
    except Exception as failure:
        trace = failure.__traceback__
        while trace.tb_next:
            trace = trace.tb_next
        sys.exit(f"Stopped {type(failure).__name__} at line {trace.tb_lineno}")
