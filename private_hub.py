import contextlib
import grp
import http.client
import json
import os
import pwd
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bridge import forward

USER = pwd.getpwuid(os.getuid()).pw_name
if Path(__file__).resolve().parent == Path("/opt/kv100-stage"):
    import bound_client
    IPC_GROUP = bound_client.configure()
    BRIDGE = ["/opt/kv100-stage/bound_client.py"]
else:
    IPC_GROUP = "kv100-ipc"
    BRIDGE = ["/opt/kv100/bridge.py", "private"]
ENDPOINT = Path("/run") / ("kv100-magpie-" + USER) / "mcp"
BINARY = "/opt/kv100/magpie"
PORT = 18425
PREFIX = "kv100__"
DENIED = {"code": -32600, "message": "Denied"}
OPERATIONS = {"inspect", "use", "create", "field", "note", "attachment", "version", "rotate", "delete",
              "rename", "clear_notes", "reset_username", "disable_autotype", "remove_additions"}
INIT = {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "kv100", "version": "1.1"}}


def require(condition):
    if not condition:
        raise ValueError()


def same_user(channel):
    _, uid, _ = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    require(uid == os.getuid())


def rpc(method, params):
    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=50)
    try:
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        connection.request("POST", "/mcp/magpie/hub", json.dumps(payload),
                           {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
        response = connection.getresponse()
        require(response.status == 200)
        reply = json.loads(response.read(524288))
        require(reply["id"] == 1 and reply["jsonrpc"] == "2.0")
        return reply
    finally:
        connection.close()


@contextlib.contextmanager
def gateway():
    with tempfile.TemporaryDirectory(dir="/tmp") as home:
        environment = {"HOME": home, "PATH": "/usr/bin:/bin", "MAGPIE_NO_ACCOUNTS": "1",
                       "MAGPIE_ADDR": "127.0.0.1:" + str(PORT)}
        options = dict(env=environment, cwd=home, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run([BINARY, "library", "mcp", "add", "kv100", "agents=codex", "--local", "--",
                        "/usr/bin/python3", "-IB", *BRIDGE],
                       **options, timeout=8, check=True)
        subprocess.run([BINARY, "library", "mcp", "router", "on"], **options, timeout=8, check=True)
        process = subprocess.Popen([BINARY, "serve"], **options)
        try:
            for attempt in range(100):
                require(process.poll() is None)
                try:
                    init = rpc("initialize", INIT)["result"]
                    break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise TimeoutError()
            require(init["serverInfo"]["name"].lower().startswith("magpie"))
            require(process.poll() is None)
            yield init
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def validate_call(params):
    require(set(params) == {"name", "arguments"})
    name = params["name"]
    require(name.startswith("kv100__kv100_"))
    operation = name.removeprefix("kv100__kv100_")
    require(operation in OPERATIONS)
    keys = {"vault", "group"}
    if operation != "create":
        keys.add("entry")
    if operation != "inspect":
        keys.add("revision")
    args = params["arguments"]
    require(set(args) == keys)
    for key in keys:
        require(re.fullmatch("[0-9a-f]{64}" if key == "revision" else "[0-9a-f]{32}", args[key]))


def output(reply):
    if "error" in reply:
        return {"content": [{"type": "text", "text": '{"status":"denied"}'}], "isError": True}
    result = reply["result"]
    body = json.loads(result["content"][0]["text"])
    require(set(body) <= {"status", "entry", "revision"})
    require(body["status"] in {"denied", "conflict", "present", "verified", "saved", "pending_merge"})
    if "revision" in body:
        require(re.fullmatch("[0-9a-f]{64}", body["revision"]))
    if body.get("entry") is not None:
        require(re.fullmatch("[0-9a-f]{32}", body["entry"]))
    return {"content": [{"type": "text", "text": json.dumps(body)}], "isError": body["status"] in {"denied", "conflict"}}


def perform(method, params):
    if method == "ping":
        return {}
    if method == "tools/call":
        validate_call(params)
    else:
        require(method == "initialize" or (method == "tools/list" and params == {}))
    with gateway() as init:
        if method == "initialize":
            return {"protocolVersion": init["protocolVersion"], "capabilities": {"tools": {}},
                    "serverInfo": {"name": "kv100-private-magpie", "version": "1.1"}}
        discovered = rpc("tools/list", {})["result"]["tools"]
        if method == "tools/list":
            live = forward("tools/list", {})["tools"]
            names = {item["name"] for item in discovered}
            return {"tools": [dict(item, name=PREFIX + item["name"]) for item in live if PREFIX + item["name"] in names]}
        return output(rpc(method, params))


def serve():
    require(os.getuid() not in (0, 988, 994) and USER not in ("magpie", "kv100"))
    require(USER in grp.getgrnam(IPC_GROUP).gr_mem)
    require(os.listdir("/sys/class/net") == ["lo"])
    require(os.environ["RUNTIME_DIRECTORY"] == str(ENDPOINT.parent))
    os.umask(0o077)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(ENDPOINT))
        server.listen(8)
        if IPC_GROUP != "kv100-ipc":
            server.settimeout(1)
        while True:
            try:
                channel, _ = server.accept()
            except socket.timeout:
                if not Path(bound_client.bridge.SOCKET).is_socket():
                    return
                continue
            with channel:
                try:
                    same_user(channel)
                    channel.settimeout(4)
                    with channel.makefile("rb") as stream:
                        method, params = json.loads(stream.readline(16384))
                    result = perform(method, params)
                    channel.sendall(json.dumps(result).encode() + b"\n")
                except Exception:
                    continue


def client():
    while line := sys.stdin.buffer.readline(16385):
        if len(line) > 16384:
            return
        response = {"jsonrpc": "2.0", "id": None}
        try:
            request = json.loads(line)
            if "id" not in request:
                continue
            require(type(request["id"]) is int and request["jsonrpc"] == "2.0")
            response["id"] = request["id"]
            with socket.socket(socket.AF_UNIX) as channel:
                channel.settimeout(95)
                channel.connect(str(ENDPOINT))
                same_user(channel)
                channel.sendall(json.dumps([request["method"], request.get("params", {})]).encode() + b"\n")
                with channel.makefile("rb") as stream:
                    response["result"] = json.loads(stream.readline(65536))
        except Exception:
            response["error"] = DENIED
        print(json.dumps(response), flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["serve"]:
        serve()
    elif not sys.argv[1:]:
        client()
