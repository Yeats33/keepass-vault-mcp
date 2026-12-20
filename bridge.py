import json
import socket
import struct
import sys

SOCKET = "/run/kv100/service"
PEER = None


def forward(method, params):
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(45)
        channel.connect(SOCKET)
        if PEER is not None:
            _, uid, _ = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != PEER:
                raise PermissionError()
        channel.sendall(json.dumps([method, params]).encode() + b"\n")
        return json.loads(channel.makefile("rb").readline(65536))


def main():
    private = sys.argv[1:] == ["private"]
    while line := sys.stdin.buffer.readline(16385):
        if len(line) > 16384:
            break
        try:
            request = json.loads(line)
            if "id" not in request:
                continue
            number = request["id"]
            if type(number) is not int:
                number = None
            method = request["method"]
            reply = {"jsonrpc": "2.0", "id": number}
            if method == "initialize":
                result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                          "serverInfo": {"name": "kv100", "version": "1.0.0"}}
            elif method == "ping":
                result = {}
            elif private and method in ("tools/list", "tools/call"):
                result = forward(method, request.get("params", {}))
            elif method == "tools/list":
                result = {"tools": []}
            else:
                result = None
            if result is None:
                reply["error"] = {"code": -32601, "message": "Denied"}
            else:
                reply["result"] = result
        except Exception:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Denied"}}
        print(json.dumps(reply), flush=True)


if __name__ == "__main__":
    main()
