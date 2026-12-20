import os
import pwd
import sys

sys.path.insert(0, "/opt/kv100-stage")
import bridge


def configure():
    name = pwd.getpwuid(os.getuid()).pw_name
    if name not in ("kv100-stage-client", "kv100-trial-client"):
        sys.exit(1)
    instance = name.split("-")[1]
    expected = pwd.getpwnam("kv100-" + instance).pw_uid
    bridge.SOCKET = "/run/kv100-bound-" + instance + "/service"
    bridge.PEER = expected
    return "kv100-" + instance + "-ipc"


if __name__ == "__main__":
    configure()
    sys.argv = [sys.argv[0], "private"]
    bridge.main()
