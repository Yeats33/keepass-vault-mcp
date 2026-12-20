import ctypes
import logging
import os
import sys
import traceback

sys.path[:0] = ["/app", "/deps"]
logging.disable(logging.CRITICAL)
PR_SET_DUMPABLE = 4
SCMP_ACT_ALLOW = 0x7fff0000
SCMP_ACT_ERRNO_EPERM = 0x50001


def restrict(role):
    libc = ctypes.CDLL(None)
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise RuntimeError
    library = ctypes.CDLL("libseccomp.so.2")
    library.seccomp_init.restype = ctypes.c_void_p
    context = ctypes.c_void_p(library.seccomp_init(ctypes.c_uint(SCMP_ACT_ALLOW)))
    if not context:
        raise RuntimeError
    deny = ["socket", "socketpair", "ptrace", "process_vm_readv", "process_vm_writev",
            "io_uring_setup", "mount", "unshare", "setns", "pidfd_getfd"]
    if role != "test":
        deny.extend(["execve", "execveat"])
    if role in ("reviewer", "caller"):
        deny.extend(["open", "openat", "openat2", "creat"])
    for name in deny:
        syscall_number = library.seccomp_syscall_resolve_name(name.encode())
        if syscall_number < 0 or library.seccomp_rule_add(context, SCMP_ACT_ERRNO_EPERM, syscall_number, 0):
            raise RuntimeError
    if library.seccomp_load(context):
        raise RuntimeError
    library.seccomp_release(context)


def main():
    if os.getcwd() != "/scratch" or __file__ != "/app/main.py" or not sys.flags.isolated:
        raise RuntimeError
    os.umask(0o077)
    role = sys.argv[1]
    if role == "test":
        restrict(role)
        from checks import run
        run(int(sys.argv[2]))
    elif role == "reviewer":
        from reviewer import review
        restrict(role)
        review()
    elif role == "caller":
        requests = os.fdopen(int(sys.argv[2]), "wb")
        responses = os.fdopen(int(sys.argv[3]), "rb")
        restrict(role)
        for line in sys.stdin.buffer:
            requests.write(line[1:])
            requests.flush()
            if line[:1] == b"?":
                reply = responses.readline(16384)
                if not reply:
                    raise RuntimeError
                sys.stdout.buffer.write(reply)
                sys.stdout.buffer.flush()
    elif role == "make":
        restrict(role)
        from synthetic import create
        create()
    elif role in ("server", "foreign"):
        restrict(role)
        from server import serve
        serve(role)
    else:
        raise RuntimeError


if __name__ == "__main__":
    try:
        main()
    except Exception as failure:
        print(type(failure).__name__, file=sys.stderr)
        for frame, line in traceback.walk_tb(sys.exc_info()[2]):
            name = frame.f_code.co_filename
            if name.startswith("/app/"):
                print(os.path.basename(name), line, file=sys.stderr)
        sys.exit(1)
