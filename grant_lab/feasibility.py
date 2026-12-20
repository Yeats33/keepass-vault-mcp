"""阶段 2 可行性探测：钉住复用、派生密钥保存语义、fork 共享秘密内存、seccomp 下 fork、pty 关回显、只读时钟。
只输出布尔值与计数。"""
import ctypes
import io
import json
import os
import secrets
import termios
import uuid

import clock
import reuse
import secure


def kdbx_checks(report):
    from pykeepass import PyKeePass, create_database
    password = secrets.token_urlsafe(32)
    database = create_database(io.BytesIO(), password=password)
    database.root_group.uuid = uuid.uuid4()
    group = database.add_group(database.root_group, "Lab")
    group.uuid = uuid.uuid4()
    entry = database.add_entry(group, "Synthetic", "fixture", secrets.token_urlsafe(32),
                               url="https://proof.invalid/")
    entry.uuid = uuid.uuid4()
    stream = io.BytesIO()
    database.save(stream)
    blob = stream.getvalue()
    unlock = {}
    vault = reuse.vault_functions(lambda data: unlock["function"](data))
    unlock["function"] = lambda data: PyKeePass(io.BytesIO(data), password=password)
    opened = vault["open_db"](blob)
    key = opened.transformed_key
    report["transformed_key_len"] = len(key)
    salt = opened.kdbx.header.value.dynamic_header.kdf_parameters.data.dict["S"].value
    unlock["function"] = lambda data: reuse.keyed_save(PyKeePass(io.BytesIO(data), transformed_key=key), key)
    keyed = vault["open_db"](blob)
    target = next(item for item in keyed.entries if item.uuid == entry.uuid)
    reference = vault["mutate"](keyed, target.parentgroup, target, "field")
    candidate = vault["serialize"](keyed)
    report["keyed_mutate_serialize"] = reference == entry.uuid.hex and candidate != blob
    reopened = PyKeePass(io.BytesIO(candidate), password=password)
    report["candidate_opens_with_password"] = True
    report["kdf_salt_kept"] = reopened.kdbx.header.value.dynamic_header.kdf_parameters.data.dict["S"].value == salt
    report["transformed_key_stable"] = reopened.transformed_key == key
    try:
        PyKeePass(io.BytesIO(candidate), transformed_key=secrets.token_bytes(32))
        report["wrong_key_rejected"] = False
    except Exception:
        report["wrong_key_rejected"] = True
    created = vault["mutate"](keyed, target.parentgroup, None, "create")
    report["create_in_group"] = any(item.uuid.hex == created for item in keyed.entries)
    tools = vault["schema"]("field", opened.root_group.uuid.hex, group.uuid.hex)
    report["schema_name"] = tools["name"]


def fork_secret(report):
    region = secure.SecretRegion(32)
    marker = secrets.token_bytes(32)
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            if secure.lock_all():
                region.write(0, marker)
                region.forget()
                code = 0
        finally:
            os._exit(code)
    _, status = os.waitpid(pid, 0)
    report["fork_child_ok"] = os.waitstatus_to_exitcode(status) == 0
    report["fork_shared_secretmem"] = region.read(0, 32) == marker
    ctypes.memset(region.address, 0, region.length)
    report["region_cleared"] = region.read(0, 32) == bytes(32)
    region.wipe()


def pty_no_echo(report):
    master, terminal = os.openpty()
    secret = secrets.token_urlsafe(24).encode()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.close(master)
            attributes = termios.tcgetattr(terminal)
            attributes[3] &= ~termios.ECHO
            termios.tcsetattr(terminal, termios.TCSANOW, attributes)
            os.write(terminal, b"Master password: ")
            line = os.read(terminal, 1024)
            code = 0 if line.rstrip(b"\n") == secret else 2
        finally:
            os._exit(code)
    os.close(terminal)
    seen = b""
    while b"Master password: " not in seen:
        seen += os.read(master, 1024)
    os.write(master, secret + b"\n")
    _, status = os.waitpid(pid, 0)
    report["pty_child_read_ok"] = os.waitstatus_to_exitcode(status) == 0
    try:
        while True:
            chunk = os.read(master, 1024)
            if not chunk:
                break
            seen += chunk
    except OSError:
        pass
    os.close(master)
    report["pty_no_echo"] = secret not in seen


def clock_checks(report):
    control = clock.LabClockControl(1_700_000_000 * clock.NS, 100 * clock.NS)
    reader_fd = control.reader()
    reader = clock.LabClock(reader_fd)
    first = reader.now()
    control.advance(5)
    second = reader.now()
    report["labclock_reader_follows"] = second[0] - first[0] == 5 * clock.NS and second[1] - first[1] == 5 * clock.NS
    try:
        reader.view[0] = 1
        report["labclock_reader_readonly"] = False
    except TypeError:
        report["labclock_reader_readonly"] = True
    import fcntl
    report["labclock_reader_fd_rdonly"] = fcntl.fcntl(reader_fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
    real = clock.RealClock().now()
    report["realclock_shape"] = real[1] > 0 and len(real[2]) == 36


# 判定：布尔项全部为真且必需项存在（例如 exec 被拒只在 PermissionError 时写入）；
# seccomp 过滤模式、无换出、无未锁定驻留页、不可转储、派生密钥 32 字节。任一不满足即 FAIL。
REQUIRED_TRUE = ("mlockall", "pinned_eip191_roundtrip", "pinned_eip191_tamper_rejected", "keyed_mutate_serialize",
                 "candidate_opens_with_password", "kdf_salt_kept", "transformed_key_stable", "wrong_key_rejected",
                 "create_in_group", "labclock_reader_follows", "labclock_reader_readonly",
                 "labclock_reader_fd_rdonly", "realclock_shape", "pty_child_read_ok", "pty_no_echo",
                 "fork_child_ok", "fork_shared_secretmem", "region_cleared", "exec_denied_after_restrict")
ZERO = ("after_vm_swap_kb", "after_unlocked_resident_vmas", "after_dumpable")


def verdict(report):
    flags = all(value for value in report.values() if isinstance(value, bool))
    required = all(report.get(key) is True for key in REQUIRED_TRUE)
    zero = all(report.get(key) == 0 for key in ZERO)
    return (flags and required and zero and report.get("seccomp_mode") == 2
            and report.get("transformed_key_len") == 32 and report.get("schema_name") == "kv100_field")


def main():
    report = {}
    secure.harden_process()
    report["mlockall"] = secure.lock_all()
    crypto, protocol, reviewer = reuse.signing()
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256K1())
    message = protocol.display({"probe": secrets.token_hex(8)})
    signature = bytes.fromhex(reviewer.sign(key, message)[2:])
    crypto.verify(reviewer.public(key), message, signature)
    report["pinned_eip191_roundtrip"] = True
    try:
        crypto.verify(reviewer.public(key), message + b" ", signature)
        report["pinned_eip191_tamper_rejected"] = False
    except Exception:
        report["pinned_eip191_tamper_rejected"] = True
    kdbx_checks(report)
    clock_checks(report)
    pty_no_echo(report)
    reuse.restrict("server")
    with open("/proc/self/status") as handle:
        report["seccomp_mode"] = next(int(line.split()[1]) for line in handle if line.startswith("Seccomp:"))
    fork_secret(report)
    try:
        os.execv("/usr/bin/python3.13", ["python3.13", "-c", "pass"])
    except PermissionError:
        report["exec_denied_after_restrict"] = True
    report.update({"after_" + name: value for name, value in secure.process_evidence().items()})
    report["result"] = "PASS" if verdict(report) else "FAIL"
    print(json.dumps(report, sort_keys=True))
    return report["result"] == "PASS"
