"""阶段 1 能力探测：只输出布尔值、标志与计数，不输出任何秘密或宿主标识。"""
import ctypes
import io
import json
import os
import resource
import secrets
import sys
import time

sys.path[:0] = ["/app", "/deps"]

import secure  # noqa: E402


def raw_secretmem_delta(pages=256):
    """未加 mlock 的原始 memfd_secret：测量内核全局 Unevictable/Mlocked 的变化。"""
    descriptor = secure.libc.syscall(secure.SYS_MEMFD_SECRET, secure.O_CLOEXEC)
    secure.require(descriptor >= 0)
    length = pages * secure.PAGE
    os.ftruncate(descriptor, length)
    address = secure.libc.mmap(None, length, secure.PROT_READ | secure.PROT_WRITE,
                               secure.MAP_SHARED, descriptor, 0)
    os.close(descriptor)
    secure.require(address not in (None, secure.MAP_FAILED))
    before = secure.meminfo("Unevictable", "Mlocked")
    for page in range(pages):
        ctypes.memset(address + page * secure.PAGE, 0x5A, 1)
    after = secure.meminfo("Unevictable", "Mlocked")
    flags = next(vma["flags"] for vma in secure._vmas() if vma["start"] <= address < vma["end"])
    ctypes.memset(address, 0, length)
    secure.require(secure.libc.munmap(address, length) == 0)
    return {"raw_secretmem_kb": length // 1024,
            "raw_secretmem_unevictable_delta_kb": after["Unevictable"] - before["Unevictable"],
            "raw_secretmem_mlocked_delta_kb": after["Mlocked"] - before["Mlocked"],
            "raw_secretmem_vmflags_has_lo": "lo" in flags,
            "raw_secretmem_vmflags_has_dd": "dd" in flags}


# 判定：除信息项外的布尔项全部为真，必需项存在且为真；不可转储、无 core、无换出、
# 无未锁定驻留页、网络只有回环。任一不满足即 FAIL，main 返回假，进程以非零退出。
INFORMATIONAL = {"host_swap_configured"}
REQUIRED_TRUE = ("mlockall_onfault", "secretmem_roundtrip", "secretmem_mapping", "secretmem_vm_locked",
                 "secretmem_vm_dontdump", "proc_mem_blocked", "process_vm_readv_blocked",
                 "proc_mem_control_readable", "wiped", "pty_available")
ZERO = ("dumpable", "vm_swap_kb", "unlocked_resident_vmas", "secretmem_swap_kb",
        "after_kdbx_dumpable", "after_kdbx_vm_swap_kb", "after_kdbx_unlocked_resident_vmas")


def verdict(report):
    flags = all(value for key, value in report.items() if isinstance(value, bool) and key not in INFORMATIONAL)
    required = all(report.get(key) is True for key in REQUIRED_TRUE)
    zero = all(report.get(key) == 0 for key in ZERO)
    return (flags and required and zero and list(report.get("core_limit") or ()) == [0, 0]
            and report.get("net_interfaces") == ["lo"])


def main():
    report = {}
    secure.harden_process()
    report.update(raw_secretmem_delta())
    report["dumpable"] = secure.dumpable()
    report["core_limit"] = resource.getrlimit(resource.RLIMIT_CORE)
    control_before = secure.process_evidence()
    report["before_lock_unlocked_resident_vmas"] = control_before["unlocked_resident_vmas"]
    report["before_lock_unlocked_resident_kb"] = control_before["unlocked_resident_kb"]
    report["mlockall_onfault"] = secure.lock_all()
    region = secure.SecretRegion(64)
    marker = secrets.token_bytes(32)
    region.write(0, marker)
    report["secretmem_roundtrip"] = region.read(0, 32) == marker
    report.update(secure.region_evidence(region))
    report["proc_mem_blocked"] = secure.proc_mem_blocked(region.address)
    report["process_vm_readv_blocked"] = secure.vm_readv_blocked(region.address)
    control = ctypes.create_string_buffer(marker)
    report["proc_mem_control_readable"] = not secure.proc_mem_blocked(ctypes.addressof(control))
    region.wipe()
    report["wiped"] = region.closed
    report.update(secure.process_evidence())
    master, terminal = os.openpty()
    report["pty_available"] = os.isatty(terminal)
    os.close(master)
    os.close(terminal)
    with open("/proc/net/dev") as devices:
        report["net_interfaces"] = sorted(line.split(":")[0].strip() for line in devices.readlines()[2:])
    from pykeepass import create_database
    started = time.monotonic()
    database = create_database(io.BytesIO(), password=secrets.token_urlsafe(32))
    parameters = database.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    report["template_kdf"] = {name: parameters[name].value for name in ("M", "I", "P", "V")}
    report["template_cipher"] = database.encryption_algorithm
    report["template_kdf_seconds"] = round(time.monotonic() - started, 2)
    report["host_swap_configured"] = secure.meminfo("SwapTotal")["SwapTotal"] > 0
    report.update({"after_kdbx_" + key: value for key, value in secure.process_evidence().items()})
    report["result"] = "PASS" if verdict(report) else "FAIL"
    print(json.dumps(report, sort_keys=True))
    return report["result"] == "PASS"


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
