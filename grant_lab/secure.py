"""秘密内存与进程加固。

- SecretRegion：memfd_secret(2) 匿名秘密内存。内核把页面标记为不可回收（不会进入 swap），
  从内核直接映射中移除，VMA 带 VM_LOCKED|VM_DONTDUMP，/proc/pid/mem 与 process_vm_readv
  这类远程访问路径无法读取。只用于跨请求保留的最少材料。
- lock_all：mlockall(MCL_CURRENT|MCL_FUTURE|MCL_ONFAULT)。之后写入的每一页都被锁定，
  不会换出；ONFAULT 只锁实际触碰的页，避免整段虚拟空间常驻。
- 证据函数只读取 /proc/self 下内核给出的计数，输出布尔值与 kB 数，不输出内容。
"""
import ctypes
import os
import resource

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.mlockall.argtypes = [ctypes.c_int]
libc.mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.madvise.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]


class IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]


libc.process_vm_readv.restype = ctypes.c_ssize_t
libc.process_vm_readv.argtypes = [ctypes.c_int, ctypes.POINTER(IOVec), ctypes.c_ulong,
                                  ctypes.POINTER(IOVec), ctypes.c_ulong, ctypes.c_ulong]

SYS_MEMFD_SECRET = 447  # x86_64
O_CLOEXEC = 0o2000000
MCL_CURRENT, MCL_FUTURE, MCL_ONFAULT = 1, 2, 4
PROT_READ, PROT_WRITE = 1, 2
MAP_SHARED = 1
MAP_FAILED = ctypes.c_void_p(-1).value
PR_GET_DUMPABLE, PR_SET_DUMPABLE = 3, 4
MADV_DONTDUMP = 16
PAGE = 4096
SPECIAL_VMAS = ("[vvar]", "[vvar_vclock]", "[vdso]", "[vsyscall]")


def require(ok):
    if not ok:
        raise ValueError


def harden_process():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require(libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0)


def dumpable():
    return libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)


def lock_all():
    """锁定当前及以后全部映射。fork 不继承锁，子进程必须重新调用。"""
    return libc.mlockall(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) == 0


class SecretRegion:
    """固定大小的 memfd_secret 映射。文件描述符映射后立即关闭，只保留映射。"""

    def __init__(self, size, pages=1):
        require(0 < size <= pages * PAGE and 0 < pages <= 1024)
        descriptor = libc.syscall(SYS_MEMFD_SECRET, O_CLOEXEC)
        if descriptor < 0:
            raise OSError(ctypes.get_errno(), "memfd_secret")
        length = pages * PAGE
        try:
            os.ftruncate(descriptor, length)
            address = libc.mmap(None, length, PROT_READ | PROT_WRITE, MAP_SHARED, descriptor, 0)
            if address in (None, MAP_FAILED):
                raise OSError(ctypes.get_errno(), "mmap")
        finally:
            os.close(descriptor)
        self.address = address
        self.length = length
        self.size = size
        self.closed = False
        # 内核已把 secretmem 页设为不可回收；此处再显式 mlock 与 DONTDUMP，
        # 使 VMA 标志（lo/dd）也可在 smaps 中核验，失败即拒绝继续。
        if libc.mlock(address, length) != 0 or libc.madvise(address, length, MADV_DONTDUMP) != 0:
            libc.munmap(address, length)
            self.closed = True
            raise OSError(ctypes.get_errno(), "mlock/madvise")

    def buffer(self, offset, length):
        """零拷贝视图，可直接交给 os.readv / os.write。"""
        require(not self.closed and 0 <= offset and 0 < length and offset + length <= self.size)
        return (ctypes.c_ubyte * length).from_address(self.address + offset)

    def write(self, offset, data):
        require(not self.closed and 0 <= offset and offset + len(data) <= self.size)
        ctypes.memmove(self.address + offset, data, len(data))

    def read(self, offset, length):
        """返回堆上副本，只能在已 mlockall 的短期进程内调用。"""
        require(not self.closed and 0 <= offset and offset + length <= self.size)
        return ctypes.string_at(self.address + offset, length)

    def _span(self, offset, length):
        require(not self.closed)
        if length is None:
            offset, length = 0, self.length
        require(type(offset) is int and type(length) is int and 0 <= offset and 0 < length
                and offset + length <= self.length)
        return offset, length

    def clear(self, offset=0, length=None):
        """清零指定范围（默认整块）但保留映射：服务进程在撤销、锁定、到期或认证被取消后清除派生密钥，
        下一代认证复用同一块秘密内存。"""
        offset, length = self._span(offset, length)
        ctypes.memset(self.address + offset, 0, length)

    def move(self, source, target, length):
        """在映射内把 [source, source+length) 复制到 target 后清零来源，不经堆上副本。
        服务进程只在父授权已签发后，才把认证工作进程写入暂存区的派生密钥提升为有效密钥。"""
        source, length = self._span(source, length)
        target, _ = self._span(target, length)
        require(source + length <= target or target + length <= source)
        ctypes.memmove(self.address + target, self.address + source, length)
        ctypes.memset(self.address + source, 0, length)

    def is_zero(self, offset=0, length=None):
        """在映射上直接判断（指定范围或整块）是否全零，不把内容复制成 bytes 对象。"""
        offset, length = self._span(offset, length)
        return not any((ctypes.c_ubyte * length).from_address(self.address + offset))

    def wipe(self):
        """所有者清零并解除映射；共享映射的其他进程随即只能读到零。"""
        if not self.closed:
            ctypes.memset(self.address, 0, self.length)
            self.forget()

    def forget(self):
        """仅解除本进程映射，不清零。供 fork 出的子进程放弃继承的视图。"""
        if not self.closed:
            require(libc.munmap(self.address, self.length) == 0)
            self.closed = True


PROC_FILES = {}


def keep_proc_open():
    """供随后禁止 open 的进程（审批进程）预先打开本进程的 /proc 证据文件；不可跨 fork 使用。"""
    for name in ("status", "smaps"):
        PROC_FILES[name] = os.open(f"/proc/self/{name}", os.O_RDONLY | os.O_CLOEXEC)


def _proc_text(name):
    if name in PROC_FILES:
        descriptor = PROC_FILES[name]
        os.lseek(descriptor, 0, os.SEEK_SET)
        chunks = []
        while chunk := os.read(descriptor, 1 << 16):
            chunks.append(chunk)
        return b"".join(chunks).decode()
    with open(f"/proc/self/{name}") as handle:
        return handle.read()


def seccomp_mode():
    return next(int(line.split()[1]) for line in _proc_text("status").splitlines()
                if line.startswith("Seccomp:"))


def _vmas():
    """一次读完 smaps，再逐段解析；每段完整解析后才交出，避免读到未填充的字段。"""
    lines = _proc_text("smaps").splitlines()
    result = []
    for line in lines:
        head = line.split()
        if not head:
            continue
        if not head[0].endswith(":") and "-" in head[0]:
            start, end = (int(part, 16) for part in head[0].split("-"))
            result.append({"start": start, "end": end, "name": head[5] if len(head) > 5 else "",
                           "flags": [], "Rss": 0, "Locked": 0, "Swap": 0})
        elif head[0] == "VmFlags:":
            result[-1]["flags"] = head[1:]
        elif head[0].rstrip(":") in ("Rss", "Locked", "Swap"):
            result[-1][head[0].rstrip(":")] = int(head[1])
    return result


def region_evidence(region):
    entry = next(vma for vma in _vmas() if vma["start"] <= region.address < vma["end"])
    return {"secretmem_mapping": entry["name"].startswith("/secretmem"),
            "secretmem_vm_locked": "lo" in entry["flags"],
            "secretmem_vm_dontdump": "dd" in entry["flags"],
            "secretmem_swap_kb": entry["Swap"]}


def meminfo(*keys):
    values = {}
    with open("/proc/meminfo") as handle:
        for line in handle:
            key, _, value = line.partition(":")
            if key in keys:
                values[key] = int(value.split()[0])
    return values


def process_evidence():
    status = {}
    for line in _proc_text("status").splitlines():
        key, _, value = line.partition(":")
        if key in ("VmLck", "VmSwap", "VmRSS"):
            status[key] = int(value.split()[0])
    vmas = _vmas()
    # VM_DROPPABLE（smaps 标志 dp，6.11 起 vDSO getrandom 状态）不能 mlock，但内核在内存紧张时
    # 直接丢弃而不写 swap，且带 wipeonfork/dontdump；单独计数，不算作未锁定。
    droppable = [vma for vma in vmas if vma["Rss"] and "dp" in vma["flags"]]
    unlocked = [vma for vma in vmas if vma["Rss"] and "lo" not in vma["flags"]
                and "dp" not in vma["flags"] and vma["name"] not in SPECIAL_VMAS]
    return {"vm_swap_kb": status["VmSwap"], "vm_locked_kb": status["VmLck"],
            "vm_rss_kb": status["VmRSS"], "resident_vmas": sum(1 for vma in vmas if vma["Rss"]),
            "unlocked_resident_vmas": len(unlocked),
            "unlocked_resident_kb": sum(vma["Rss"] for vma in unlocked),
            "droppable_vmas": len(droppable), "dumpable": dumpable()}


def proc_mem_blocked(address):
    descriptor = os.open("/proc/self/mem", os.O_RDONLY | os.O_CLOEXEC)
    try:
        os.pread(descriptor, 16, address)
        return False
    except OSError:
        return True
    finally:
        os.close(descriptor)


def vm_readv_blocked(address):
    target = ctypes.create_string_buffer(16)
    local = IOVec(ctypes.addressof(target), 16)
    remote = IOVec(address, 16)
    result = libc.process_vm_readv(os.getpid(), ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
    return result != 16
