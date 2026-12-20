"""时钟来源。

RealClock：墙钟 CLOCK_REALTIME、CLOCK_BOOTTIME（含挂起、单调）与内核 boot_id。
LabClock：共享 memfd 中的可控时钟，只有测试控制端持有可写描述符；服务、工作进程、审批进程
只拿到经 /proc/self/fd 重新以 O_RDONLY 打开的只读描述符，只能只读映射。读写用序列锁，
读者遇到奇数序号或前后序号不同就重读，因此不会读到撕裂的值。时钟页不含任何秘密。
"""
import mmap
import os
import struct
import time
import uuid

NS = 10**9
LAYOUT = struct.Struct("<Qqq16s")
SIZE = 4096
SEAL_SHRINK, SEAL_GROW, SEAL_SEAL = 0x0002, 0x0004, 0x0001
F_ADD_SEALS = 1033


def require(ok):
    if not ok:
        raise ValueError


class RealClock:
    def __init__(self):
        with open("/proc/sys/kernel/random/boot_id") as handle:
            self.boot_id = str(uuid.UUID(handle.read().strip()))

    def now(self):
        return time.time_ns(), time.clock_gettime_ns(time.CLOCK_BOOTTIME), self.boot_id


class LabClock:
    """只读视图。"""

    def __init__(self, descriptor):
        self.view = mmap.mmap(descriptor, SIZE, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ)

    def now(self):
        for _ in range(100000):
            first = struct.unpack_from("<Q", self.view, 0)[0]
            if first & 1:
                continue
            sequence, wall, boot, boot_id = LAYOUT.unpack_from(self.view, 0)
            if sequence == first == struct.unpack_from("<Q", self.view, 0)[0]:
                return wall, boot, str(uuid.UUID(bytes=boot_id))
        raise TimeoutError


class LabClockControl:
    """控制端：创建、设置时钟，并派发只读描述符。"""

    def __init__(self, wall_ns, boot_ns, boot_id=None):
        self.descriptor = os.memfd_create("grantlab-clock", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        os.ftruncate(self.descriptor, SIZE)
        import fcntl
        fcntl.fcntl(self.descriptor, F_ADD_SEALS, SEAL_SHRINK | SEAL_GROW | SEAL_SEAL)
        self.view = mmap.mmap(self.descriptor, SIZE, flags=mmap.MAP_SHARED,
                              prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.sequence = 0
        self.wall = self.boot = 0
        self.boot_id = None
        self.set(wall_ns, boot_ns, boot_id or uuid.uuid4().bytes)

    def set(self, wall_ns=None, boot_ns=None, boot_id=None):
        wall = self.wall if wall_ns is None else wall_ns
        boot = self.boot if boot_ns is None else boot_ns
        identity = self.boot_id if boot_id is None else boot_id
        require(type(wall) is int and type(boot) is int and boot >= 0 and len(identity) == 16)
        self.sequence += 1
        struct.pack_into("<Q", self.view, 0, self.sequence)
        LAYOUT.pack_into(self.view, 0, self.sequence, wall, boot, identity)
        self.sequence += 1
        struct.pack_into("<Q", self.view, 0, self.sequence)
        self.wall, self.boot, self.boot_id = wall, boot, identity

    def advance(self, seconds=0, nanoseconds=0, wall=True, boot=True):
        delta = seconds * NS + nanoseconds
        self.set(self.wall + delta if wall else None, self.boot + delta if boot else None)

    def reboot(self, boot_ns=5 * NS, gap_seconds=30):
        """主机重启：新 boot_id，CLOCK_BOOTTIME 从小值重新开始，墙钟前进。"""
        self.set(self.wall + gap_seconds * NS, boot_ns, uuid.uuid4().bytes)

    def now(self):
        return self.wall, self.boot, str(uuid.UUID(bytes=self.boot_id))

    def reader(self):
        """以只读方式重新打开同一 memfd，交给子进程。"""
        return os.open(f"/proc/self/fd/{self.descriptor}", os.O_RDONLY | os.O_CLOEXEC)
