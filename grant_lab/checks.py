"""阶段 3 测试控制端（main.py 的 test 角色；seccomp test 角色允许 exec 以启动各隔离角色进程）。

先跑 unit.py（可控假时钟直接驱动状态机），再在同一 bubblewrap 沙箱内做多进程集成测试。控制端扮演：
- 主人：持有合成主密码，只在 pty 主端看到提示后输入（服务端空闲时与口令提示时都关闭回显）；发起认证、
  显式管理、结束管理、撤销、锁定；也会故意不回答提示、在提示被取消后迟到键入，验证取消不可复活；
- 受信主体 lab:agent:alpha 与未受信主体 lab:agent:beta：各自一对管道，说 MCP JSON-RPC；
- 实验时钟控制者：唯一持有可写时钟页（服务、工作进程、审批进程只有只读视图）；
- 审批方：经独立审批进程（私钥只在其内）签 EIP-191 单次审批；凭据使用只有这一条路径；
- 分阶段门控（仅实验，每类工作进程一对管道）：vault 提交前 R；approved 使用前 U、提交前 R；auth 写入暂存
  密钥后 K；confirm 读到回答后 C。工作进程写点名后等待 G，控制端据此确定性地制造撤销、结束管理、重认证、
  修订变化与工作进程的竞争；未扣住的点立即放行；
- 判定方：知道合成口令，只在最后做无泄漏扫描。
标准输出只有一行 JSON：类别计数、失败的检查名、布尔值与计数证据，不含任何秘密。
run() 返回是否全部通过，main.py 据此以 0/1 退出。
"""
import base64
import fcntl
import io
import json
import os
import random
import re
import secrets
import select
import signal
import sqlite3
import subprocess
import termios
import time

import approver
import clock
import grant
import reuse
import secure
import service
import unit

NS = grant.NS
TTL = grant.TTL_SECONDS
DAY = 86400
HOUR = 3600
PYTHON = "/usr/bin/python3.13"
ALPHA, BETA = "lab:agent:alpha", "lab:agent:beta"
START_WALL, START_BOOT = 1_800_000_000 * NS, 1_000 * NS
TIMEOUT = 90
LOGS = "/scratch/logs"
STATE_DB, GATED_DB, REAL_DB = "/scratch/state.sqlite", "/scratch/gated.sqlite", "/scratch/real.sqlite"
SEALS = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
PROMPTS = (b"Master password: ", b"Type ALLOW: ")
REVISION = re.compile("[0-9a-f]{64}")
DENIED = (True, {"status": "denied"})
CONFLICT = (True, {"status": "conflict"})
VERIFIED = (False, {"status": "verified"})
STATUS_TOOL, APPROVED_TOOL = service.STATUS_TOOL, service.APPROVED_TOOL
MANAGE_TOOLS = {"kv100_" + operation for operation in service.MANAGE}
PAYLOAD_FIELDS = {"status", "revision", "entry", "state", "reauth_required", "remaining_seconds", "issued_at",
                  "expires_at", "ttl_seconds", "manage_remaining_seconds", "reminder_level"}
ENV = {name: os.environ[name] for name in ("HOME", "LC_ALL", "MALLOC_ARENA_MAX") if name in os.environ}
# 控制端自身环境 = run.sh 的三项 --setenv，加上 bubblewrap 因 --chdir 设置的 PWD=/scratch；子进程只拿 ENV 三项。
SANDBOX_ENV = dict(ENV, PWD="/scratch")


class HarnessError(Exception):
    """测试驱动自身的前置条件不成立（只报告类型名，不带内容）。"""


def require(ok):
    if not ok:
        raise HarnessError


def encode(value):
    return json.dumps(value, sort_keys=True).encode() + b"\n"


def write_all(descriptor, data):
    view = memoryview(data)
    while view:
        view = view[os.write(descriptor, view):]


def query(path, sql, arguments=()):
    connection = sqlite3.connect(path, timeout=30)
    try:
        return connection.execute(sql, arguments).fetchall()
    finally:
        connection.close()


def vault_revision(path):
    return query(path, "SELECT revision FROM vault WHERE id=1")[0][0]


def commits(path, generation):
    return [row[0] for row in query(path, "SELECT seq FROM journal WHERE generation=? AND kind='commit' "
                                          "ORDER BY seq", (generation,))]


def ended_seq(path, generation):
    return query(path, "SELECT ended_seq FROM grants WHERE generation=?", (generation,))[0][0]


def latest_state(path):
    return query(path, "SELECT state FROM grants ORDER BY generation DESC LIMIT 1")[0][0]


def spent(path, signed):
    return query(path, "SELECT generation, complete FROM spent WHERE nonce=?", (signed[0]["nonce"],))


def flip(signature):
    return signature[:10] + ("1" if signature[10] == "0" else "0") + signature[11:]


def high_s(crypto, signature):
    """同一签名的高 s 形式（s' = n - s，v 取反）：数学上同样有效，但 EIP-2 规则要求拒绝。"""
    raw = bytes.fromhex(signature[2:])
    value = int.from_bytes(raw[32:64])
    return "0x" + (raw[:32] + (crypto.CURVE_ORDER - value).to_bytes(32) + bytes([55 - raw[64]])).hex()


class Report:
    def __init__(self):
        self.categories = {}
        self.failures = []
        self.evidence = {}

    def check(self, category, name, ok):
        bucket = self.categories.setdefault(category, {"pass": 0, "fail": 0})
        if ok:
            bucket["pass"] += 1
        else:
            bucket["fail"] += 1
            self.failures.append(f"{category}:{name}")


class Agent:
    """一个主体的 MCP 客户端；读取都经所属服务句柄的 pump 推进。"""

    def __init__(self, handle, name, write, read):
        self.handle = handle
        self.name = name
        self.w = write
        self.r = read
        self.next_id = 0
        self.buffer = b""
        self.replies = {}
        self.log = bytearray()

    def send_line(self, data):
        write_all(self.w, data)

    def send(self, method, params=None):
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            message["params"] = params
        self.send_line(encode(message))
        return self.next_id

    def calls(self, requests):
        """一次写入多条 tools/call，使服务在同一批次里依次处理。"""
        idents, data = [], b""
        for name, arguments in requests:
            self.next_id += 1
            idents.append(self.next_id)
            data += encode({"jsonrpc": "2.0", "id": self.next_id, "method": "tools/call",
                            "params": {"name": name, "arguments": arguments}})
        self.send_line(data)
        return idents

    def read(self):
        data = os.read(self.r, 1 << 16)
        if not data:
            os.close(self.r)
            self.r = None
            return
        self.log += data
        *lines, self.buffer = (self.buffer + data).split(b"\n")
        for line in lines:
            message = json.loads(line)
            self.replies[message.get("id")] = message

    def wait(self, ident):
        self.handle.pump(lambda: ident in self.replies)
        return self.replies.pop(ident)

    def request(self, method, params=None):
        return self.wait(self.send(method, params))

    def call(self, name, arguments):
        return self.send("tools/call", {"name": name, "arguments": arguments})

    def result(self, ident):
        result = self.wait(ident)["result"]
        return result["isError"], json.loads(result["content"][0]["text"])

    def tool(self, name, arguments):
        return self.result(self.call(name, arguments))

    def tools(self):
        return sorted(item["name"] for item in self.request("tools/list")["result"]["tools"])

    def close(self):
        for name in ("w", "r"):
            descriptor = getattr(self, name)
            if descriptor is not None:
                os.close(descriptor)
                setattr(self, name, None)


class Gate:
    """一类工作进程的门控管道（仅实验）。points 中的点被扣住（按到达顺序记入 held），其余点立即放行。"""

    def __init__(self, kind, write, read):
        self.kind = kind
        self.w = write
        self.r = read
        self.allowed = {bytes([value]) for value in service.GATE_POINTS[kind]}
        self.points = set()
        self.held = []
        self.total_held = 0
        self.passed = 0

    def read(self):
        data = os.read(self.r, 64)
        if not data:
            os.close(self.r)
            self.r = None
            return
        for value in data:
            point = bytes([value])
            require(point in self.allowed)
            if point in self.points:
                self.held.append(point)
                self.total_held += 1
            else:
                self.passed += 1
                write_all(self.w, b"G")

    def close(self):
        for name in ("w", "r"):
            descriptor = getattr(self, name)
            if descriptor is not None:
                os.close(descriptor)
                setattr(self, name, None)


class Service:
    """一个服务实例及其全部通道：主人管道、两个主体管道、主人 pty、可选的按类门控。"""

    def __init__(self, lab, database, gates=(), real=False, approver=None):
        self.lab = lab
        self.database = database
        if database not in lab.databases:
            lab.databases.append(database)
        signer = approver or lab.approver
        owner_in, owner_out = os.pipe(), os.pipe()
        alpha_in, alpha_out, beta_in, beta_out = os.pipe(), os.pipe(), os.pipe(), os.pipe()
        self.pty, terminal = os.openpty()
        bundle = os.open(f"/proc/self/fd/{lab.bundle}", os.O_RDONLY | os.O_CLOEXEC)
        clock_fd = None if real else lab.clock.reader()
        pipes = {kind: (os.pipe(), os.pipe()) for kind in gates}
        config = {"db": database, "clock": "real" if real else "lab", "clock_fd": clock_fd, "bundle_fd": bundle,
                  "owner": [owner_in[0], owner_out[1]],
                  "principals": [{"name": ALPHA, "fds": [alpha_in[0], alpha_out[1]]},
                                 {"name": BETA, "fds": [beta_in[0], beta_out[1]]}],
                  "pty_fd": terminal,
                  "gates": {kind: [go[0], ready[1]] for kind, (go, ready) in pipes.items()},
                  "approver_key": signer.key}
        child = [owner_in[0], owner_out[1], alpha_in[0], alpha_out[1], beta_in[0], beta_out[1], terminal, bundle]
        if clock_fd is not None:
            child.append(clock_fd)
        for go, ready in pipes.values():
            child += [go[0], ready[1]]
        try:
            self.process = lab.spawn("service", child, piped=False)
            self.process.stdin.write(encode(config))
            self.process.stdin.close()
        finally:
            for descriptor in child:
                os.close(descriptor)
        self.owner_w, self.owner_r = owner_in[1], owner_out[0]
        self.gates = {kind: Gate(kind, go[1], ready[0]) for kind, (go, ready) in pipes.items()}
        self.alpha = Agent(self, ALPHA, alpha_in[1], alpha_out[0])
        self.beta = Agent(self, BETA, beta_in[1], beta_out[0])
        self.agents = (self.alpha, self.beta)
        self.owner_buffer = b""
        self.owner_replies = {}
        self.owner_events = []
        self.owner_log = bytearray()
        self.pty_log = bytearray()
        self.pty_pending = bytearray()
        self.answer = None
        self.prompts = 0
        self.next_owner = 0
        lab.transcripts += [("owner", self.owner_log), ("pty", self.pty_log), ("mcp", self.alpha.log),
                            ("mcp", self.beta.log)]
        lab.services.append(self)
        self.pump(lambda: any(event.get("event") == "ready" for event in self.owner_events))
        lab.observe(self.process.pid)

    # ---------- 事件泵 ----------
    def sources(self):
        gates = [gate.r for gate in self.gates.values()]
        return [descriptor for descriptor in (self.owner_r, self.pty, *gates, self.alpha.r, self.beta.r)
                if descriptor is not None]

    def pump(self, until, timeout=TIMEOUT):
        deadline = time.monotonic() + timeout
        while not until():
            sources = self.sources()
            remaining = deadline - time.monotonic()
            require(sources and remaining > 0)
            readable, _, _ = select.select(sources, [], [], min(remaining, 1.0))
            for descriptor in readable:
                self.dispatch(descriptor)

    def settle(self, seconds=4 * service.TICK_SECONDS):
        """等若干个服务 tick，期间照常处理各通道输出（包括 pty 上可能出现的回显）。"""
        deadline = time.monotonic() + seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            readable, _, _ = select.select(self.sources(), [], [], remaining)
            for descriptor in readable:
                self.dispatch(descriptor)

    def dispatch(self, descriptor):
        if descriptor == self.owner_r:
            self.read_owner()
        elif descriptor == self.pty:
            self.read_pty()
        elif descriptor == self.alpha.r:
            self.alpha.read()
        elif descriptor == self.beta.r:
            self.beta.read()
        else:
            for gate in self.gates.values():
                if descriptor == gate.r:
                    gate.read()
                    break

    def read_owner(self):
        data = os.read(self.owner_r, 1 << 16)
        if not data:
            os.close(self.owner_r)
            self.owner_r = None
            return
        self.owner_log += data
        *lines, self.owner_buffer = (self.owner_buffer + data).split(b"\n")
        for line in lines:
            message = json.loads(line)
            if "id" in message:
                self.owner_replies[message["id"]] = message
            else:
                self.owner_events.append(message)

    def read_pty(self):
        try:
            data = os.read(self.pty, 1 << 12)
        except OSError:
            data = b""
        if not data:
            os.close(self.pty)
            self.pty = None
            return
        self.pty_log += data
        self.pty_pending += data
        if any(prompt in self.pty_pending for prompt in PROMPTS):
            self.prompts += 1
            self.pty_pending.clear()
            if self.answer is not None:
                write_all(self.pty, self.answer)
                self.answer = None

    # ---------- 主人通道 ----------
    def owner_send(self, op, answer=None, **fields):
        """只发出请求不等回复（用于在途认证/确认）；answer 给出时在下一次提示出现后键入。"""
        self.next_owner += 1
        ident = self.next_owner
        if answer is not None:
            self.answer = answer.encode() + b"\n"
        write_all(self.owner_w, encode(dict(fields, id=ident, op=op)))
        return ident

    def owner_wait(self, ident):
        self.pump(lambda: ident in self.owner_replies)
        return self.owner_replies.pop(ident)

    def owner(self, op, answer=None, **fields):
        ident = self.owner_send(op, answer, **fields)
        try:
            return self.owner_wait(ident)
        finally:
            if answer is not None:
                self.answer = None

    def authenticate(self, password=None, whitelist=None, principal=ALPHA, role="append"):
        return self.owner("authenticate", answer=self.lab.master if password is None else password,
                          principal=principal, role=role,
                          whitelist=self.lab.whitelist if whitelist is None else whitelist)

    def wait_prompt(self, count):
        self.pump(lambda: self.prompts >= count)

    def type_late(self, text):
        """提示已被取消之后才键入（模拟主人迟到的输入）。"""
        write_all(self.pty, text.encode() + b"\n")

    def echo(self):
        """主人终端当前是否回显（Linux 上对 pty 主端取属性即得到从端的 termios）。"""
        return bool(termios.tcgetattr(self.pty)[3] & termios.ECHO)

    # ---------- 分阶段门控（仅实验） ----------
    def hold(self, kind, points=None):
        gate = self.gates[kind]
        chosen = {bytes([value]) for value in (service.GATE_POINTS[kind] if points is None else points)}
        require(chosen <= gate.allowed)
        gate.points = chosen

    def wait_held(self, kind, count=1):
        gate = self.gates[kind]
        self.pump(lambda: len(gate.held) >= count)

    def release(self, kind, count=1):
        gate = self.gates[kind]
        require(0 < count <= len(gate.held))
        del gate.held[:count]
        write_all(gate.w, b"G" * count)

    def drop(self, kind, count=1):
        """被取消或锁定杀掉的工作进程不会再读 G：只在本地计数中去掉，绝不多写 G。"""
        gate = self.gates[kind]
        require(0 < count <= len(gate.held))
        del gate.held[:count]

    def unhold(self, kind=None):
        for name, gate in self.gates.items():
            if kind is None or name == kind:
                gate.points = set()
                if gate.held:
                    self.release(name, len(gate.held))

    # ---------- 进程生命周期 ----------
    def finish(self, timeout=60):
        try:
            self.process.wait(timeout)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        if self.owner_w is not None:
            os.close(self.owner_w)
            self.owner_w = None
        for agent in self.agents:
            if agent.w is not None:
                os.close(agent.w)
                agent.w = None
        deadline = time.monotonic() + 5
        while self.sources() and time.monotonic() < deadline:
            readable, _, _ = select.select(self.sources(), [], [], 0.5)
            for descriptor in readable:
                self.dispatch(descriptor)
        self.close()
        return self.process.returncode

    def close(self):
        for name in ("owner_w", "owner_r", "pty"):
            descriptor = getattr(self, name)
            if descriptor is not None:
                os.close(descriptor)
                setattr(self, name, None)
        for gate in self.gates.values():
            gate.close()
        for agent in self.agents:
            agent.close()
        if self in self.lab.services:
            self.lab.services.remove(self)

    def kill(self, signum):
        self.process.send_signal(signum)
        return self.finish()

    def shutdown(self):
        reply = self.owner("shutdown")
        return reply, self.finish()

    def hang_up(self):
        os.close(self.owner_w)
        self.owner_w = None
        return self.finish()


class Approver:
    """独立审批进程（EIP-191 AI Sign）：签名私钥只在其内随机生成，控制端代主人请求签名，服务只拿公钥。
    默认读只读实验时钟；real=True 用真实时钟（真实时钟冒烟专用，公钥只交给真实时钟服务）。"""

    def __init__(self, lab, real=False):
        self.lab = lab
        reader = None if real else lab.clock.reader()
        try:
            self.process = lab.spawn("approver", [] if reader is None else [reader], piped=True)
        finally:
            if reader is not None:
                os.close(reader)
        self.log = bytearray()
        lab.transcripts.append(("approver", self.log))
        self.send({"clock": "real"} if real else {"clock_fd": reader})
        self.key = self.receive()["public_key"]
        lab.observe(self.process.pid)

    def send(self, value):
        data = encode(value)
        self.log += data
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def receive(self):
        line = self.process.stdout.readline()
        require(line.endswith(b"\n"))
        self.log += line
        return json.loads(line)

    def sign(self, status, entry, principal=ALPHA, offset=0, lifetime=60, **override):
        """主人签一份 EIP-191 单次审批；status 为主人视图（含 grant_id、代次与当前修订）。"""
        scope = self.lab.scope
        request = {"op": "sign", "vault": scope["vault"], "group": scope["group"], "entry": entry,
                   "revision": status["revision"], "grant_id": status["grant_id"],
                   "grant_generation": status["generation"], "principal": principal,
                   "issued_offset": offset, "lifetime": lifetime}
        request.update(override)
        self.send(request)
        reply = self.receive()
        return reply["approval"], reply["signature"]

    def evidence(self):
        self.send({"op": "evidence"})
        return self.receive()

    def stop(self):
        self.process.stdin.close()
        self.log += self.process.stdout.read()
        return self.process.wait(timeout=30)


class Lab:
    """沙箱内的实验环境：可控时钟、合成库生成进程、独立审批进程、进程与转录记录。"""

    def __init__(self, report):
        self.report = report
        self.clock = clock.LabClockControl(START_WALL, START_BOOT)
        self.sequence = 0
        self.started = {}
        self.transcripts = []
        self.cmdlines = []
        self.environs = []
        self.logs = []
        self.processes = []
        self.services = []
        self.databases = []
        self.wrong = secrets.token_urlsafe(32)
        os.makedirs(LOGS, mode=0o700, exist_ok=True)
        self.make()
        self.approver = Approver(self)

    def spawn(self, role, pass_fds, piped):
        self.sequence += 1
        stem = f"{LOGS}/{self.sequence:02d}-{role}"
        argv = [PYTHON, "-IBS", "/app/main.py", role]
        files = [open(stem + ".stderr", "wb")]
        self.logs.append(stem + ".stderr")
        if not piped:
            files.append(open(stem + ".stdout", "wb"))
            self.logs.append(stem + ".stdout")
        try:
            process = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE if piped else files[1], stderr=files[0],
                                       pass_fds=tuple(pass_fds), cwd="/scratch", env=ENV)
        finally:
            for handle in files:
                handle.close()
        self.processes.append(process)
        self.cmdlines.append(" ".join(argv).encode())
        self.started[role] = self.started.get(role, 0) + 1
        return process

    def observe(self, pid):
        """记录进程命令行（任何人可读）并尝试读取环境变量（不可转储进程应拒绝）。"""
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as handle:
                self.cmdlines.append(handle.read())
        except OSError:
            self.cmdlines.append(b"")
        try:
            with open(f"/proc/{pid}/environ", "rb") as handle:
                self.environs.append((True, handle.read()))
        except OSError:
            self.environs.append((False, b""))

    def make(self):
        bundle = os.memfd_create("grantlab-bundle", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        process = self.spawn("make", [bundle], piped=True)
        output, _ = process.communicate(encode({"bundle_fd": bundle}), timeout=TIMEOUT)
        require(process.returncode == 0)
        fcntl.fcntl(bundle, fcntl.F_ADD_SEALS, SEALS)
        made = json.loads(output)
        self.bundle = bundle
        self.scope = made["scope"]
        self.master = made["secrets"]["master"]
        self.entry_passwords = list(made["secrets"]["entries"].values())
        self.maker_memory = made["memory"]
        self.whitelist = list(self.scope["candidates"])
        require(len(self.whitelist) == 3 and self.whitelist == sorted(self.whitelist))

    def sign(self, status, entry, **options):
        return self.approver.sign(status, entry, **options)

    def cleanup(self):
        for handle in list(self.services):
            try:
                handle.kill(signal.SIGKILL)
            except Exception:  # noqa: BLE001 - 清理尽力而为
                handle.close()
        for process in self.processes:
            if process.poll() is None:
                process.kill()
                process.wait()


class Checks:
    def __init__(self, lab, report):
        self.lab = lab
        self.report = report
        self.check = report.check
        self.candidates = lab.scope["candidates"]
        self.crypto, self.protocol, self.reviewer = reuse.signing()
        self.patterns = None
        self.main = Service(lab, STATE_DB)

    # ---------- 小工具 ----------
    def arguments(self, operation, entry=None, revision=None, **override):
        values = {"vault": self.lab.scope["vault"], "group": self.lab.scope["group"]}
        if operation != "create":
            values["entry"] = entry
        if operation != "inspect":
            values["revision"] = revision
        values.update(override)
        return values

    def op(self, agent, operation, entry=None, revision=None):
        return agent.tool("kv100_" + operation, self.arguments(operation, entry, revision))

    @staticmethod
    def use(agent, signed):
        approval, signature = signed
        return agent.tool(APPROVED_TOOL, {"approval": approval, "signature": signature})

    def signed_use(self, handle, entry=None, agent=None, approver=None, **sign):
        """凭据使用的唯一路径：主人取当前状态、经审批进程签一份单次审批，主体拿它调用 approved_use。"""
        status = handle.owner("status")
        signed = (approver or self.lab.approver).sign(status, entry or self.candidates[0], **sign)
        return self.use(agent or handle.alpha, signed)

    def step(self, name, function):
        began = time.monotonic()
        try:
            function()
        except Exception as error:  # noqa: BLE001 - 只记录类型名
            self.check("harness", f"{name}_{type(error).__name__}", False)
        self.report.evidence.setdefault("step_seconds", {})[name] = round(time.monotonic() - began, 1)

    def run(self):
        for name, function in (("auth_required", self.auth_required), ("scope_and_append", self.scope_and_append),
                               ("manage_lease", self.manage_lease), ("eip191", self.eip191),
                               ("credential_only", self.credential_only),
                               ("boundary", self.boundary), ("rollback", self.rollback),
                               ("memory_main", lambda: self.memory(self.main, "main")), ("gated", self.gated),
                               ("invalidation", self.invalidation), ("real_clock", self.real_clock),
                               ("isolated_memory", self.isolated_memory), ("stop", self.stop),
                               ("no_leak", self.no_leak)):
            self.step(name, function)

    # ---------- A：实际本人认证 ----------
    def auth_required(self):
        c, s, lab, cand = "auth_required", self.main, self.lab, self.candidates
        status = s.owner("status")
        self.check(c, "initial_no_grant", status["state"] == "none" and status["reauth_required"] is True
                   and status["key_resident"] is False)
        self.check(c, "owner_tty_idle_without_echo", s.echo() is False)
        self.check(c, "initial_tools_status_only", s.alpha.tools() == [STATUS_TOOL])
        self.check(c, "initial_inspect_denied", self.op(s.alpha, "inspect", cand[0]) == DENIED)
        error, view = s.alpha.tool(STATUS_TOOL, {})
        self.check(c, "initial_principal_status_none", error is False and view["state"] == "none"
                   and view["reauth_required"] is True)
        self.check(c, "manage_without_grant_denied", s.owner("manage", seconds=10)["status"] == "denied")
        prompts = s.prompts
        self.check(c, "wrong_password_denied", s.authenticate(password=lab.wrong)["status"] == "denied")
        self.check(c, "wrong_password_no_grant", s.owner("status")["state"] == "none")
        self.check(c, "whitelist_outside_bound_group_denied",
                   s.authenticate(whitelist=sorted(cand + [lab.scope["outside"]]))["status"] == "denied")
        self.check(c, "owner_prompted_for_each_attempt", s.prompts == prompts + 2)
        prompts = s.prompts
        for name, fields in (("unknown_principal", {"principal": "lab:agent:gamma"}),
                             ("malformed_principal", {"principal": "Alpha"}),
                             ("unsorted_whitelist", {"whitelist": list(reversed(cand))}),
                             ("empty_whitelist", {"whitelist": []}),
                             ("oversized_whitelist", {"whitelist": sorted(secrets.token_hex(16) for _ in range(17))}),
                             ("bad_uuid_whitelist", {"whitelist": ["X" * 32]}),
                             ("unknown_role", {"role": "admin"})):
            self.check(c, f"{name}_rejected", s.authenticate(**fields)["status"] == "denied")
        self.check(c, "invalid_requests_never_prompt", s.prompts == prompts)
        self.check(c, "failed_attempts_no_grant", s.owner("status")["state"] == "none")
        reply = s.authenticate()
        self.check(c, "owner_authentication_grants", reply["status"] == "granted" and reply["state"] == "active"
                   and reply["generation"] == 1)
        self.check(c, "fixed_ttl_14x24h", reply["remaining_seconds"] == TTL and reply["ttl_seconds"] == TTL
                   and reply["expires_at"] - reply["issued_at"] == TTL)
        self.check(c, "single_principal_and_whitelist_bound", reply["principal"] == ALPHA
                   and reply["whitelist"] == cand and reply["role"] == "append")
        self.check(c, "derived_key_resident_after_auth", reply["key_resident"] is True)
        self.check(c, "derived_key_promoted_from_staging", reply["key_active"] is True
                   and reply["key_staged"] is False)
        error, view = s.alpha.tool(STATUS_TOOL, {})
        self.check(c, "principal_status_full_ttl", error is False and view["state"] == "active"
                   and view["remaining_seconds"] == TTL)
        self.check(c, "password_prompt_without_echo", service.PASSWORD_PROMPT in s.pty_log
                   and lab.master.encode() not in s.pty_log and lab.wrong.encode() not in s.pty_log)

    # ---------- B：单一主体、白名单、新增追加默认、MCP 协议 ----------
    def scope_and_append(self):
        p, a, m = "principal_whitelist", "append_default", "mcp_protocol"
        s, lab, cand = self.main, self.lab, self.candidates
        unlisted, outside = lab.scope["unlisted"], lab.scope["outside"]
        alpha, beta = s.alpha, s.beta
        init = alpha.request("initialize", {"protocolVersion": service.MCP_VERSION, "capabilities": {},
                                            "clientInfo": {"name": "lab-agent", "version": "1"}})
        self.check(m, "initialize_protocol_version", init["result"]["protocolVersion"] == service.MCP_VERSION)
        alpha.send_line(encode({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.check(m, "ping_after_notification", alpha.request("ping")["result"] == {})
        self.check(m, "unknown_method_error", alpha.request("resources/list")["error"]["code"] == -32601)
        for name, line in (("malformed_json", b"{not json}\n"),
                           ("duplicate_keys", b'{"jsonrpc":"2.0","id":7001,"id":7002,"method":"ping"}\n'),
                           ("float_id", b'{"jsonrpc":"2.0","id":1.5,"method":"ping"}\n'),
                           ("non_object", b'["jsonrpc","2.0"]\n')):
            alpha.send_line(line)
            self.check(m, f"{name}_parse_error", alpha.wait(None)["error"]["code"] == -32700)
        self.check(m, "tools_call_missing_arguments_denied",
                   alpha.result(alpha.send("tools/call", {"name": STATUS_TOOL})) == DENIED)
        expected = sorted(["kv100_" + operation for operation in service.READ + service.ADD]
                          + [APPROVED_TOOL, STATUS_TOOL])
        self.check(a, "tools_read_and_append_by_default", alpha.tools() == expected)
        self.check(p, "other_principal_tools_status_only", beta.tools() == [STATUS_TOOL])
        self.check(p, "other_principal_status_denied", beta.tool(STATUS_TOOL, {}) == DENIED)
        self.check(p, "other_principal_inspect_denied", self.op(beta, "inspect", cand[0]) == DENIED)
        error, view = alpha.tool(STATUS_TOOL, {})
        self.check(p, "principal_status_redacted", error is False and view["state"] == "active"
                   and not {"grant_id", "whitelist", "principal", "generation", "revision", "key_resident"} & set(view))
        revision = vault_revision(s.database)
        error, present = self.op(alpha, "inspect", cand[0])
        self.check(p, "whitelisted_inspect_metadata_only",
                   error is False and present == {"status": "present", "entry": cand[0], "revision": revision})
        self.check(p, "whitelisted_approved_use_verified_without_plaintext", self.signed_use(s) == VERIFIED)
        self.check(p, "other_principal_approved_use_denied", self.signed_use(s, agent=beta) == DENIED)
        self.check(p, "approval_signed_for_other_principal_denied", self.signed_use(s, principal=BETA) == DENIED)
        for name, entry in (("unlisted_in_group", unlisted), ("other_group", outside)):
            self.check(p, f"{name}_inspect_denied", self.op(alpha, "inspect", entry) == DENIED)
            self.check(p, f"{name}_approved_use_denied", self.signed_use(s, entry=entry) == DENIED)
            self.check(p, f"{name}_field_denied", self.op(alpha, "field", entry, revision) == DENIED)
        base = self.arguments("inspect", cand[0])
        tampering = {
            "wrong_vault": ("kv100_inspect", dict(base, vault="0" * 32)),
            "other_group": ("kv100_inspect", dict(base, group=lab.scope["other_group"])),
            "extra_argument": ("kv100_inspect", dict(base, revision=revision)),
            "missing_revision": ("kv100_field", base),
            "uppercase_entry": ("kv100_inspect", dict(base, entry=cand[0].upper())),
            "bad_revision": ("kv100_field", dict(base, revision="g" * 64)),
            "non_string_entry": ("kv100_inspect", dict(base, entry=7)),
            "unknown_tool": ("kv100_export", base),
            "unprefixed_tool": ("inspect", base),
            "create_with_entry": ("kv100_create", dict(self.arguments("create", revision=revision), entry=cand[0])),
            "status_with_arguments": (STATUS_TOOL, {"verbose": True}),
        }
        for name, (tool, values) in tampering.items():
            self.check(p, f"schema_{name}_denied", alpha.tool(tool, values) == DENIED)
        self.check(p, "denials_left_vault_unchanged", vault_revision(s.database) == revision)
        current = revision
        for operation in ("field", "note", "attachment", "version"):
            error, saved = self.op(alpha, operation, cand[0], current)
            ok = (error is False and saved.get("status") == "saved" and saved.get("revision") != current
                  and REVISION.fullmatch(saved.get("revision") or "") is not None)
            self.check(a, f"{operation}_appended_by_default", ok and vault_revision(s.database) == saved["revision"])
            if ok:
                current = saved["revision"]
        self.check(a, "stale_revision_conflict", self.op(alpha, "field", cand[0], revision) == CONFLICT)
        self.check(a, "conflict_left_vault_unchanged", vault_revision(s.database) == current)
        error, created = self.op(alpha, "create", revision=current)
        self.check(a, "create_new_entry_in_bound_group", error is False and created.get("status") == "saved"
                   and created.get("entry") not in cand + [unlisted, outside])
        if error is False:
            current = created["revision"]
        self.check(a, "created_entry_not_whitelisted",
                   self.op(alpha, "inspect", created.get("entry") or "0" * 32) == DENIED)
        self.check(a, "credential_still_usable_after_appends", self.signed_use(s) == VERIFIED)
        for operation in service.MANAGE:
            self.check(a, f"{operation}_denied_without_lease", self.op(alpha, operation, cand[1], current) == DENIED)
        self.check(a, "management_denials_left_vault_unchanged", vault_revision(s.database) == current)
        reply = s.authenticate(role="read")
        self.check(a, "read_role_grant", reply["status"] == "granted" and reply["role"] == "read")
        self.check(a, "read_role_tools", alpha.tools() == sorted(["kv100_inspect", APPROVED_TOOL, STATUS_TOOL]))
        self.check(a, "read_role_field_denied", self.op(alpha, "field", cand[0], current) == DENIED)
        self.check(a, "read_role_create_denied", self.op(alpha, "create", revision=current) == DENIED)
        self.check(a, "read_role_inspect_allowed", self.op(alpha, "inspect", cand[0])[1].get("status") == "present")
        self.check(a, "read_role_approved_use_verified", self.signed_use(s) == VERIFIED)
        reply = s.authenticate()
        self.check(a, "append_role_restored", reply["status"] == "granted" and reply["role"] == "append")

    # ---------- C：显式管理最长 60 秒 ----------
    def manage_lease(self):
        c, s, lab, cand = "manage_lease", self.main, self.lab, self.candidates
        alpha = s.alpha
        prompts = s.prompts
        for name, value in (("61", 61), ("zero", 0), ("negative", -1), ("string", "60"), ("boolean", True)):
            self.check(c, f"manage_rejects_{name}", s.owner("manage", seconds=value)["status"] == "denied")
        self.check(c, "invalid_durations_never_prompt", s.prompts == prompts)
        self.check(c, "refused_without_allow", s.owner("manage", answer="no", seconds=60)["status"] == "denied")
        self.check(c, "refusal_leaves_no_lease", s.owner("status")["manage_remaining_seconds"] == 0
                   and not MANAGE_TOOLS & set(alpha.tools()))
        reply = s.owner("manage", answer="ALLOW", seconds=60)
        self.check(c, "explicit_allow_60s", reply["status"] == "manage_granted"
                   and reply["manage_remaining_seconds"] == 60)
        self.check(c, "confirmation_on_owner_tty_only", s.prompts == prompts + 2 and b"Type ALLOW: " in s.pty_log)
        self.check(c, "manage_tools_listed_during_lease", MANAGE_TOOLS <= set(alpha.tools()))
        current = vault_revision(s.database)
        error, renamed = self.op(alpha, "rename", cand[1], current)
        self.check(c, "rename_saved_during_lease", error is False and renamed.get("status") == "saved")
        current = vault_revision(s.database)
        self.check(c, "lease_still_whitelist_only", self.op(alpha, "rename", lab.scope["unlisted"], current) == DENIED)
        self.check(c, "lease_other_principal_denied", self.op(s.beta, "rename", cand[1], current) == DENIED)
        lab.clock.advance(59)
        error, reset = self.op(alpha, "reset_username", cand[1], current)
        self.check(c, "lease_active_at_59s", error is False and reset.get("status") == "saved")
        current = vault_revision(s.database)
        error, rotated = self.op(alpha, "rotate", cand[2], current)
        self.check(c, "rotate_saved_during_lease", error is False and rotated.get("status") == "saved")
        current = vault_revision(s.database)
        lab.clock.advance(1)
        self.check(c, "lease_ends_at_exactly_60s", self.op(alpha, "rename", cand[1], current) == DENIED)
        self.check(c, "manage_tools_hidden_after_lease", not MANAGE_TOOLS & set(alpha.tools()))
        self.check(c, "status_manage_zero_after_lease", s.owner("status")["manage_remaining_seconds"] == 0)
        reply = s.owner("manage", answer="ALLOW", seconds=30)
        self.check(c, "explicit_allow_30s", reply["status"] == "manage_granted"
                   and reply["manage_remaining_seconds"] == 30)
        ended = s.owner("end_manage")
        self.check(c, "owner_end_manage", ended["manage_remaining_seconds"] == 0
                   and self.op(alpha, "rename", cand[1], current) == DENIED)
        error, field = self.op(alpha, "field", cand[1], current)
        self.check(c, "append_default_unaffected_by_lease", error is False and field.get("status") == "saved")

    # ---------- D：EIP-191 AI Sign 独立单次审批 ----------
    def eip191(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        c, s, lab, cand = "eip191_single_use", self.main, self.lab, self.candidates
        alpha, beta = s.alpha, s.beta
        status = s.owner("status")
        generation = status["generation"]
        verified = 0

        def succeeded(outcome):
            nonlocal verified
            verified += outcome == VERIFIED
            return outcome == VERIFIED

        signed = lab.sign(status, cand[0])
        self.check(c, "fresh_approval_verified", succeeded(self.use(alpha, signed)))
        self.check(c, "replay_denied", self.use(alpha, signed) == DENIED)
        self.check(c, "nonce_spent_and_completed_once", spent(s.database, signed) == [(generation, 1)])
        signed = lab.sign(status, cand[0])
        self.check(c, "other_principal_cannot_use", self.use(beta, signed) == DENIED)
        self.check(c, "other_principal_did_not_burn_nonce", succeeded(self.use(alpha, signed)))
        cases = {"signed_for_other_principal": (cand[0], {"principal": BETA}),
                 "unlisted_entry": (lab.scope["unlisted"], {}),
                 "lifetime_61s": (cand[0], {"lifetime": 61}),
                 "already_expired": (cand[0], {"offset": -120, "lifetime": 60}),
                 "not_yet_valid": (cand[0], {"offset": 30, "lifetime": 30}),
                 "wrong_grant_id": (cand[0], {"grant_id": "0" * 32}),
                 "previous_generation": (cand[0], {"grant_generation": generation - 1})}
        for name, (entry, override) in cases.items():
            self.check(c, f"{name}_denied", self.use(alpha, lab.sign(status, entry, **override)) == DENIED)
        # 签名合法但所载修订已不是当前修订：预留时 Conflict，nonce 不消耗。
        stale = lab.sign(status, cand[0], revision=lab.scope["revision"])
        self.check(c, "stale_revision_conflict_at_reserve", lab.scope["revision"] != status["revision"]
                   and self.use(alpha, stale) == CONFLICT)
        self.check(c, "stale_revision_did_not_burn_nonce", spent(s.database, stale) == [])
        approval, signature = lab.sign(status, cand[0])
        tampered = {"entry": (dict(approval, entry=cand[1]), signature),
                    "parameters": (dict(approval, parameters={"purpose": "export"}), signature),
                    "expiry": (dict(approval, expires_at=approval["expires_at"] + 1), signature),
                    "signature_byte": (approval, flip(signature)),
                    "high_s": (approval, high_s(self.crypto, signature)),
                    "truncated_signature": (approval, signature[:-2])}
        for name, forged in tampered.items():
            self.check(c, f"tampered_{name}_denied", self.use(alpha, forged) == DENIED)
        self.check(c, "extra_argument_denied", alpha.tool(APPROVED_TOOL, {"approval": approval, "signature": signature,
                                                                          "entry": cand[0]}) == DENIED)
        self.check(c, "failed_attempts_did_not_burn_nonce", succeeded(self.use(alpha, (approval, signature))))
        foreign = ec.generate_private_key(ec.SECP256K1())
        issued = lab.clock.wall // NS
        scope = {"key": lab.approver.key, "vault": lab.scope["vault"], "group": lab.scope["group"],
                 "entry": cand[0], "revision": status["revision"], "grant_id": status["grant_id"],
                 "grant_generation": generation, "principal": ALPHA}
        forged = approver.statement(self.protocol, scope, issued, issued + 60, secrets.token_hex(32))
        self.check(c, "foreign_signer_denied",
                   self.use(alpha, (forged, self.reviewer.sign(foreign, self.protocol.display(forged)))) == DENIED)
        signed = lab.sign(status, cand[0], lifetime=10)
        lab.clock.advance(10)
        self.check(c, "approval_expired_after_lifetime", self.use(alpha, signed) == DENIED)
        approval, signature = lab.sign(status, cand[0])
        idents = alpha.calls([(APPROVED_TOOL, {"approval": approval, "signature": signature})] * 2)
        outcomes = sorted(alpha.result(ident)[1]["status"] for ident in idents)
        self.check(c, "concurrent_double_spend_single_success", outcomes == ["denied", "verified"])
        verified += outcomes == ["denied", "verified"]
        self.check(c, "approval_does_not_widen_scope", self.op(alpha, "inspect", lab.scope["unlisted"]) == DENIED)
        self.check(c, "only_successful_approvals_spent", query(
            s.database, "SELECT count(*), coalesce(sum(complete), 0) FROM spent WHERE generation=?",
            (generation,)) == [(verified, verified)])

    # ---------- D（续）：凭据实际使用只经 EIP-191 ----------
    def credential_only(self):
        """旧 kv100_use 直调彻底拒绝（不列出、任何参数形状都拒）；approved_use 缺签名、空签名、格式错或零签名、
        缺审批一律拒绝且不消耗 nonce、不写库；同一审批带合法签名恰好通过一次；inspect 与默认新增追加保留。"""
        c, s, lab, cand = "credential_use_eip191_only", self.main, self.lab, self.candidates
        alpha, beta = s.alpha, s.beta
        status = s.owner("status")
        generation, revision = status["generation"], vault_revision(s.database)
        spent_before = query(s.database, "SELECT count(*) FROM spent")[0][0]
        commits_before = commits(s.database, generation)
        tools = alpha.tools()
        self.check(c, "direct_use_tool_not_listed", "kv100_use" not in tools and APPROVED_TOOL in tools)
        approval, signature = lab.sign(status, cand[0])
        direct = self.arguments("inspect", cand[0])
        for name, agent, arguments in (
                ("direct_use_without_revision", alpha, direct),
                ("direct_use_with_revision", alpha, dict(direct, revision=revision)),
                ("direct_use_with_approval_fields", alpha,
                 dict(direct, revision=revision, approval=approval, signature=signature)),
                ("direct_use_other_principal", beta, dict(direct, revision=revision))):
            self.check(c, f"{name}_denied", agent.tool("kv100_use", arguments) == DENIED)
        for name, arguments in (("missing_signature", {"approval": approval}),
                                ("empty_signature", {"approval": approval, "signature": ""}),
                                ("null_signature", {"approval": approval, "signature": None}),
                                ("bare_prefix_signature", {"approval": approval, "signature": "0x"}),
                                ("zero_signature", {"approval": approval, "signature": "0x" + "0" * 130}),
                                ("missing_approval", {"signature": signature}),
                                ("empty_arguments", {})):
            self.check(c, f"approved_use_{name}_denied", alpha.tool(APPROVED_TOOL, arguments) == DENIED)
        self.check(c, "unsigned_attempts_burned_and_wrote_nothing",
                   query(s.database, "SELECT count(*) FROM spent")[0][0] == spent_before
                   and commits(s.database, generation) == commits_before and vault_revision(s.database) == revision)
        self.check(c, "same_approval_with_valid_signature_verified_once",
                   self.use(alpha, (approval, signature)) == VERIFIED and self.use(alpha, (approval, signature)) == DENIED
                   and spent(s.database, (approval, signature)) == [(generation, 1)])
        error, present = self.op(alpha, "inspect", cand[0])
        self.check(c, "inspect_kept", error is False and present.get("status") == "present")
        error, saved = self.op(alpha, "field", cand[0], vault_revision(s.database))
        self.check(c, "default_append_kept", error is False and saved.get("status") == "saved")

    # ---------- E：固定窗口边界、不滑动、剩余时间与到期提醒 ----------
    def boundary(self):
        b, r, s, lab, cand = "boundary", "status_reminders", self.main, self.lab, self.candidates
        alpha = s.alpha
        granted = s.authenticate()
        wall0, boot0 = lab.clock.wall, lab.clock.boot
        # TTL-1ns 处的 1 秒审批要求授权从整秒开始（实验时钟此前只按整秒推进）。
        require(wall0 % NS == 0)
        expires_at, generation = granted["expires_at"], granted["generation"]
        self.check(r, "fresh_grant_full_ttl", granted["remaining_seconds"] == TTL and expires_at == wall0 // NS + TTL)
        self.check(r, "no_reminder_at_issue", s.owner("reminders")["reminders"] == [])

        def at(remaining_ns):
            lab.clock.set(wall0 + TTL * NS - remaining_ns, boot0 + TTL * NS - remaining_ns)

        def non_sliding(label, remaining):
            status = s.owner("status")
            error, view = alpha.tool(STATUS_TOOL, {})
            self.check(b, f"non_sliding_{label}", status["expires_at"] == expires_at
                       and status["remaining_seconds"] == remaining and error is False
                       and view["expires_at"] == expires_at and view["remaining_seconds"] == remaining)

        for day in (1, 7):
            at((TTL - day * DAY) * NS)
            self.check(b, f"approved_use_on_day_{day}", self.signed_use(s) == VERIFIED)
            non_sliding(f"day_{day}", TTL - day * DAY)
        at((72 * HOUR + 1) * NS)
        self.check(r, "no_reminder_before_72h", s.owner("reminders")["reminders"] == [])
        for threshold, level in ((72 * HOUR, "72h"), (24 * HOUR, "24h"), (HOUR, "1h")):
            at(threshold * NS)
            items = s.owner("reminders")["reminders"]
            self.check(r, f"reminder_{level}", items == [{"kind": "expiry_warning", "generation": generation,
                                                          "threshold_seconds": threshold,
                                                          "remaining_seconds": threshold,
                                                          "expires_at": expires_at, "suppressed": 0}])
            self.check(r, f"reminder_{level}_delivered_once", s.owner("reminders")["reminders"] == [])
            error, view = alpha.tool(STATUS_TOOL, {})
            self.check(r, f"principal_status_level_{level}", error is False and view["reminder_level"] == level)
            self.check(b, f"approved_use_with_{level}_left", self.signed_use(s) == VERIFIED)
            non_sliding(f"{level}_left", threshold)
        at(30 * NS)
        status = s.owner("status")
        self.check(b, "approval_beyond_parent_denied", self.use(alpha, lab.sign(status, cand[0], lifetime=60)) == DENIED)
        self.check(b, "approval_within_parent_verified",
                   self.use(alpha, lab.sign(status, cand[0], lifetime=20)) == VERIFIED)
        reply = s.owner("manage", answer="ALLOW", seconds=60)
        self.check(b, "lease_capped_by_parent_expiry", reply["status"] == "manage_granted"
                   and reply["manage_remaining_seconds"] == 30)
        s.owner("end_manage")
        at(1)
        held = lab.sign(s.owner("status"), cand[0], lifetime=1)
        self.check(b, "approved_use_at_ttl_minus_1ns", self.signed_use(s, lifetime=1) == VERIFIED)
        self.check(b, "remaining_1s_at_ttl_minus_1ns", s.owner("status")["remaining_seconds"] == 1)
        at(0)
        time.sleep(4 * service.TICK_SECONDS)
        self.check(b, "expiry_detected_without_request", query(
            s.database, "SELECT state FROM grants WHERE generation=?", (generation,)) == [("expired",)])
        status = s.owner("status")
        self.check(b, "expired_at_exact_ttl", status["state"] == "expired" and status["reauth_required"] is True
                   and status["remaining_seconds"] == 0)
        self.check(b, "key_cleared_at_expiry", status["key_resident"] is False)
        self.check(b, "approval_signed_before_expiry_denied_at_exact_ttl", self.use(alpha, held) == DENIED)
        self.check(b, "tools_status_only_after_expiry", alpha.tools() == [STATUS_TOOL])
        items = s.owner("reminders")["reminders"]
        self.check(r, "expired_notice", items == [{"kind": "expired", "generation": generation, "reason": "expired",
                                                   "reauth_required": True}])
        self.check(r, "expired_notice_once", s.owner("reminders")["reminders"] == [])
        error, view = alpha.tool(STATUS_TOOL, {})
        self.check(r, "principal_sees_reauth_required", error is False and view["state"] == "expired"
                   and view["reauth_required"] is True and view["reminder_level"] == "reauth")
        self.check(b, "manage_denied_after_expiry", s.owner("manage", seconds=10)["status"] == "denied")
        reply = s.authenticate()
        self.check(b, "reauth_opens_new_fixed_window", reply["status"] == "granted"
                   and reply["generation"] == generation + 1 and reply["remaining_seconds"] == TTL
                   and reply["expires_at"] == lab.clock.wall // NS + TTL)

    # ---------- F：时钟回拨 ----------
    def rollback(self):
        c, s, lab, cand = "clock_rollback", self.main, self.lab, self.candidates
        alpha = s.alpha
        s.authenticate()
        lab.clock.set(wall_ns=lab.clock.wall - NS // 2)
        self.check(c, "wall_back_half_second_tolerated", self.signed_use(s) == VERIFIED)
        lab.clock.set(wall_ns=lab.clock.wall - 2 * NS)
        time.sleep(4 * service.TICK_SECONDS)
        self.check(c, "wall_back_detected_without_request", latest_state(s.database) == "clock_rollback")
        self.check(c, "wall_back_denied", self.signed_use(s) == DENIED)
        status = s.owner("status")
        self.check(c, "rollback_clears_key_requires_reauth", status["state"] == "clock_rollback"
                   and status["reauth_required"] is True and status["key_resident"] is False)
        lab.clock.set(lab.clock.wall + 10 * NS, lab.clock.boot + 10 * NS)
        self.check(c, "restoring_clock_does_not_revive", self.signed_use(s) == DENIED
                   and s.owner("status")["state"] == "clock_rollback")
        # 以下两项先在时钟变化前签好审批，确认是回拨检测（而不是审批时间窗）拒绝了使用。
        s.authenticate()
        before = lab.sign(s.owner("status"), cand[0])
        lab.clock.set(boot_ns=lab.clock.boot - NS)
        self.check(c, "boottime_back_denied", self.use(alpha, before) == DENIED
                   and s.owner("status")["state"] == "clock_rollback")
        s.authenticate()
        before = lab.sign(s.owner("status"), cand[0])
        lab.clock.advance(5, wall=False)
        self.check(c, "wall_frozen_while_boottime_advances_denied",
                   self.use(alpha, before) == DENIED and s.owner("status")["state"] == "clock_rollback")
        s.authenticate()
        lab.clock.set(wall_ns=lab.clock.wall + 3 * DAY * NS)
        status = s.owner("status")
        self.check(c, "wall_forward_step_counts_toward_expiry", status["state"] == "active"
                   and status["remaining_seconds"] == TTL - 3 * DAY)
        lab.clock.advance(1)
        self.check(c, "normal_progress_after_reauth", self.signed_use(s) == VERIFIED)

    # ---------- J：禁换出内存与隔离证据 ----------
    def memory(self, handle, label):
        m = "memory_protection"
        evidence = handle.owner("evidence")
        process, region, workers = evidence["process"], evidence["region"], evidence["workers"]
        self.check(m, f"{label}_service_no_swap", process["vm_swap_kb"] == 0)
        self.check(m, f"{label}_service_resident_all_locked", process["unlocked_resident_vmas"] == 0
                   and process["vm_locked_kb"] > 0)
        self.check(m, f"{label}_service_not_dumpable", process["dumpable"] == 0)
        self.check(m, f"{label}_service_seccomp_filter", evidence["seccomp"] == 2)
        self.check(m, f"{label}_key_in_locked_secretmem", region == {
            "secretmem_mapping": True, "secretmem_vm_locked": True, "secretmem_vm_dontdump": True,
            "secretmem_swap_kb": 0})
        self.check(m, f"{label}_secretmem_unreadable_via_proc_mem", evidence["region_proc_mem_blocked"] is True)
        self.check(m, f"{label}_workers_locked_no_swap", workers["workers"] > 0 and workers["max_vm_swap_kb"] == 0
                   and workers["max_unlocked_resident_vmas"] == 0 and workers["max_dumpable"] == 0)
        self.check(m, f"{label}_workers_all_reported", workers["evidence_missing"] == 0)
        self.report.evidence[f"memory_{label}"] = {
            "service_vm_locked_kb": process["vm_locked_kb"], "service_vm_swap_kb": process["vm_swap_kb"],
            "service_unlocked_resident_vmas": process["unlocked_resident_vmas"],
            "service_droppable_vmas": process["droppable_vmas"], "workers": workers}

    # ---------- H + I + 租约绑定 + 在途取消 + 修订复核：分阶段门控服务 ----------
    def gated(self):
        handle = Service(self.lab, GATED_DB, gates=service.KINDS)
        try:
            for name, function in (("cross_generation", self.cross_generation),
                                   ("revoke_races", self.revoke_races),
                                   ("lease_binding", self.lease_binding),
                                   ("inflight_cancel", self.inflight_cancel),
                                   ("revision_rechecks", self.revision_rechecks)):
                self.step(f"gated_{name}", lambda function=function: function(handle))
                handle.answer = None
                handle.unhold()
            self.report.evidence["gates"] = {kind: {"held": gate.total_held, "auto_passed": gate.passed}
                                             for kind, gate in sorted(handle.gates.items())}
            self.memory(handle, "gated")
            self.check("memory_protection", "gated_killed_worker_accounted",
                       handle.owner("evidence")["workers"]["killed"] >= 1)
        finally:
            if handle in self.lab.services:
                try:
                    handle.unhold()
                    handle.shutdown()
                except Exception:  # noqa: BLE001
                    handle.kill(signal.SIGKILL)

    def cross_generation(self, g):
        c, lab, cand = "cross_generation_replay", self.lab, self.candidates
        first = g.authenticate()
        revision = vault_revision(GATED_DB)
        g.hold("vault")
        ident = g.alpha.call("kv100_field", self.arguments("field", cand[0], revision))
        g.wait_held("vault")
        second = g.authenticate()
        self.check(c, "reauth_while_worker_held", second["status"] == "granted"
                   and second["generation"] == first["generation"] + 1)
        g.release("vault")
        self.check(c, "held_ticket_previous_generation_denied", g.alpha.result(ident) == DENIED)
        self.check(c, "held_ticket_vault_unchanged", vault_revision(GATED_DB) == revision
                   and commits(GATED_DB, first["generation"]) == [])
        g.unhold("vault")
        # 审批进程分别停在使用前（U）与提交前（R）时重新认证换代：都拒绝，预留的 nonce 永不完成、不能重放。
        for point, label in ((b"U", "before_use"), (b"R", "before_commit")):
            status = g.owner("status")
            signed = lab.sign(status, cand[0])
            g.hold("approved", point)
            ident = g.alpha.call(APPROVED_TOOL, {"approval": signed[0], "signature": signed[1]})
            g.wait_held("approved")
            reauth = g.authenticate()
            g.release("approved")
            self.check(c, f"held_approval_{label}_previous_generation_denied", g.alpha.result(ident) == DENIED
                       and reauth["generation"] == status["generation"] + 1)
            self.check(c, f"held_approval_{label}_reserved_never_completed",
                       spent(GATED_DB, signed) == [(status["generation"], 0)])
            g.unhold("approved")
            self.check(c, f"approval_{label}_replay_in_new_generation_denied", self.use(g.alpha, signed) == DENIED)
        status = g.owner("status")
        unused = lab.sign(status, cand[0])
        g.authenticate()
        self.check(c, "unused_approval_previous_generation_denied", self.use(g.alpha, unused) == DENIED)
        reply = g.owner("manage", answer="ALLOW", seconds=60)
        self.check(c, "lease_opened_in_generation", reply["status"] == "manage_granted")
        g.authenticate()
        current = vault_revision(GATED_DB)
        self.check(c, "lease_not_carried_to_new_generation", self.op(g.alpha, "rename", cand[0], current) == DENIED)
        self.check(c, "current_generation_approved_use_works", self.signed_use(g) == VERIFIED)

    def revoke_races(self, g):
        c, b, lab, cand = "concurrent_revoke_commit", "boundary", self.lab, self.candidates
        g.hold("vault")
        granted = g.authenticate()
        revision = vault_revision(GATED_DB)
        ident = g.alpha.call("kv100_field", self.arguments("field", cand[0], revision))
        g.wait_held("vault")
        reply = g.owner("revoke")
        g.release("vault")
        self.check(c, "revoke_before_commit_denied", g.alpha.result(ident) == DENIED and reply["state"] == "revoked")
        self.check(c, "revoke_before_commit_nothing_written", vault_revision(GATED_DB) == revision
                   and commits(GATED_DB, granted["generation"]) == [])
        granted = g.authenticate()
        ident = g.alpha.call("kv100_field", self.arguments("field", cand[0], revision))
        g.wait_held("vault")
        g.release("vault")
        error, saved = g.alpha.result(ident)
        reply = g.owner("revoke")
        sequence = commits(GATED_DB, granted["generation"])
        self.check(c, "commit_before_revoke_saved", error is False and saved.get("status") == "saved"
                   and vault_revision(GATED_DB) == saved.get("revision"))
        self.check(c, "commit_before_revoke_serialized", reply["state"] == "revoked" and len(sequence) == 1
                   and sequence[0] < ended_seq(GATED_DB, granted["generation"]))
        granted = g.authenticate()
        revision = vault_revision(GATED_DB)
        ident = g.alpha.call("kv100_field", self.arguments("field", cand[0], revision))
        g.wait_held("vault")
        reply = g.owner("lock")
        self.check(c, "lock_kills_held_worker", g.alpha.result(ident) == DENIED and reply["state"] == "locked"
                   and reply["key_resident"] is False)
        g.drop("vault")
        self.check(c, "lock_nothing_written", vault_revision(GATED_DB) == revision
                   and commits(GATED_DB, granted["generation"]) == [])
        g.authenticate()
        ident = g.alpha.call("kv100_inspect", self.arguments("inspect", cand[0]))
        g.wait_held("vault")
        lab.clock.advance(grant.OPERATION_SECONDS)
        g.release("vault")
        self.check(b, "held_operation_past_30s_denied", g.alpha.result(ident) == DENIED)
        g.authenticate()
        wall0, boot0 = lab.clock.wall, lab.clock.boot
        lab.clock.set(wall0 + TTL * NS - 5 * NS, boot0 + TTL * NS - 5 * NS)
        ident = g.alpha.call("kv100_inspect", self.arguments("inspect", cand[0]))
        g.wait_held("vault")
        lab.clock.advance(5)
        g.release("vault")
        self.check(b, "held_operation_past_parent_expiry_denied", g.alpha.result(ident) == DENIED
                   and g.owner("status")["state"] == "expired")
        chooser = random.Random(111)
        totals = {"present": 0, "saved": 0, "conflict": 0, "denied": 0}
        rounds = 8
        for number in range(rounds):
            granted = g.authenticate()
            generation = granted["generation"]
            revision = vault_revision(GATED_DB)
            operations = [chooser.choice(("inspect", "field")) for _ in range(chooser.randint(2, 4))]
            idents = g.alpha.calls([("kv100_" + operation, self.arguments(
                operation, cand[0], None if operation == "inspect" else revision)) for operation in operations])
            g.wait_held("vault", len(idents))
            g.release("vault", len(idents))
            time.sleep(chooser.choice((0, 0, 0.001, 0.003, 0.01, 0.03)))
            reply = g.owner("revoke")
            statuses = [g.alpha.result(ident)[1].get("status") for ident in idents]
            sequence = commits(GATED_DB, generation)
            ended = ended_seq(GATED_DB, generation)
            saved = [status for status in statuses if status == "saved"]
            final = vault_revision(GATED_DB)
            self.check(c, f"randomized_round_{number}", reply["state"] == "revoked" and set(statuses) <= set(totals)
                       and statuses.count("present") + len(saved) == len(sequence)
                       and all(seq < ended for seq in sequence) and len(saved) <= 1
                       and (final != revision) == bool(saved))
            for status in statuses:
                totals[status] = totals.get(status, 0) + 1
        self.report.evidence["revoke_race_rounds"] = dict(totals, rounds=rounds)
        g.unhold("vault")

    def lease_binding(self, g):
        """进程级：借管理租约的票据绑定签发时的 lease_id。工作进程停在提交前（R）时，结束管理后重开、
        租约到期后重开、超过 30 秒短操作上限都拒绝旧票；同一租约内放行则保存（正对照）；默认新增追加
        不借租约，不受租约变化影响；读角色借租约的新增追加同样绑定。"""
        c, lab, cand = "lease_binding", self.lab, self.candidates
        generation = g.authenticate()["generation"]

        def held(operation, entry):
            revision = vault_revision(GATED_DB)
            ident = g.alpha.call("kv100_" + operation, self.arguments(operation, entry, revision))
            g.wait_held("vault")
            return ident, revision

        require(g.owner("manage", answer="ALLOW", seconds=60)["status"] == "manage_granted")
        g.hold("vault")
        ident, _ = held("rename", cand[1])
        g.release("vault")
        error, saved = g.alpha.result(ident)
        self.check(c, "held_ticket_same_lease_saved", error is False and saved.get("status") == "saved")
        before = commits(GATED_DB, generation)
        ident, revision = held("rename", cand[1])
        ended = g.owner("end_manage")
        reopened = g.owner("manage", answer="ALLOW", seconds=60)
        g.release("vault")
        self.check(c, "end_then_reopen_rejects_held_ticket", g.alpha.result(ident) == DENIED
                   and ended["manage_remaining_seconds"] == 0 and reopened["status"] == "manage_granted")
        self.check(c, "end_then_reopen_nothing_written", vault_revision(GATED_DB) == revision
                   and commits(GATED_DB, generation) == before)
        g.unhold("vault")
        error, saved = self.op(g.alpha, "rename", cand[1], vault_revision(GATED_DB))
        self.check(c, "new_ticket_under_reopened_lease_saved", error is False and saved.get("status") == "saved")
        require(g.owner("manage", answer="ALLOW", seconds=10)["status"] == "manage_granted")
        g.hold("vault")
        ident, revision = held("rotate", cand[2])
        lab.clock.advance(10)
        reopened = g.owner("manage", answer="ALLOW", seconds=60)
        g.release("vault")
        self.check(c, "expiry_then_reopen_rejects_held_ticket", g.alpha.result(ident) == DENIED
                   and reopened["status"] == "manage_granted" and vault_revision(GATED_DB) == revision)
        ident, revision = held("rename", cand[1])
        lab.clock.advance(grant.OPERATION_SECONDS)
        status = g.owner("status")
        g.release("vault")
        self.check(c, "held_ticket_past_30s_cap_denied_while_lease_active", g.alpha.result(ident) == DENIED
                   and status["manage_remaining_seconds"] == 30 and vault_revision(GATED_DB) == revision)
        g.owner("end_manage")
        ident, revision = held("field", cand[0])
        g.owner("manage", answer="ALLOW", seconds=60)
        g.owner("end_manage")
        g.release("vault")
        error, saved = g.alpha.result(ident)
        self.check(c, "held_default_append_unaffected_by_lease_changes", error is False
                   and saved.get("status") == "saved" and vault_revision(GATED_DB) == saved.get("revision"))
        g.unhold("vault")
        require(g.authenticate(role="read")["status"] == "granted")
        require(g.owner("manage", answer="ALLOW", seconds=60)["status"] == "manage_granted")
        g.hold("vault")
        ident, revision = held("field", cand[0])
        g.owner("end_manage")
        g.owner("manage", answer="ALLOW", seconds=60)
        g.release("vault")
        self.check(c, "read_role_borrowed_append_rejected_after_reopen", g.alpha.result(ident) == DENIED
                   and vault_revision(GATED_DB) == revision)
        g.unhold("vault")
        error, saved = self.op(g.alpha, "field", cand[0], revision)
        self.check(c, "read_role_append_under_current_lease_saved", error is False and saved.get("status") == "saved")
        g.owner("end_manage")

    def inflight_cancel(self, g):
        """进程级取消：撤销/锁定当场取消在途认证（口令尚未输入，或派生密钥已写入暂存区停在 K），结束管理/撤销
        当场取消在途确认（ALLOW 尚未输入，或已读到停在 C）。迟到的口令、密钥写入与 ALLOW 都不能复活授权或租约；
        迟到键入不回显、也不会被下一次提示读到。"""
        c, lab, cand = "inflight_cancel", self.lab, self.candidates
        fields = {"principal": ALPHA, "role": "append", "whitelist": lab.whitelist}
        generation = g.authenticate()["generation"]
        # 1. 撤销取消等待口令的再认证，然后迟到键入真实主密码。
        prompts = g.prompts
        pending = g.owner_send("authenticate", **fields)
        g.wait_prompt(prompts + 1)
        reply = g.owner("revoke")
        outcome = g.owner_wait(pending)
        self.check(c, "revoke_cancels_auth_awaiting_password", outcome["status"] == "cancelled"
                   and reply["state"] == "revoked" and reply["generation"] == generation)
        g.type_late(lab.master)
        g.settle()
        status = g.owner("status")
        self.check(c, "late_password_after_revoke_grants_nothing", status["state"] == "revoked"
                   and status["generation"] == generation and status["key_resident"] is False
                   and status["key_staged"] is False and status["key_active"] is False)
        self.check(c, "late_password_after_revoke_tools_status_only", g.alpha.tools() == [STATUS_TOOL])
        self.check(c, "late_password_not_echoed", g.echo() is False and lab.master.encode() not in g.pty_log)
        prompts = g.prompts
        denied = g.authenticate(password=lab.wrong)
        self.check(c, "late_password_not_consumed_by_next_prompt", denied["status"] == "denied"
                   and g.prompts == prompts + 1 and g.owner("status")["generation"] == generation)
        # 2. 认证进程已把派生密钥写入暂存区（停在 K）时撤销：暂存密钥清零，既不提升也不签发。
        g.hold("auth")
        pending = g.owner_send("authenticate", answer=lab.master, **fields)
        g.wait_held("auth")
        staged = g.owner("status")
        self.check(c, "auth_key_staged_not_active_before_issue", staged["key_staged"] is True
                   and staged["key_active"] is False and staged["state"] == "revoked")
        reply = g.owner("revoke")
        outcome = g.owner_wait(pending)
        g.drop("auth")
        g.unhold("auth")
        g.answer = None
        status = g.owner("status")
        self.check(c, "revoke_cancels_auth_after_key_write", outcome["status"] == "cancelled"
                   and reply["state"] == "revoked" and reply["key_staged"] is False)
        self.check(c, "late_key_write_not_promoted", status["key_resident"] is False
                   and status["key_staged"] is False and status["key_active"] is False
                   and status["generation"] == generation and status["state"] == "revoked")
        self.check(c, "late_key_write_tools_status_only", g.alpha.tools() == [STATUS_TOOL])
        # 3. 锁定取消等待口令的再认证（当前有效授权随之 locked），迟到口令无效。
        regranted = g.authenticate()
        prompts = g.prompts
        pending = g.owner_send("authenticate", **fields)
        g.wait_prompt(prompts + 1)
        reply = g.owner("lock")
        outcome = g.owner_wait(pending)
        g.type_late(lab.master)
        g.settle()
        status = g.owner("status")
        self.check(c, "lock_cancels_auth_awaiting_password", outcome["status"] == "cancelled"
                   and reply["state"] == "locked" and reply["key_resident"] is False)
        self.check(c, "late_password_after_lock_grants_nothing", status["state"] == "locked"
                   and status["generation"] == regranted["generation"] and status["key_resident"] is False
                   and g.echo() is False and lab.master.encode() not in g.pty_log)
        # 4. 结束管理取消等待 ALLOW 的确认，迟到的 ALLOW 不开租约。
        granted = g.authenticate()
        prompts = g.prompts
        pending = g.owner_send("manage", seconds=60)
        g.wait_prompt(prompts + 1)
        ended = g.owner("end_manage")
        outcome = g.owner_wait(pending)
        g.type_late("ALLOW")
        g.settle()
        status = g.owner("status")
        self.check(c, "end_manage_cancels_confirm_awaiting_allow", outcome["status"] == "cancelled"
                   and ended["manage_remaining_seconds"] == 0)
        self.check(c, "late_allow_after_end_manage_opens_no_lease", status["manage_remaining_seconds"] == 0
                   and not MANAGE_TOOLS & set(g.alpha.tools())
                   and self.op(g.alpha, "rename", cand[1], vault_revision(GATED_DB)) == DENIED)
        # 5. 确认进程已读到 ALLOW（停在 C）时结束管理：确认结果被丢弃。
        g.hold("confirm")
        pending = g.owner_send("manage", answer="ALLOW", seconds=60)
        g.wait_held("confirm")
        ended = g.owner("end_manage")
        outcome = g.owner_wait(pending)
        g.drop("confirm")
        g.unhold("confirm")
        g.answer = None
        status = g.owner("status")
        self.check(c, "end_manage_cancels_confirm_after_allow_read", outcome["status"] == "cancelled"
                   and ended["manage_remaining_seconds"] == 0 and status["manage_remaining_seconds"] == 0
                   and not MANAGE_TOOLS & set(g.alpha.tools()))
        self.check(c, "owner_tty_back_to_no_echo_after_confirm_cancel", g.echo() is False)
        # 6. 撤销取消等待 ALLOW 的确认；迟到的 ALLOW 不会落到重新认证后的新授权上。
        prompts = g.prompts
        pending = g.owner_send("manage", seconds=60)
        g.wait_prompt(prompts + 1)
        reply = g.owner("revoke")
        outcome = g.owner_wait(pending)
        g.type_late("ALLOW")
        g.settle()
        regranted = g.authenticate()
        self.check(c, "revoke_cancels_confirm_awaiting_allow", outcome["status"] == "cancelled"
                   and reply["state"] == "revoked")
        self.check(c, "late_allow_not_carried_to_new_grant", regranted["status"] == "granted"
                   and regranted["generation"] == granted["generation"] + 1
                   and regranted["manage_remaining_seconds"] == 0 and not MANAGE_TOOLS & set(g.alpha.tools()))
        # 7. 正对照：正常确认后管理操作保存。
        reply = g.owner("manage", answer="ALLOW", seconds=60)
        error, renamed = self.op(g.alpha, "rename", cand[1], vault_revision(GATED_DB))
        self.check(c, "positive_control_allow_then_rename_saved", reply["status"] == "manage_granted"
                   and error is False and renamed.get("status") == "saved")
        g.owner("end_manage")

    def revision_rechecks(self, g):
        """进程级修订复核：审批工作进程停在使用前（U）或提交前（R）时，库修订被一次新增追加改变：凭据使用
        Conflict，nonce 已消耗且未完成，重放仍被拒；修订不变时同样在两处停住再放行则通过（正对照）。"""
        c, lab, cand = "credential_use_eip191_only", self.lab, self.candidates
        generation = g.authenticate()["generation"]
        for point, label in ((b"U", "before_use"), (b"R", "before_commit")):
            signed = lab.sign(g.owner("status"), cand[0])
            g.hold("approved", point)
            ident = g.alpha.call(APPROVED_TOOL, {"approval": signed[0], "signature": signed[1]})
            g.wait_held("approved")
            error, saved = self.op(g.alpha, "field", cand[1], vault_revision(GATED_DB))
            g.release("approved")
            self.check(c, f"revision_change_{label}_conflict", g.alpha.result(ident) == CONFLICT
                       and error is False and saved.get("status") == "saved")
            self.check(c, f"revision_change_{label}_nonce_burned_not_completed",
                       spent(GATED_DB, signed) == [(generation, 0)])
            g.unhold("approved")
            self.check(c, f"revision_change_{label}_replay_rejected", self.use(g.alpha, signed) == CONFLICT
                       and spent(GATED_DB, signed) == [(generation, 0)])
        signed = lab.sign(g.owner("status"), cand[0])
        g.hold("approved", b"UR")
        ident = g.alpha.call(APPROVED_TOOL, {"approval": signed[0], "signature": signed[1]})
        for _ in range(2):
            g.wait_held("approved")
            g.release("approved")
        self.check(c, "positive_control_held_at_both_points_verified", g.alpha.result(ident) == VERIFIED
                   and spent(GATED_DB, signed) == [(generation, 1)])
        g.unhold("approved")

    # ---------- G：锁定、撤销、服务重启与主机重启提前失效 ----------
    def invalidation(self):
        c, lab, cand = "early_invalidation", self.lab, self.candidates
        s = self.main
        s.authenticate()
        before = lab.sign(s.owner("status"), cand[0])
        reply = s.owner("revoke")
        self.check(c, "revoke_ends_grant", reply["state"] == "revoked" and reply["reauth_required"] is True)
        self.check(c, "revoke_clears_key", reply["key_resident"] is False)
        self.check(c, "revoke_denies_use", self.use(s.alpha, before) == DENIED)
        self.check(c, "revoke_hides_tools", s.alpha.tools() == [STATUS_TOOL])
        s.authenticate()
        before = lab.sign(s.owner("status"), cand[0])
        reply = s.owner("lock")
        self.check(c, "lock_ends_grant_clears_key", reply["state"] == "locked" and reply["key_resident"] is False)
        self.check(c, "lock_denies_use", self.use(s.alpha, before) == DENIED)
        granted = s.authenticate()
        pending = lab.sign(s.owner("status"), cand[0])
        self.check(c, "service_killed", s.kill(signal.SIGKILL) == -signal.SIGKILL)
        s = self.main = Service(lab, STATE_DB)
        status = s.owner("status")
        self.check(c, "kill_restart_ends_grant", status["state"] == "service_restart"
                   and status["generation"] == granted["generation"] and status["reauth_required"] is True)
        self.check(c, "restart_has_no_key", status["key_resident"] is False)
        self.check(c, "restart_denies_approved_use", self.use(s.alpha, pending) == DENIED)
        s.authenticate()
        self.check("cross_generation_replay", "approval_from_killed_instance_denied", self.use(s.alpha, pending) == DENIED)
        reply, code = s.shutdown()
        self.check(c, "graceful_shutdown_ends_grant", reply["state"] == "service_restart" and code == 0)
        s = self.main = Service(lab, STATE_DB)
        self.check(c, "after_shutdown_state_kept", s.owner("status")["state"] == "service_restart")
        s.authenticate()
        self.check(c, "sigterm_clean_exit", s.kill(signal.SIGTERM) == 0)
        s = self.main = Service(lab, STATE_DB)
        self.check(c, "sigterm_ends_grant", s.owner("status")["state"] == "service_restart")
        s.authenticate()
        self.check(c, "owner_hangup_clean_exit", s.hang_up() == 0)
        s = self.main = Service(lab, STATE_DB)
        self.check(c, "owner_hangup_ends_grant", s.owner("status")["state"] == "service_restart")
        s.authenticate()
        before = lab.sign(s.owner("status"), cand[0])
        lab.clock.reboot()
        self.check(c, "boot_id_change_denies_use", self.use(s.alpha, before) == DENIED)
        status = s.owner("status")
        self.check(c, "boot_id_change_is_host_restart", status["state"] == "host_restart"
                   and status["key_resident"] is False)
        s.authenticate()
        s.kill(signal.SIGKILL)
        lab.clock.reboot()
        s = self.main = Service(lab, STATE_DB)
        status = s.owner("status")
        self.check(c, "reboot_then_start_is_host_restart", status["state"] == "host_restart"
                   and status["reauth_required"] is True and status["key_resident"] is False)
        self.check(c, "reboot_hides_tools", s.alpha.tools() == [STATUS_TOOL])
        reply = s.authenticate()
        self.check(c, "reauth_after_reboot", reply["status"] == "granted" and reply["remaining_seconds"] == TTL)
        self.check(c, "approved_use_after_reauth", self.signed_use(s) == VERIFIED)

    # ---------- L：真实时钟冒烟 ----------
    def real_clock(self):
        """真实时钟服务配真实时钟审批进程（服务只信任这一把公钥）；实验审批进程签的审批被拒。"""
        c, lab, cand = "real_clock_smoke", self.lab, self.candidates
        signer = Approver(lab, real=True)
        handle = None
        try:
            handle = Service(lab, REAL_DB, real=True, approver=signer)
            reply = handle.authenticate()
            self.check(c, "real_clock_fixed_ttl", reply["status"] == "granted"
                       and TTL - 5 <= reply["remaining_seconds"] <= TTL and reply["expires_at"] - reply["issued_at"] == TTL)
            error, present = self.op(handle.alpha, "inspect", cand[0])
            self.check(c, "real_clock_inspect", error is False and present.get("status") == "present")
            direct = dict(self.arguments("inspect", cand[0]), revision=present.get("revision"))
            self.check(c, "real_clock_direct_use_denied", handle.alpha.tool("kv100_use", direct) == DENIED)
            self.check(c, "real_clock_approved_use", self.signed_use(handle, approver=signer) == VERIFIED)
            self.check(c, "real_clock_lab_approver_approval_denied", self.signed_use(handle) == DENIED)
            error, view = handle.alpha.tool(STATUS_TOOL, {})
            self.check(c, "real_clock_principal_status", error is False and view["state"] == "active"
                       and TTL - 10 <= view["remaining_seconds"] <= TTL)
            reply, code = handle.shutdown()
            self.check(c, "real_clock_shutdown_ends_grant", reply["state"] == "service_restart" and code == 0)
            evidence = signer.evidence()
            memory = evidence["memory"]
            self.check("memory_protection", "real_clock_approver_locked_no_swap", memory["vm_swap_kb"] == 0
                       and memory["unlocked_resident_vmas"] == 0 and memory["vm_locked_kb"] > 0
                       and memory["dumpable"] == 0 and evidence["seccomp"] == 2)
        finally:
            if handle is not None and handle in lab.services:
                handle.kill(signal.SIGKILL)
            self.check("no_leak", "real_clock_approver_exit_clean", signer.stop() == 0)

    # ---------- J（续）：审批进程、生成进程与控制端 ----------
    def isolated_memory(self):
        m, lab = "memory_protection", self.lab
        evidence = lab.approver.evidence()
        approver_memory, maker, own = evidence["memory"], lab.maker_memory, secure.process_evidence()
        for label, memory in (("approver", approver_memory), ("fixture_maker", maker), ("controller", own)):
            self.check(m, f"{label}_no_swap_all_locked", memory["vm_swap_kb"] == 0
                       and memory["unlocked_resident_vmas"] == 0 and memory["vm_locked_kb"] > 0)
            self.check(m, f"{label}_not_dumpable", memory["dumpable"] == 0)
        self.check(m, "approver_seccomp_filter", evidence["seccomp"] == 2)
        self.check(m, "controller_seccomp_filter", secure.seccomp_mode() == 2)
        self.report.evidence["memory_isolated"] = {
            label: {key: memory[key] for key in ("vm_locked_kb", "vm_swap_kb", "unlocked_resident_vmas",
                                                 "droppable_vmas", "dumpable")}
            for label, memory in (("approver", approver_memory), ("fixture_maker", maker), ("controller", own))}
        self.report.evidence["host_swap_total_kb"] = secure.meminfo("SwapTotal").get("SwapTotal")

    def stop(self):
        reply, code = self.main.shutdown()
        self.check("early_invalidation", "final_shutdown_clean", code == 0 and reply["state"] == "service_restart")
        self.check("no_leak", "approver_exit_clean", self.lab.approver.stop() == 0)
        self.report.evidence["processes_started"] = dict(self.lab.started)

    # ---------- K：无泄漏 ----------
    def canaries(self):
        """判定方：主密码、错误口令、生成时的条目口令，以及最终各状态库中全部条目（含历史与新建）口令和派生密钥。"""
        from pykeepass import PyKeePass
        lab = self.lab
        texts = {lab.master, lab.wrong, *lab.entry_passwords}
        key = None
        for path in lab.databases:
            blob = query(path, "SELECT blob FROM vault WHERE id=1")[0][0]
            if key is None:
                database = PyKeePass(io.BytesIO(blob), password=lab.master)
                key = database.transformed_key
            else:
                database = PyKeePass(io.BytesIO(blob), transformed_key=key)
            for entry in database.entries:
                texts.update(item.password for item in [entry, *entry.history] if item.password)
        values = [text.encode() for text in texts] + [key]
        patterns = set()
        for value in values:
            patterns.update((value, value.hex().encode(), base64.b64encode(value), base64.urlsafe_b64encode(value)))
        return patterns, key, len(texts)

    @staticmethod
    def payload_fields_ok(blobs):
        seen = 0
        for blob in blobs:
            for line in blob.split(b"\n"):
                if not line:
                    continue
                result = json.loads(line).get("result")
                if isinstance(result, dict) and "content" in result:
                    for item in result["content"]:
                        if not set(json.loads(item["text"])) <= PAYLOAD_FIELDS:
                            return False
                        seen += 1
        return seen > 0

    def no_leak(self):
        k, lab = "no_leak", self.lab
        patterns, key, secrets_count = self.canaries()
        self.patterns = patterns

        def leaks(blob):
            return any(pattern in blob for pattern in patterns)

        self.check(k, "scanner_positive_control", leaks(b"<" + key.hex().encode() + b">")
                   and leaks(b"<" + base64.b64encode(lab.master.encode()) + b">") and not leaks(b"synthetic"))
        groups = {}
        for kind, data in lab.transcripts:
            groups.setdefault(kind, []).append(bytes(data))
        for kind, name in (("owner", "owner_channel_clean"), ("mcp", "mcp_channel_clean_model_view"),
                           ("pty", "owner_tty_no_echo"), ("approver", "approver_channel_clean")):
            blobs = groups.get(kind, [])
            self.check(k, name, bool(blobs) and not any(leaks(blob) for blob in blobs))
        self.check(k, "mcp_payload_fields_whitelisted", self.payload_fields_ok(groups.get("mcp", [])))
        files = []
        for root, _, names in os.walk("/scratch"):
            for name in names:
                with open(os.path.join(root, name), "rb") as handle:
                    files.append(handle.read())
        self.check(k, "scratch_files_clean", bool(files) and not any(leaks(blob) for blob in files))
        self.check(k, "child_stdout_stderr_empty", bool(lab.logs) and all(os.path.getsize(path) == 0
                                                                          for path in lab.logs))
        roles = {b"make", b"approver", b"service"}
        self.check(k, "command_lines_role_only", bool(lab.cmdlines) and not any(leaks(line) for line in lab.cmdlines)
                   and all(line.replace(b"\0", b" ").split()[-1:][0] in roles for line in lab.cmdlines if line))
        environment = b"\n".join(f"{name}={value}".encode() for name, value in sorted(os.environ.items()))
        self.check(k, "environment_clean", dict(os.environ) == SANDBOX_ENV and len(ENV) == 3
                   and not leaks(environment))
        self.report.evidence["environment_names"] = {"controller": sorted(os.environ), "children": sorted(ENV)}
        self.check(k, "child_environ_unreadable", bool(lab.environs)
                   and all(readable is False for readable, _ in lab.environs))
        self.check(k, "child_environ_clean", not any(leaks(data) for _, data in lab.environs))
        self.report.evidence["no_leak"] = {
            "canary_secrets": secrets_count + 1, "canary_patterns": len(patterns),
            "transcripts": {kind: len(blobs) for kind, blobs in sorted(groups.items())},
            "transcript_bytes": sum(len(blob) for blobs in groups.values() for blob in blobs),
            "scratch_files": len(files), "scratch_bytes": sum(len(blob) for blob in files),
            "cmdlines": len(lab.cmdlines), "environ_probes": len(lab.environs),
            "owner_prompts": sum(1 for blob in groups.get("pty", []) for _ in re.finditer(rb"Master password: ", blob))}


def run(inject=False):
    """返回是否全部通过。inject=True 为负对照：只跑单元测试并注入一条必然失败的检查，
    用来证明检查失败时 run 返回假、进程以非零退出（不启动集成测试，不生成任何合成秘密）。"""
    began = time.monotonic()
    secure.harden_process()
    require(secure.lock_all())
    reuse.restrict("test")
    report = Report()
    try:
        unit.run(report.check)
    except Exception as error:  # noqa: BLE001
        report.check("harness", f"unit_{type(error).__name__}", False)
    report.evidence["unit_checks"] = sum(bucket["pass"] + bucket["fail"] for bucket in report.categories.values())
    lab = checks = None
    if inject:
        report.check("harness", "injected_failure", False)
    else:
        try:
            lab = Lab(report)
            checks = Checks(lab, report)
            checks.run()
        except Exception as error:  # noqa: BLE001
            report.check("harness", f"integration_{type(error).__name__}", False)
        finally:
            if lab is not None:
                lab.cleanup()

    def render():
        passed = sum(bucket["pass"] for bucket in report.categories.values())
        failed = sum(bucket["fail"] for bucket in report.categories.values())
        body = {"result": "PASS" if failed == 0 and passed > 0 else "FAIL",
                "totals": {"checks": passed + failed, "pass": passed, "fail": failed},
                "categories": dict(sorted(report.categories.items())),
                "failures": report.failures, "evidence": report.evidence,
                "seconds": round(time.monotonic() - began, 1)}
        if inject:
            body["negative_control"] = "injected_failure"
        return json.dumps(body, sort_keys=True)

    if inject:
        output = render()
    else:
        patterns = checks.patterns if checks is not None else None
        clean = patterns is not None and not any(pattern in render().encode() for pattern in patterns)
        report.check("no_leak", "final_report_clean", clean)
        output = render()
        if not clean:
            output = json.dumps({"result": "FAIL", "failures": ["no_leak:final_report_clean"]})
    print(output)
    return json.loads(output)["result"] == "PASS"
