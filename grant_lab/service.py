"""单线程授权服务。

通道（均由启动方分配，主体身份由管道决定，绝不取自请求内容）：
- 主人通道：认证、显式管理、撤销、锁定、状态、提醒、内存证据、停止（JSON 行）；
- 主体通道：MCP 2025-03-26 JSON-RPC（initialize / tools/list / tools/call）；
- 主人终端（pty）：只用于输入主密码（关闭回显）与键入 ALLOW 确认，代理无法触及。

秘密处理：服务进程本身只持有一块 memfd_secret（有效区 32 字节派生密钥 + 暂存区 32 字节），从不解密整库、
从不接触口令。每次认证、确认和库操作都 fork 一个短生命周期工作进程：先 mlockall、不可转储、父进程退出即被杀，
只在其中解密、计算并在 SQLite 写事务内复核父授权后提交，然后退出；返回内容只有状态、修订与条目 UUID。
认证进程只把派生密钥写进暂存区；服务进程在父授权签发落盘后才把它提升为有效密钥。撤销/锁定取消在途认证、
结束管理/撤销取消在途确认：当场 SIGKILL 并同步回收，暂存区清零、结果丢弃，迟到的密钥写入或确认不能复活。

凭据实际使用只有一条路径：EIP-191 单次审批（kv100_approved_use）。没有 use 直调工具；预留、实际使用、
提交三处都复核当前修订。
"""
import hmac
import json
import os
import re
import secrets
import select
import signal
import sys
import termios
import time

import approver as approval_rules
import clock as clocks
import fixture
import grant
import reuse
import secure

NS = grant.NS
READ = ("inspect",)
ADD = ("create", "field", "note", "attachment", "version")
MANAGE = ("rotate", "delete", "rename", "clear_notes", "reset_username", "disable_autotype",
          "remove_additions")
OPERATIONS = (READ, ADD, MANAGE)
MCP_VERSION = "2025-03-26"
LINE_LIMIT = 1 << 16
RESULT_LIMIT = 1 << 16
WORKER_SECONDS = 60
TICK_SECONDS = 0.25
PR_SET_PDEATHSIG = 1
UUID = re.compile("[0-9a-f]{32}")
REVISION = re.compile("[0-9a-f]{64}")
SIGNATURE = re.compile("0x[0-9a-f]{130}")
KEY = 32
ACTIVE, STAGING = 0, KEY
KINDS = ("vault", "approved", "auth", "confirm")
# 仅实验的门控点：vault 提交前 R；approved 使用前 U、提交前 R；auth 暂存密钥写入后 K；confirm 读到回答后 C。
GATE_POINTS = {"vault": b"R", "approved": b"UR", "auth": b"K", "confirm": b"C"}
APPROVED_TOOL = "kv100_approved_use"
STATUS_TOOL = "kv100_grant_status"
PASSWORD_PROMPT = b"grant_lab owner authentication (fixed 14x24h, not sliding). Master password: "
APPROVED_SCHEMA = {
    "name": APPROVED_TOOL,
    "description": "OFFLINE SYNTHETIC ONLY. One whitelisted entry, one fresh EIP-191 approval bound to the grant.",
    "inputSchema": {"type": "object", "properties": {
        "approval": {"type": "object"},
        "signature": {"type": "string", "pattern": "^0x[0-9a-f]{130}$"}},
        "required": ["approval", "signature"], "additionalProperties": False}}
STATUS_SCHEMA = {"name": STATUS_TOOL, "description": "Remaining time of the fixed 14x24h grant. No secrets.",
                 "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}}


class Stop(BaseException):
    """服务终止（主人 shutdown、主人通道断开、SIGTERM）。

    必须继承 BaseException 而不是 Exception：SIGTERM 处理函数会在任意字节码处抛出 Stop，
    若落在 sync_key 等 `except Exception` 兜底块中就会被吞掉，服务继续运行、授权不提前失效。"""


def require(ok):
    if not ok:
        raise grant.Denied


def content(result):
    return {"content": [{"type": "text", "text": json.dumps(result, sort_keys=True)}],
            "isError": result.get("status") in ("denied", "conflict")}


class Service:
    def __init__(self, config):
        self.pid = os.getpid()
        self.config = config
        self.instance = secrets.token_hex(16)
        self.clock = clocks.LabClock(config["clock_fd"]) if config["clock"] == "lab" else clocks.RealClock()
        self.scope, blob = fixture.load(config["bundle_fd"])
        os.close(config["bundle_fd"])
        self.engine = grant.Engine(config["db"], self.clock, self.instance, OPERATIONS)
        self.engine.initialize(self.scope["revision"], blob)
        del blob
        with self.engine.transaction() as connection:
            self.engine.startup(connection)
        self.region = secure.SecretRegion(2 * KEY)
        self.crypto, self.protocol, _ = reuse.signing()
        require(re.fullmatch("04[0-9a-f]{128}", config["approver_key"]) is not None)
        self.approver_key = config["approver_key"]
        self.owner_in, self.owner_out = config["owner"]
        self.channels = {}
        for principal in config["principals"]:
            require(re.fullmatch(grant.PRINCIPAL, principal["name"]) is not None)
            reading, writing = principal["fds"]
            self.channels[reading] = {"name": principal["name"], "out": writing}
        self.pty = config["pty_fd"]
        # 主人终端：空闲模式关闭回显（ECHO/ECHONL），提示期间按需开启，结束（或提示进程被杀）后回到空闲模式，
        # 空闲时每个 tick 丢弃输入队列。被取消的口令提示之后迟到键入的口令既不回显，也不会被下一次提示读到。
        self.pty_original = termios.tcgetattr(self.pty)
        self.pty_mode = self.mode(echo=False)
        termios.tcsetattr(self.pty, termios.TCSANOW, self.pty_mode)
        termios.tcflush(self.pty, termios.TCIFLUSH)
        gates = config.get("gates") or {}
        require(type(gates) is dict and set(gates) <= set(GATE_POINTS))
        self.gates = {kind: tuple(pair) for kind, pair in gates.items()}
        self.buffers = {}
        self.workers = {}
        self.memory = {"workers": 0, "max_vm_swap_kb": 0, "max_unlocked_resident_vmas": 0,
                       "max_dumpable": 0, "killed": 0, "evidence_missing": 0, "kinds": {}}
        self.holder = {}
        from pykeepass import PyKeePass
        import io

        def unlock(blob):
            if "password" in self.holder:
                return PyKeePass(io.BytesIO(blob), password=self.holder["password"])
            key = self.holder["key"]
            return reuse.keyed_save(PyKeePass(io.BytesIO(blob), transformed_key=key), key)

        self.vault = reuse.vault_functions(unlock)

    # ---------- 通道 ----------
    def write(self, descriptor, value):
        data = json.dumps(value, sort_keys=True).encode() + b"\n"
        view = memoryview(data)
        while view:
            view = view[os.write(descriptor, view):]

    def reply_owner(self, value):
        try:
            self.write(self.owner_out, value)
        except OSError:
            raise Stop

    def reply(self, channel, ident, result=None, error=None):
        message = {"jsonrpc": "2.0", "id": ident}
        if error is None:
            message["result"] = result
        else:
            message["error"] = {"code": error, "message": "invalid request"}
        try:
            self.write(channel["out"], message)
        except OSError:
            for descriptor, known in list(self.channels.items()):
                if known is channel:
                    del self.channels[descriptor]

    def lines(self, descriptor):
        data = os.read(descriptor, LINE_LIMIT)
        if not data:
            return None
        buffer = self.buffers.get(descriptor, b"") + data
        *complete, rest = buffer.split(b"\n")
        if len(rest) > LINE_LIMIT:
            complete, rest = complete + [b""], b""
        self.buffers[descriptor] = rest
        return complete

    def serve(self):
        self.reply_owner({"event": "ready", "instance": self.instance[:8]})
        next_tick = 0.0
        while True:
            descriptors = [self.owner_in, *self.channels, *self.workers]
            readable, _, _ = select.select(descriptors, [], [], TICK_SECONDS)
            for descriptor in readable:
                if descriptor in self.workers:
                    # 本轮前面的主人操作可能已同步回收（取消）某工作进程并关闭其管道，同号描述符又被新工作进程
                    # 复用；只读此刻确实可读的管道，绝不阻塞。
                    if select.select([descriptor], [], [], 0)[0]:
                        self.collect(descriptor)
                elif descriptor == self.owner_in:
                    batch = self.lines(descriptor)
                    if batch is None:
                        raise Stop
                    for line in batch:
                        self.owner(line)
                elif descriptor in self.channels:
                    channel = self.channels[descriptor]
                    batch = self.lines(descriptor)
                    if batch is None:
                        del self.channels[descriptor]
                        continue
                    for line in batch:
                        if self.channels.get(descriptor) is not channel:
                            break
                        self.principal(channel, line)
            if time.monotonic() >= next_tick:
                self.tick()
                next_tick = time.monotonic() + TICK_SECONDS

    # ---------- 密钥与时间 ----------
    def authenticating(self):
        return any(job["kind"] == "auth" for job in self.workers.values())

    def sync_key(self):
        """父授权不再有效即清零有效密钥；没有在途认证即清零暂存区（被取消或失败的认证留下的待定密钥）。
        认证进程只写暂存区，所以清有效区不必等认证结束。"""
        try:
            with self.engine.transaction() as connection:
                current = self.engine.evaluate(connection)
        except Exception:
            current = None
        active = current is not None and current["state"] == "active"
        if not active:
            self.region.clear(ACTIVE, KEY)
        if not self.authenticating():
            self.region.clear(STAGING, KEY)
        return active

    def tick(self):
        self.sync_key()
        if not self.pty_busy():
            try:
                termios.tcflush(self.pty, termios.TCIFLUSH)
            except OSError:
                pass
        deadline = time.monotonic() - WORKER_SECONDS
        for job in self.workers.values():
            if job["started"] < deadline and not job["killed"]:
                self.kill(job)

    def kill(self, job):
        job["killed"] = True
        try:
            os.kill(job["pid"], signal.SIGKILL)
        except ProcessLookupError:
            pass

    # ---------- 主人通道 ----------
    def owner(self, line):
        try:
            request = self.protocol.parse(line)
            ident = request["id"]
            require(type(ident) is int and type(request["op"]) is str)
        except Exception:
            self.reply_owner({"status": "invalid"})
            return
        try:
            result = self.owner_operation(request)
        except Stop:
            raise
        except Exception:
            result = {"status": "denied"}
        if result is not None:
            result["id"] = ident
            self.reply_owner(result)
        if request.get("op") == "shutdown":
            raise Stop

    def owner_status(self):
        with self.engine.transaction() as connection:
            result = self.engine.status(connection)
        # 先按刚落定的状态清除密钥，再报告是否驻留，避免报告与清除之间的窗口。
        self.sync_key()
        result.update(status="ok", key_resident=not self.region.is_zero(),
                      key_active=not self.region.is_zero(ACTIVE, KEY),
                      key_staged=not self.region.is_zero(STAGING, KEY), instance=self.instance[:8])
        return result

    def end(self, reason):
        with self.engine.transaction() as connection:
            self.engine.end_active(connection, reason)
        self.sync_key()
        return self.owner_status()

    def owner_operation(self, request):
        operation = request["op"]
        if operation == "authenticate":
            whitelist, principal, role = request["whitelist"], request["principal"], request["role"]
            require(type(principal) is str and re.fullmatch(grant.PRINCIPAL, principal) is not None)
            require(principal in {channel["name"] for channel in self.channels.values()})
            require(role in grant.ROLES and type(whitelist) is list
                    and 0 < len(whitelist) <= grant.MAX_WHITELIST
                    and all(type(entry) is str and UUID.fullmatch(entry) for entry in whitelist)
                    and whitelist == sorted(set(whitelist)))
            require(not self.pty_busy())
            self.spawn("auth", {"principal": principal, "whitelist": whitelist, "role": role},
                       owner_id=request["id"])
            return None
        if operation == "manage":
            seconds = request["seconds"]
            require(type(seconds) is int and 1 <= seconds <= grant.MANAGE_MAX_SECONDS)
            require(not self.pty_busy())
            with self.engine.transaction() as connection:
                current = self.engine.evaluate(connection)
            require(current is not None and current["state"] == "active")
            # 确认绑定发起时的父授权：迟到的确认不能落到别的代上。
            self.spawn("confirm", {"seconds": seconds, "grant_id": current["grant_id"]}, owner_id=request["id"])
            return None
        if operation == "end_manage":
            # 先取消在途确认（同步回收后确认进程已不存在），再结束租约：迟到的 ALLOW 无处落地。
            self.cancel({"confirm"})
            with self.engine.transaction() as connection:
                self.engine.end_lease(connection)
            return self.owner_status()
        if operation == "revoke":
            # 撤销同时取消在途认证与确认：被杀认证进程写进暂存区的密钥随即清零，既不提升也不签发。
            self.cancel({"auth", "confirm"})
            return self.end("revoked")
        if operation == "lock":
            self.cancel(set(KINDS))
            return self.end("locked")
        if operation == "status":
            return self.owner_status()
        if operation == "reminders":
            with self.engine.transaction() as connection:
                reminders = self.engine.reminders(connection)
            return {"status": "ok", "reminders": reminders}
        if operation == "evidence":
            return {"status": "ok", "process": secure.process_evidence(),
                    "region": secure.region_evidence(self.region),
                    "region_proc_mem_blocked": secure.proc_mem_blocked(self.region.address),
                    "seccomp": secure.seccomp_mode(), "key_resident": not self.region.is_zero(),
                    "workers": self.memory}
        if operation == "shutdown":
            self.cancel(set(KINDS))
            return self.end("service_restart")
        raise grant.Denied

    def pty_busy(self):
        return any(job["kind"] in ("auth", "confirm") for job in self.workers.values())

    # ---------- 主体通道（MCP） ----------
    def principal(self, channel, line):
        try:
            message = self.protocol.parse(line)
            require(type(message) is dict and message.get("jsonrpc") == "2.0")
            method = message["method"]
        except Exception:
            self.reply(channel, None, error=-32700)
            return
        if "id" not in message:
            return
        ident = message["id"]
        params = message.get("params", {})
        if method == "initialize":
            self.reply(channel, ident, {"protocolVersion": MCP_VERSION, "capabilities": {"tools": {}},
                                        "serverInfo": {"name": "grant-lab", "version": "1"}})
        elif method == "ping":
            self.reply(channel, ident, {})
        elif method == "tools/list":
            self.reply(channel, ident, {"tools": self.tools(channel["name"])})
        elif method == "tools/call":
            result = self.call(channel, ident, params)
            if result is not None:
                self.reply(channel, ident, content(result))
        else:
            self.reply(channel, ident, error=-32601)
        self.sync_key()

    def tools(self, principal):
        try:
            with self.engine.transaction() as connection:
                now = self.clock.now()
                current = self.engine.evaluate(connection, now)
                require(current is not None and current["state"] == "active"
                        and current["principal"] == principal)
                lease = self.engine.lease(connection, current, now)
        except Exception:
            return [STATUS_SCHEMA]
        operations = list(READ)
        if current["role"] == "append" or lease:
            operations += ADD
        if lease:
            operations += MANAGE
        return ([self.vault["schema"](operation, current["vault"], current["grp"]) for operation in operations]
                + [APPROVED_SCHEMA, STATUS_SCHEMA])

    def call(self, channel, ident, params):
        principal = channel["name"]
        try:
            require(type(params) is dict and set(params) == {"name", "arguments"})
            name, arguments = params["name"], params["arguments"]
            require(type(name) is str and type(arguments) is dict)
            if name == STATUS_TOOL:
                require(arguments == {})
                with self.engine.transaction() as connection:
                    result = self.engine.status(connection, owner=False)
                    latest = self.engine.latest(connection)
                require(latest is None or latest["principal"] == principal)
                return result
            if name == APPROVED_TOOL:
                return self.approved(channel, ident, principal, arguments)
            operation = name.removeprefix("kv100_")
            require(name.startswith("kv100_") and operation in READ + ADD + MANAGE)
            fields = {"vault", "group"}
            if operation != "create":
                fields.add("entry")
            if operation != "inspect":
                fields.add("revision")
            require(set(arguments) == fields and all(type(value) is str for value in arguments.values()))
            require(arguments["vault"] == self.scope["vault"] and arguments["group"] == self.scope["group"])
            entry, revision = arguments.get("entry"), arguments.get("revision")
            require(entry is None or UUID.fullmatch(entry))
            require(revision is None or REVISION.fullmatch(revision))
            with self.engine.transaction() as connection:
                ticket = self.engine.ticket(connection, principal, operation, entry, revision)
        except grant.Conflict:
            return {"status": "conflict"}
        except Exception:
            return {"status": "denied"}
        self.spawn("vault", {"ticket": ticket}, reply=(channel, ident))
        return None

    def approved(self, channel, ident, principal, arguments):
        # 没有合法签名的 approved_use 在接触状态库之前就拒绝，不消耗 nonce。
        require(set(arguments) == {"approval", "signature"})
        approval, signature = arguments["approval"], arguments["signature"]
        require(type(signature) is str and SIGNATURE.fullmatch(signature) is not None)
        require(type(approval) is dict and type(approval.get("entry")) is str)

        def check(current, revision, now):
            scope = {"key": self.approver_key, "vault": current["vault"], "group": current["grp"],
                     "entry": approval["entry"], "revision": revision, "grant_id": current["grant_id"],
                     "grant_generation": current["generation"], "principal": current["principal"]}
            approval_rules.validate(self.crypto, self.protocol, scope, approval, signature, now[0],
                                    current["expires_wall"])

        with self.engine.transaction() as connection:
            ticket = self.engine.reserve(connection, principal, approval, check)
        self.spawn("approved", {"ticket": ticket}, reply=(channel, ident))
        return None

    # ---------- 工作进程 ----------
    def spawn(self, kind, job, reply=None, owner_id=None):
        reading, writing = os.pipe2(os.O_CLOEXEC)
        pid = os.fork()
        if pid == 0:
            os.close(reading)
            self.child(kind, job, writing)
        os.close(writing)
        self.workers[reading] = {"pid": pid, "kind": kind, "job": job, "reply": reply, "owner_id": owner_id,
                                 "started": time.monotonic(), "data": b"", "killed": False,
                                 "cancelled": False}

    def child(self, kind, job, out):
        result = {"status": "denied"}
        try:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            secure.libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
            require(os.getppid() == self.pid)
            require(secure.lock_all())
            secure.harden_process()
            keep = {out, self.config.get("clock_fd")}
            if kind in ("auth", "confirm"):
                keep.add(self.pty)
            keep.update(self.gates.get(kind, ()))
            inherited = [self.owner_in, self.owner_out, self.pty, *self.workers]
            for pair in self.gates.values():
                inherited += pair
            for channel_in, channel in self.channels.items():
                inherited += [channel_in, channel["out"]]
            for descriptor in set(inherited) - keep:
                os.close(descriptor)
            result = getattr(self, "job_" + kind)(job)
        except grant.Conflict:
            result = {"status": "conflict"}
        except BaseException:
            result = {"status": "denied"}
        try:
            result["_memory"] = secure.process_evidence()
            os.write(out, json.dumps(result).encode() + b"\n")
        finally:
            os._exit(0)

    def take_key(self):
        key = self.region.read(0, 32)
        self.region.forget()
        require(any(key))
        self.holder["key"] = key
        return key

    def wait_gate(self, kind, point):
        """仅实验：在门控点写点名后暂停，由测试控制端决定放行时机，以确定性地制造撤销、结束管理、重认证或
        修订变化与本工作进程的竞争。正式运行不配置门控，此处不做任何事。"""
        gate = self.gates.get(kind)
        if gate:
            require(len(point) == 1 and point in GATE_POINTS[kind])
            reading, writing = gate
            os.write(writing, point)
            require(os.read(reading, 1) == b"G")

    def locate(self, blob, entry_id):
        database = self.vault["open_db"](blob)
        require(database.root_group.uuid.hex == self.scope["vault"])
        group = next(item for item in database.groups if item.uuid.hex == self.scope["group"])
        entry = None
        if entry_id is not None:
            entry = next(item for item in group.entries if item.uuid.hex == entry_id)
            require(entry.parentgroup.uuid.hex == self.scope["group"])
        return database, group, entry

    def proof(self, entry):
        """合成凭据使用：在工作进程内用条目口令计算 HMAC 并与合成依赖方的校验值比较，只返回结果。"""
        require(entry.url == fixture.URL)
        expected = bytes.fromhex(self.scope["verifiers"][entry.uuid.hex])
        require(hmac.compare_digest(hmac.digest(entry.password.encode(), fixture.PROOF, "sha256"), expected))
        return {"status": "verified"}

    def job_vault(self, job):
        ticket = job["ticket"]
        self.take_key()
        revision, blob = self.engine.snapshot()
        operation = ticket["operation"]
        require(operation in READ + ADD + MANAGE)
        database, group, entry = self.locate(blob, None if operation == "create" else ticket["entry"])
        candidate = None
        if operation == "inspect":
            result = {"status": "present", "revision": revision, "entry": entry.uuid.hex}
        elif ticket["revision"] != revision:
            return {"status": "conflict"}
        else:
            reference = self.vault["mutate"](database, group, entry, operation)
            changed = self.vault["serialize"](database)
            candidate = (revision, self.vault["digest"](changed), changed)
            result = {"status": "saved", "revision": candidate[1], "entry": reference}
        self.wait_gate("vault", b"R")
        with self.engine.transaction() as connection:
            self.engine.commit(connection, ticket, candidate=candidate)
        return result

    def job_approved(self, job):
        """唯一的凭据使用路径。三处复核修订：预留（服务进程 reserve）、实际使用前（reserved 在同一事务内读出
        审批所载修订的加密库，只在它上面使用）、提交（complete）；任一处修订已变即 Conflict，nonce 不复用。"""
        ticket = job["ticket"]
        approval = ticket["approval"]
        self.take_key()
        self.wait_gate("approved", b"U")
        with self.engine.transaction() as connection:
            revision, blob = self.engine.reserved(connection, ticket)
        require(revision == approval["revision"] and self.vault["digest"](blob) == revision)
        _, _, entry = self.locate(blob, approval["entry"])
        result = self.proof(entry)
        self.wait_gate("approved", b"R")
        with self.engine.transaction() as connection:
            self.engine.complete(connection, ticket)
        return result

    def mode(self, echo):
        """主人终端模式：以启动时的模式为底，只改回显位。"""
        attributes = [list(item) if isinstance(item, list) else item for item in self.pty_original]
        if echo:
            attributes[3] |= termios.ECHO
        else:
            attributes[3] &= ~(termios.ECHO | termios.ECHONL)
        return attributes

    def prompt(self, text, echo):
        termios.tcsetattr(self.pty, termios.TCSANOW, self.mode(echo))
        termios.tcflush(self.pty, termios.TCIFLUSH)
        line = bytearray()
        try:
            os.write(self.pty, text)
            while not line.endswith(b"\n"):
                chunk = os.read(self.pty, 1024)
                require(chunk and len(line) + len(chunk) <= 1024)
                line += chunk
        finally:
            termios.tcsetattr(self.pty, termios.TCSANOW, self.pty_mode)
        if not echo:
            os.write(self.pty, b"\n")
        del line[-1:]
        return line

    def job_auth(self, job):
        """主人认证：口令只出现在本短期进程（已 mlockall），派生密钥写入共享 memfd_secret 后即退出。"""
        line = self.prompt(PASSWORD_PROMPT, echo=False)
        try:
            self.holder["password"] = line.decode()
        finally:
            line[:] = bytes(len(line))
        revision, blob = self.engine.snapshot()
        database, group, _ = self.locate(blob, None)
        members = {item.uuid.hex for item in group.entries}
        require(all(entry in members for entry in job["whitelist"]))
        key = database.transformed_key
        require(type(key) is bytes and len(key) == 32)
        # 只写暂存区：服务进程签发父授权后才提升为有效密钥，被取消则清零。
        self.region.write(STAGING, key)
        self.region.forget()
        self.wait_gate("auth", b"K")
        return {"status": "authenticated", "revision": revision}

    def job_confirm(self, job):
        self.region.forget()
        seconds = job["seconds"]
        line = self.prompt(f"Allow management of the bound group for {seconds} seconds? Type ALLOW: ".encode(),
                           echo=True)
        status = "confirmed" if bytes(line) == b"ALLOW" else "refused"
        self.wait_gate("confirm", b"C")
        return {"status": status}

    def cancel(self, kinds):
        """取消在途工作进程：标记取消、SIGKILL，并当场同步回收（等它退出、恢复主人终端、丢弃结果、清零暂存
        密钥、回复已取消）。返回时进程已不存在，之后不可能再有迟到的密钥写入或确认。"""
        for descriptor, job in list(self.workers.items()):
            if job["kind"] in kinds:
                job["cancelled"] = True
                self.kill(job)
                self.finalize(descriptor)

    def collect(self, descriptor):
        job = self.workers[descriptor]
        chunk = os.read(descriptor, RESULT_LIMIT)
        if chunk and len(job["data"]) + len(chunk) <= RESULT_LIMIT:
            job["data"] += chunk
            return
        if chunk:
            self.kill(job)
        self.finalize(descriptor)

    def finalize(self, descriptor):
        job = self.workers.pop(descriptor)
        os.close(descriptor)
        os.waitpid(job["pid"], 0)
        if job["killed"] and job["kind"] in ("auth", "confirm"):
            # 被杀的提示进程来不及恢复终端：由服务恢复空闲（不回显）模式并丢弃残留输入。
            try:
                termios.tcsetattr(self.pty, termios.TCSANOW, self.pty_mode)
                termios.tcflush(self.pty, termios.TCIOFLUSH)
            except OSError:
                pass
        try:
            result = json.loads(job["data"])
            require(type(result) is dict)
        except Exception:
            result = {"status": "denied"}
        self.account(job["kind"], result.pop("_memory", None), job["killed"])
        if job["cancelled"]:
            result = {"status": "cancelled"}
        self.finish(job, result)
        self.sync_key()

    def account(self, kind, memory, killed):
        if killed:
            self.memory["killed"] += 1
            return
        if not isinstance(memory, dict):
            self.memory["evidence_missing"] += 1
            return
        self.memory["workers"] += 1
        self.memory["kinds"][kind] = self.memory["kinds"].get(kind, 0) + 1
        self.memory["max_vm_swap_kb"] = max(self.memory["max_vm_swap_kb"], memory["vm_swap_kb"])
        self.memory["max_unlocked_resident_vmas"] = max(self.memory["max_unlocked_resident_vmas"],
                                                        memory["unlocked_resident_vmas"])
        self.memory["max_dumpable"] = max(self.memory["max_dumpable"], memory["dumpable"])

    def finish(self, job, result):
        kind, status = job["kind"], result.get("status")
        if kind in ("vault", "approved"):
            channel, ident = job["reply"]
            if channel in self.channels.values():
                self.reply(channel, ident, content({"status": "denied"} if status == "cancelled" else result))
            return
        outcome = {"status": "cancelled" if status == "cancelled" else "denied"}
        if kind == "auth":
            if status == "authenticated" and not self.region.is_zero(STAGING, KEY):
                request = job["job"]
                try:
                    with self.engine.transaction() as connection:
                        scope = {"vault": self.scope["vault"], "group": self.scope["group"],
                                 "revision": self.engine.revision(connection)}
                        self.engine.issue(connection, request["principal"], scope, request["whitelist"],
                                          request["role"])
                    issued = True
                except Exception:
                    issued = False
                if issued:
                    # 父授权已签发落盘，才把暂存区密钥提升为有效密钥（同一映射内搬移并清零来源）。
                    self.region.move(STAGING, ACTIVE, KEY)
                    outcome = self.owner_status()
                    outcome["status"] = "granted"
            self.region.clear(STAGING, KEY)
        elif status == "confirmed":
            try:
                with self.engine.transaction() as connection:
                    lease = self.engine.open_lease(connection, job["job"]["seconds"],
                                                   grant_id=job["job"]["grant_id"])
                outcome = {"status": "manage_granted",
                           "manage_remaining_seconds": grant.ceil_seconds(lease["remaining_ns"])}
            except Exception:
                outcome = {"status": "denied"}
        outcome["id"] = job["owner_id"]
        self.reply_owner(outcome)

    def stop(self):
        """停止：杀掉并回收全部工作进程（不再回复），落定 service_restart，擦除秘密内存。
        先等工作进程确实退出再擦除，避免 SIGKILL 送达前的最后几条指令仍写共享秘密内存。"""
        for descriptor, job in list(self.workers.items()):
            self.kill(job)
            try:
                os.waitpid(job["pid"], 0)
            except ChildProcessError:
                pass
            os.close(descriptor)
        self.workers.clear()
        try:
            with self.engine.transaction() as connection:
                self.engine.end_active(connection, "service_restart")
        except Exception:
            pass
        self.region.wipe()


def serve():
    secure.harden_process()
    require(secure.lock_all())
    config = json.loads(sys.stdin.buffer.readline())
    sys.stdin.close()
    try:
        os.close(0)
    except OSError:
        pass
    service = Service(config)
    reuse.restrict("server")

    def terminate(signum, frame):
        raise Stop

    signal.signal(signal.SIGTERM, terminate)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})
    try:
        service.serve()
    except Stop:
        pass
    finally:
        # 收尾（杀工作进程、落定 service_restart、擦除秘密内存）期间不再被第二个 SIGTERM 打断。
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        service.stop()
