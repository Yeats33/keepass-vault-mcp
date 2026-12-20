"""固定 14×24 小时父授权状态机。

所有判定都在 SQLite BEGIN IMMEDIATE 写事务内完成并立即持久化，因此撤销、锁定与提交严格串行：
撤销事务提交之后，任何提交事务都会在复核时看到终止状态并拒绝。

时间同时使用墙钟（wall）和 CLOCK_BOOTTIME（boot，含挂起、不回退）：
- 有效区间左闭右开：issued <= t < issued + TTL，任一时钟到期即到期，不滑动；
- boot 回退、墙钟低于已见最高值、或墙钟流逝慢于 boot（超过容差）即判定时钟回拨，失败关闭；
- boot_id 不同即主机重启，服务实例不同即服务重启；终止状态由触发器锁死，不能恢复。
"""
import json
import re
import secrets
import sqlite3
from contextlib import contextmanager

NS = 10**9
TTL_SECONDS = 14 * 24 * 3600
TTL_NS = TTL_SECONDS * NS
MANAGE_MAX_SECONDS = 60
TOLERANCE_NS = NS
OPERATION_SECONDS = 30
REMINDER_THRESHOLDS = (72 * 3600, 24 * 3600, 3600)
ENDED_NOTICE = 0
ROLES = ("read", "append")
APPROVED = "approved_use"
REASONS = ("expired", "revoked", "locked", "service_restart", "host_restart", "clock_rollback",
           "superseded")
UUID = "[0-9a-f]{32}"
REVISION = "[0-9a-f]{64}"
PRINCIPAL = "lab:agent:[a-z]{1,16}"
MAX_WHITELIST = 16

SCHEMA = f"""
CREATE TABLE grants(
    generation INTEGER PRIMARY KEY, grant_id TEXT NOT NULL UNIQUE, principal TEXT NOT NULL,
    vault TEXT NOT NULL, grp TEXT NOT NULL, revision TEXT NOT NULL, whitelist TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('read', 'append')), boot_id TEXT NOT NULL, instance TEXT NOT NULL,
    issued_wall INTEGER NOT NULL, issued_boot INTEGER NOT NULL,
    expires_wall INTEGER NOT NULL, expires_boot INTEGER NOT NULL,
    seen_wall INTEGER NOT NULL, seen_boot INTEGER NOT NULL,
    state TEXT NOT NULL, ended_wall INTEGER, ended_seq INTEGER,
    CHECK(expires_wall - issued_wall = {TTL_NS} AND expires_boot - issued_boot = {TTL_NS})
) STRICT;
CREATE TRIGGER grants_fixed BEFORE UPDATE OF generation, grant_id, principal, vault, grp, revision,
    whitelist, role, boot_id, instance, issued_wall, issued_boot, expires_wall, expires_boot ON grants
BEGIN SELECT RAISE(ABORT, 'fixed'); END;
CREATE TRIGGER grants_terminal BEFORE UPDATE OF state ON grants WHEN OLD.state != 'active'
BEGIN SELECT RAISE(ABORT, 'terminal'); END;
CREATE TRIGGER grants_kept BEFORE DELETE ON grants BEGIN SELECT RAISE(ABORT, 'kept'); END;
CREATE TABLE leases(
    lease_id TEXT PRIMARY KEY, generation INTEGER NOT NULL REFERENCES grants(generation),
    issued_wall INTEGER NOT NULL, issued_boot INTEGER NOT NULL,
    until_wall INTEGER NOT NULL, until_boot INTEGER NOT NULL, state TEXT NOT NULL,
    CHECK(until_wall - issued_wall BETWEEN 0 AND {MANAGE_MAX_SECONDS * NS}
          AND until_boot - issued_boot BETWEEN 0 AND {MANAGE_MAX_SECONDS * NS})
) STRICT;
CREATE TABLE spent(nonce TEXT PRIMARY KEY, generation INTEGER NOT NULL, operation TEXT NOT NULL,
                   complete INTEGER NOT NULL) STRICT;
CREATE TABLE journal(seq INTEGER PRIMARY KEY AUTOINCREMENT, generation INTEGER, kind TEXT NOT NULL,
                     detail TEXT NOT NULL, wall INTEGER NOT NULL) STRICT;
CREATE TABLE vault(id INTEGER PRIMARY KEY CHECK(id = 1), revision TEXT NOT NULL, blob BLOB NOT NULL) STRICT;
CREATE TABLE reminders(generation INTEGER NOT NULL, threshold INTEGER NOT NULL,
                       delivered_wall INTEGER NOT NULL, PRIMARY KEY(generation, threshold)) STRICT;
"""
COLUMNS = ("generation", "grant_id", "principal", "vault", "grp", "revision", "whitelist", "role",
           "boot_id", "instance", "issued_wall", "issued_boot", "expires_wall", "expires_boot",
           "seen_wall", "seen_boot", "state", "ended_wall", "ended_seq")


class Denied(ValueError):
    """授权拒绝。事务遇到它仍提交此前已发生的状态迁移（终止原因、时钟高水位、租约到期），
    再向上抛出；其余异常一律回滚。"""


class Conflict(Denied):
    """候选库基于的修订已不是当前修订。"""


def require(ok):
    if not ok:
        raise Denied


def ceil_seconds(nanoseconds):
    return -(-nanoseconds // NS) if nanoseconds > 0 else 0


def reminder_level(remaining_ns):
    for threshold, name in ((3600, "1h"), (24 * 3600, "24h"), (72 * 3600, "72h")):
        if remaining_ns <= threshold * NS:
            return name
    return None


class Engine:
    def __init__(self, path, clock, instance, operations, timeout=10.0):
        self.path = path
        self.clock = clock
        self.instance = instance
        self.operations = operations
        self.timeout = timeout

    def initialize(self, revision, blob):
        """首次启动建表并放入初始加密库；已有状态库则保持不动（重启后沿用）。"""
        connection = sqlite3.connect(self.path, isolation_level=None)
        try:
            if connection.execute("SELECT 1 FROM sqlite_master WHERE name='grants'").fetchone():
                return False
            connection.executescript("BEGIN IMMEDIATE;" + SCHEMA)
            connection.execute("INSERT INTO vault VALUES (1, ?, ?)", (revision, blob))
            connection.execute("COMMIT")
            return True
        finally:
            connection.close()

    def snapshot(self):
        """只读取当前加密库（不含任何明文）。"""
        connection = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=self.timeout)
        try:
            return connection.execute("SELECT revision, blob FROM vault WHERE id=1").fetchone()
        finally:
            connection.close()

    @staticmethod
    def revision(connection):
        return connection.execute("SELECT revision FROM vault WHERE id=1").fetchone()[0]

    @contextmanager
    def transaction(self):
        connection = sqlite3.connect(self.path, timeout=self.timeout, isolation_level=None)
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA temp_store=MEMORY")
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except Denied:
                # 拒绝之前落定的终止原因与时钟高水位必须持久化，否则回拨后再拨回即可"撤销"失效。
                connection.execute("COMMIT")
                raise
            except BaseException:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
        finally:
            connection.close()

    @staticmethod
    def latest(connection):
        row = connection.execute(f"SELECT {','.join(COLUMNS)} FROM grants "
                                 "ORDER BY generation DESC LIMIT 1").fetchone()
        if row is None:
            return None
        grant = dict(zip(COLUMNS, row))
        grant["whitelist"] = json.loads(grant["whitelist"])
        return grant

    @staticmethod
    def journal(connection, generation, kind, detail, wall):
        return connection.execute("INSERT INTO journal(generation, kind, detail, wall) VALUES (?, ?, ?, ?)",
                                  (generation, kind, json.dumps(detail, sort_keys=True), wall)).lastrowid

    def _end(self, connection, grant, reason, wall):
        require(reason in REASONS)
        sequence = self.journal(connection, grant["generation"], "end", {"reason": reason}, wall)
        changed = connection.execute("UPDATE grants SET state=?, ended_wall=?, ended_seq=? "
                                     "WHERE generation=? AND state='active'",
                                     (reason, wall, sequence, grant["generation"])).rowcount
        if changed != 1:
            raise RuntimeError("grant state changed concurrently")
        connection.execute("UPDATE leases SET state='ended' WHERE generation=? AND state='active'",
                           (grant["generation"],))
        grant.update(state=reason, ended_wall=wall, ended_seq=sequence)

    def evaluate(self, connection, now=None):
        """读取最新父授权；若已失效则在本事务内落定终止原因。返回 dict 或 None。"""
        wall, boot, boot_id = now or self.clock.now()
        grant = self.latest(connection)
        if grant is None or grant["state"] != "active":
            return grant
        if boot_id != grant["boot_id"]:
            reason = "host_restart"
        elif grant["instance"] != self.instance:
            reason = "service_restart"
        elif (boot < grant["seen_boot"] or wall < grant["seen_wall"] - TOLERANCE_NS
              or wall - grant["issued_wall"] < boot - grant["issued_boot"] - TOLERANCE_NS):
            reason = "clock_rollback"
        elif boot >= grant["expires_boot"] or wall >= grant["expires_wall"]:
            reason = "expired"
        else:
            reason = None
        if reason:
            self._end(connection, grant, reason, wall)
            return grant
        connection.execute("UPDATE grants SET seen_wall=max(seen_wall, ?), seen_boot=max(seen_boot, ?) "
                           "WHERE generation=?", (wall, boot, grant["generation"]))
        grant["seen_wall"] = max(grant["seen_wall"], wall)
        grant["seen_boot"] = max(grant["seen_boot"], boot)
        grant["remaining_ns"] = min(grant["expires_boot"] - boot, grant["expires_wall"] - wall)
        return grant

    def startup(self, connection, now=None):
        """新服务实例启动：上一实例遗留的有效授权按主机/服务重启提前失效。"""
        wall, boot, boot_id = now or self.clock.now()
        grant = self.latest(connection)
        if grant is not None and grant["state"] == "active":
            self._end(connection, grant, "host_restart" if grant["boot_id"] != boot_id
                      else "service_restart", wall)
        return grant

    def issue(self, connection, principal, scope, whitelist, role, now=None):
        now = now or self.clock.now()
        wall, boot, boot_id = now
        require(type(principal) is str and re.fullmatch(PRINCIPAL, principal))
        require(role in ROLES)
        require(type(whitelist) is list and 0 < len(whitelist) <= MAX_WHITELIST
                and all(type(entry) is str and re.fullmatch(UUID, entry) for entry in whitelist)
                and whitelist == sorted(set(whitelist)))
        current = self.evaluate(connection, now)
        if current is not None and current["state"] == "active":
            self._end(connection, current, "superseded", wall)
        generation = current["generation"] + 1 if current else 1
        connection.execute(
            f"INSERT INTO grants({','.join(COLUMNS[:17])}) VALUES ({','.join('?' * 17)})",
            (generation, secrets.token_hex(16), principal, scope["vault"], scope["group"],
             scope["revision"], json.dumps(whitelist), role, boot_id, self.instance,
             wall, boot, wall + TTL_NS, boot + TTL_NS, wall, boot, "active"))
        self.journal(connection, generation, "issue",
                     {"role": role, "whitelist_size": len(whitelist)}, wall)
        return self.evaluate(connection, now)

    def end_active(self, connection, reason, now=None):
        now = now or self.clock.now()
        grant = self.evaluate(connection, now)
        if grant is not None and grant["state"] == "active":
            self._end(connection, grant, reason, now[0])
        return grant

    def lease(self, connection, grant, now):
        """当前有效的显式管理租约；任一时钟到期或低于签发值即落定 expired。"""
        wall, boot, _ = now
        row = connection.execute("SELECT lease_id, issued_wall, issued_boot, until_wall, until_boot "
                                 "FROM leases WHERE generation=? AND state='active'",
                                 (grant["generation"],)).fetchone()
        if row is None:
            return None
        lease_id, issued_wall, issued_boot, until_wall, until_boot = row
        if (boot >= until_boot or wall >= until_wall or boot < issued_boot
                or wall < issued_wall - TOLERANCE_NS):
            connection.execute("UPDATE leases SET state='expired' WHERE lease_id=?", (lease_id,))
            return None
        return {"lease_id": lease_id, "until_wall": until_wall, "until_boot": until_boot,
                "remaining_ns": min(until_boot - boot, until_wall - wall)}

    def open_lease(self, connection, seconds, now=None, grant_id=None):
        """主人显式管理授权：1..60 秒，截止不超过父授权到期，新授权覆盖旧授权。
        grant_id 给出时（服务确认流程在发起确认时记下）必须仍是当前有效父授权，迟到的确认不能落到新一代上。"""
        now = now or self.clock.now()
        wall, boot, _ = now
        require(type(seconds) is int and 1 <= seconds <= MANAGE_MAX_SECONDS)
        grant = self.evaluate(connection, now)
        require(grant is not None and grant["state"] == "active")
        require(grant_id is None or grant_id == grant["grant_id"])
        connection.execute("UPDATE leases SET state='replaced' WHERE generation=? AND state='active'",
                           (grant["generation"],))
        connection.execute("INSERT INTO leases VALUES (?, ?, ?, ?, ?, ?, 'active')",
                           (secrets.token_hex(16), grant["generation"], wall, boot,
                            min(wall + seconds * NS, grant["expires_wall"]),
                            min(boot + seconds * NS, grant["expires_boot"])))
        self.journal(connection, grant["generation"], "lease", {"seconds": seconds}, wall)
        return self.lease(connection, grant, now)

    def end_lease(self, connection, now=None):
        grant = self.evaluate(connection, now)
        require(grant is not None)
        connection.execute("UPDATE leases SET state='ended' WHERE generation=? AND state='active'",
                           (grant["generation"],))
        return grant

    def authorize(self, connection, principal, operation, entry=None, now=None):
        """真实授权检查：父授权有效、单一主体、角色/管理租约、白名单条目。
        需要管理租约的操作（管理类，以及读角色借租约的新增追加）把当时的租约放进 grant["lease"]，
        其余为 None；票据签发与提交都据此绑定 lease_id。"""
        now = now or self.clock.now()
        read, add, manage = self.operations
        grant = self.evaluate(connection, now)
        require(grant is not None and grant["state"] == "active")
        require(principal == grant["principal"])
        grant["lease"] = None
        if operation in manage or (operation in add and grant["role"] != "append"):
            grant["lease"] = self.lease(connection, grant, now)
            require(grant["lease"] is not None)
        else:
            require(operation in read or operation in add or operation == APPROVED)
        if operation != "create":
            require(type(entry) is str and entry in grant["whitelist"])
        return grant

    def ticket(self, connection, principal, operation, entry=None, revision=None, now=None):
        """短操作票据（不含凭据使用，凭据使用只走 reserve）：绑定主体、操作、条目、基准修订、
        父授权代次与标识，以及签发时所借管理租约的 lease_id（不需要租约则为 None）。
        截止取 签发+OPERATION_SECONDS、父授权到期、租约到期 三者最早值，墙钟与 boot 各算一份。"""
        now = now or self.clock.now()
        read, add, manage = self.operations
        require(operation in read + add + manage)
        grant = self.authorize(connection, principal, operation, entry, now)
        lease = grant["lease"]
        deadline_wall = min(now[0] + OPERATION_SECONDS * NS, grant["expires_wall"])
        deadline_boot = min(now[1] + OPERATION_SECONDS * NS, grant["expires_boot"])
        if lease is not None:
            deadline_wall = min(deadline_wall, lease["until_wall"])
            deadline_boot = min(deadline_boot, lease["until_boot"])
        return {"principal": principal, "operation": operation, "entry": entry, "revision": revision,
                "generation": grant["generation"], "grant_id": grant["grant_id"],
                "lease_id": lease["lease_id"] if lease is not None else None,
                "deadline_wall": deadline_wall, "deadline_boot": deadline_boot}

    def commit(self, connection, ticket, now=None, candidate=None):
        """工作进程的唯一提交点：在同一写事务内复核父授权、代次、租约（必须仍是签发时那一个 lease_id，
        提前结束或到期后重开的新租约不接受旧票）、白名单与截止时间，修改类操作再核对基准修订并原子替换
        加密库，最后写日志。任一不符即拒绝，不写库。"""
        now = now or self.clock.now()
        read, add, manage = self.operations
        require(ticket["operation"] in read + add + manage)
        grant = self.authorize(connection, ticket["principal"], ticket["operation"], ticket["entry"], now)
        require(grant["generation"] == ticket["generation"] and grant["grant_id"] == ticket["grant_id"])
        lease = grant["lease"]
        require((lease["lease_id"] if lease is not None else None) == ticket["lease_id"])
        require(now[0] < ticket["deadline_wall"] and now[1] < ticket["deadline_boot"])
        revision = None
        if candidate is not None:
            base, revision, blob = candidate
            if self.revision(connection) != base:
                raise Conflict
            connection.execute("UPDATE vault SET revision=?, blob=? WHERE id=1", (revision, blob))
        return self.journal(connection, grant["generation"], "commit",
                            {"operation": ticket["operation"], "entry": ticket["entry"],
                             "revision": revision, "lease_id": ticket["lease_id"]}, now[0])

    def reserve(self, connection, principal, approval, check, now=None):
        """EIP-191 单次审批第一步（预留）：同一写事务内复核父授权，由 check 校验签名语句（绑定授权标识、
        代次、主体与审批所载修订），再复核该修订仍是当前修订（否则 Conflict，nonce 不消耗），
        最后登记 nonce；重放即主键冲突。返回短操作票据。"""
        now = now or self.clock.now()
        grant = self.authorize(connection, principal, APPROVED, approval.get("entry"), now)
        revision = approval.get("revision")
        require(type(revision) is str and re.fullmatch(REVISION, revision))
        check(grant, revision, now)
        require(approval["grant_id"] == grant["grant_id"]
                and approval["grant_generation"] == grant["generation"])
        if self.revision(connection) != revision:
            raise Conflict
        connection.execute("INSERT INTO spent VALUES (?, ?, ?, 0)",
                           (approval["nonce"], grant["generation"], APPROVED))
        return {"principal": principal, "operation": APPROVED, "entry": approval["entry"],
                "revision": revision, "generation": grant["generation"], "grant_id": grant["grant_id"],
                "lease_id": None, "approval": approval,
                "deadline_wall": min(now[0] + OPERATION_SECONDS * NS, grant["expires_wall"],
                                     approval["expires_at"] * NS),
                "deadline_boot": min(now[1] + OPERATION_SECONDS * NS, grant["expires_boot"])}

    def complete(self, connection, ticket, now=None):
        """EIP-191 单次审批最后一步（提交）：复核父授权、代次、截止，以及当前修订仍是审批所载修订
        （否则 Conflict；nonce 已在预留时消耗，保持 complete=0，不能再用），然后标记完成。"""
        now = now or self.clock.now()
        approval = ticket["approval"]
        grant = self.authorize(connection, ticket["principal"], APPROVED, approval["entry"], now)
        require(grant["generation"] == ticket["generation"] and grant["grant_id"] == ticket["grant_id"]
                and approval["grant_generation"] == grant["generation"])
        require(now[0] < ticket["deadline_wall"] and now[1] < ticket["deadline_boot"]
                and now[0] < approval["expires_at"] * NS)
        if self.revision(connection) != approval["revision"]:
            raise Conflict
        require(connection.execute("UPDATE spent SET complete=1 WHERE nonce=? AND generation=? "
                                   "AND complete=0", (approval["nonce"], grant["generation"])).rowcount == 1)
        return self.journal(connection, grant["generation"], "commit",
                            {"operation": APPROVED, "entry": approval["entry"],
                             "revision": approval["revision"]}, now[0])

    def reserved(self, connection, ticket, now=None):
        """凭据实际使用前复核：预留仍未完成、父授权与代次未变、未过截止，且当前修订仍是审批所载修订
        （否则 Conflict；nonce 已消耗）。返回同一事务内读到的该修订加密库，使用只在这个修订上进行。"""
        now = now or self.clock.now()
        approval = ticket["approval"]
        grant = self.authorize(connection, ticket["principal"], APPROVED, approval["entry"], now)
        require(grant["generation"] == ticket["generation"] and grant["grant_id"] == ticket["grant_id"])
        require(now[0] < ticket["deadline_wall"] and now[1] < ticket["deadline_boot"]
                and now[0] < approval["expires_at"] * NS)
        require(connection.execute("SELECT complete FROM spent WHERE nonce=? AND generation=?",
                                   (approval["nonce"], grant["generation"])).fetchone() == (0,))
        revision, blob = connection.execute("SELECT revision, blob FROM vault WHERE id=1").fetchone()
        if revision != approval["revision"]:
            raise Conflict
        return revision, blob

    def status(self, connection, now=None, owner=True):
        """剩余时间状态；owner=False 为受信主体视图，不含授权标识与白名单。"""
        now = now or self.clock.now()
        grant = self.evaluate(connection, now)
        if grant is None:
            return {"state": "none", "reauth_required": True, "remaining_seconds": 0}
        active = grant["state"] == "active"
        lease = self.lease(connection, grant, now) if active else None
        result = {"state": grant["state"], "reauth_required": not active,
                  "remaining_seconds": ceil_seconds(grant["remaining_ns"]) if active else 0,
                  "issued_at": grant["issued_wall"] // NS, "expires_at": grant["expires_wall"] // NS,
                  "ttl_seconds": TTL_SECONDS,
                  "manage_remaining_seconds": ceil_seconds(lease["remaining_ns"]) if lease else 0,
                  "reminder_level": reminder_level(grant["remaining_ns"]) if active else "reauth"}
        if owner:
            result.update(generation=grant["generation"], grant_id=grant["grant_id"],
                          principal=grant["principal"], role=grant["role"],
                          whitelist=grant["whitelist"], revision=self.revision(connection))
        return result

    def reminders(self, connection, now=None):
        """到期提醒发件箱：每代每个阈值只出一次；同时越过多个阈值只出最紧急的一条。
        仅返回提醒对象并记录已交付时间，不发送任何真实通知。"""
        now = now or self.clock.now()
        grant = self.evaluate(connection, now)
        if grant is None:
            return []
        generation = grant["generation"]
        delivered = {row[0] for row in connection.execute(
            "SELECT threshold FROM reminders WHERE generation=?", (generation,))}
        if grant["state"] == "active":
            due = [threshold for threshold in REMINDER_THRESHOLDS
                   if grant["remaining_ns"] <= threshold * NS and threshold not in delivered]
            for threshold in due:
                connection.execute("INSERT INTO reminders VALUES (?, ?, ?)", (generation, threshold, now[0]))
            if not due:
                return []
            return [{"kind": "expiry_warning", "generation": generation, "threshold_seconds": min(due),
                     "remaining_seconds": ceil_seconds(grant["remaining_ns"]),
                     "expires_at": grant["expires_wall"] // NS, "suppressed": len(due) - 1}]
        if ENDED_NOTICE in delivered:
            return []
        connection.execute("INSERT INTO reminders VALUES (?, ?, ?)", (generation, ENDED_NOTICE, now[0]))
        return [{"kind": "expired" if grant["state"] == "expired" else "ended", "generation": generation,
                 "reason": grant["state"], "reauth_required": True}]
