"""可控假时钟单元测试：直接驱动授权状态机 grant.Engine。

覆盖：固定 14×24 小时边界（左闭右开、不滑动、两种时钟任一到期）、时钟回拨（容差、终止不可恢复、
回拨在被拒请求中也落盘）、提前失效（撤销、锁定、服务实例变化、boot_id 变化、启动接管）、跨代重放
（票据、审批、预留、nonce 全局唯一、租约不跨代）、主体与白名单、新增追加默认、管理租约（1..60 秒、
半开区间、覆盖、受父授权截止约束）、票据绑定原 lease_id（截止取父授权/租约/30 秒最早值，提前结束、
到期或重开后旧票拒绝）、凭据使用只经 EIP-191（无 use 直调；预留、使用、提交三处复核修订）、
单次审批预留/完成、剩余时间与提醒、表约束与触发器，以及多进程数据库层并发撤销与提交。
"""
import os
import secrets
import sqlite3
import uuid

import grant

NS = grant.NS
TTL = grant.TTL_SECONDS
DAY = 86400
ALPHA, BETA = "lab:agent:alpha", "lab:agent:beta"
READ = ("inspect",)
ADD = ("create", "field", "note", "attachment", "version")
MANAGE = ("rotate", "delete", "rename", "clear_notes", "reset_username", "disable_autotype",
          "remove_additions")
OPERATIONS = (READ, ADD, MANAGE)
WHITE = sorted(secrets.token_hex(16) for _ in range(2))
OTHER = secrets.token_hex(16)
SCOPE = {"vault": secrets.token_hex(16), "group": secrets.token_hex(16), "revision": "0" * 64}


class FakeClock:
    def __init__(self):
        self.wall, self.boot, self.boot_id = 1_800_000_000 * NS, 1_000 * NS, str(uuid.uuid4())

    def now(self):
        return self.wall, self.boot, self.boot_id

    def shift(self, wall=0, boot=0):
        self.wall += wall
        self.boot += boot


class Unit:
    def __init__(self, check):
        self.check = check
        self.paths = []

    def engine(self, clock, instance="unit-a", path=None):
        if path is None:
            path = f"/scratch/unit-{len(self.paths) + 1}.sqlite"
            self.paths.append(path)
        engine = grant.Engine(path, clock, instance, OPERATIONS)
        engine.initialize("0" * 64, b"unit-synthetic-encrypted-vault")
        return engine


def attempt(engine, function):
    try:
        with engine.transaction() as connection:
            return function(connection), None
    except Exception as error:  # noqa: BLE001 - 测试需要区分拒绝类型
        return None, error


def denied(error):
    return isinstance(error, grant.Denied)


def issue(engine, principal=ALPHA, whitelist=WHITE, role="append"):
    row, error = attempt(engine, lambda c: engine.issue(c, principal, SCOPE, whitelist, role))
    if error is not None:
        raise error
    return row


def authorize(engine, operation="inspect", entry=WHITE[0], principal=ALPHA):
    return attempt(engine, lambda c: engine.authorize(c, principal, operation, entry))[1]


def state(engine, generation=None):
    def read(connection):
        if generation is None:
            return engine.status(connection)["state"]
        return connection.execute("SELECT state FROM grants WHERE generation=?", (generation,)).fetchone()[0]
    return attempt(engine, read)[0]


def boundary(unit):
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    row = issue(engine)
    check("grant_issue", "unit_issue_generation_1", row["generation"] == 1 and row["state"] == "active")
    check("grant_issue", "unit_fixed_ttl_on_both_clocks",
          row["expires_wall"] - row["issued_wall"] == TTL * NS and row["expires_boot"] - row["issued_boot"] == TTL * NS)
    status = attempt(engine, lambda c: engine.status(c))[0]
    check("status_reminders", "unit_remaining_full_ttl", status["remaining_seconds"] == TTL and status["ttl_seconds"] == TTL)
    wall0, boot0, expires_at = clock.wall, clock.boot, status["expires_at"]
    for day in (1, 7, 13):
        clock.wall, clock.boot = wall0 + day * DAY * NS, boot0 + day * DAY * NS
        error = authorize(engine)
        status = attempt(engine, lambda c: engine.status(c))[0]
        check("boundary", f"unit_non_sliding_day_{day}", error is None and status["expires_at"] == expires_at
              and status["remaining_seconds"] == TTL - day * DAY)
    clock.wall, clock.boot = wall0 + TTL * NS - 1, boot0 + TTL * NS - 1
    error = authorize(engine)
    status = attempt(engine, lambda c: engine.status(c))[0]
    check("boundary", "unit_active_at_ttl_minus_1ns", error is None and status["remaining_seconds"] == 1)
    clock.wall, clock.boot = wall0 + TTL * NS, boot0 + TTL * NS
    check("boundary", "unit_denied_at_exact_ttl", denied(authorize(engine)))
    status = attempt(engine, lambda c: engine.status(c))[0]
    check("boundary", "unit_expired_persisted_reauth_required",
          status["state"] == "expired" and status["reauth_required"] and status["remaining_seconds"] == 0)
    row = issue(engine)
    check("boundary", "unit_reauth_new_generation_new_window",
          row["generation"] == 2 and row["issued_wall"] == clock.wall and row["expires_wall"] == clock.wall + TTL * NS)
    clock.shift(wall=TTL * NS - NS // 2, boot=TTL * NS)
    check("boundary", "unit_expired_by_boottime_alone", denied(authorize(engine)) and state(engine) == "expired")
    issue(engine)
    clock.shift(wall=TTL * NS, boot=TTL * NS - 10 * NS)
    check("boundary", "unit_expired_by_wall_alone", denied(authorize(engine)) and state(engine) == "expired")
    first = issue(engine)
    second = issue(engine)
    check("boundary", "unit_reauth_supersedes_active", state(engine, first["generation"]) == "superseded"
          and second["generation"] == first["generation"] + 1 and state(engine) == "active")
    ticket = attempt(engine, lambda c: engine.ticket(c, ALPHA, "inspect", WHITE[0]))[0]
    clock.shift(wall=grant.OPERATION_SECONDS * NS, boot=grant.OPERATION_SECONDS * NS)
    check("boundary", "unit_short_operation_deadline",
          denied(attempt(engine, lambda c: engine.commit(c, ticket))[1]))


def rollback(unit):
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    issue(engine)
    clock.shift(wall=-NS // 2)
    check("clock_rollback", "unit_wall_back_half_second_tolerated", authorize(engine) is None)
    clock.shift(wall=-2 * NS)
    check("clock_rollback", "unit_wall_back_beyond_tolerance_denied", denied(authorize(engine)))
    clock.shift(wall=60 * NS, boot=1 * NS)
    check("clock_rollback", "unit_rollback_terminal_after_restore", state(engine) == "clock_rollback")
    check("clock_rollback", "unit_restore_does_not_reactivate", denied(authorize(engine)))
    issue(engine)
    clock.shift(boot=-1)
    check("clock_rollback", "unit_boottime_back_1ns_denied",
          denied(authorize(engine)) and state(engine) == "clock_rollback")
    clock.shift(boot=10 * NS, wall=10 * NS)
    issue(engine)
    clock.shift(boot=2 * NS)
    check("clock_rollback", "unit_wall_frozen_while_boottime_advances",
          denied(authorize(engine)) and state(engine) == "clock_rollback")
    clock.shift(wall=5 * NS)
    issue(engine)
    clock.shift(wall=1 * NS, boot=1 * NS)
    check("clock_rollback", "unit_normal_progress_active", authorize(engine) is None)


def invalidation(unit):
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    issue(engine)
    attempt(engine, lambda c: engine.end_active(c, "revoked"))
    check("early_invalidation", "unit_revoke", denied(authorize(engine)) and state(engine) == "revoked")
    issue(engine)
    attempt(engine, lambda c: engine.end_active(c, "locked"))
    check("early_invalidation", "unit_lock", denied(authorize(engine)) and state(engine) == "locked")
    issue(engine)
    other = grant.Engine(engine.path, clock, "unit-b", OPERATIONS)
    check("early_invalidation", "unit_other_instance_sees_service_restart",
          denied(authorize(other)) and state(other) == "service_restart")
    check("early_invalidation", "unit_original_instance_cannot_revive", denied(authorize(engine))
          and state(engine) == "service_restart")
    issue(other)
    third = grant.Engine(engine.path, clock, "unit-c", OPERATIONS)
    previous = attempt(third, lambda c: third.startup(c))[0]
    check("early_invalidation", "unit_startup_ends_previous_instance_grant",
          previous["state"] == "service_restart" and denied(authorize(third)))
    issue(third)
    clock.boot_id = str(uuid.uuid4())
    check("early_invalidation", "unit_boot_id_change_is_host_restart",
          denied(authorize(third)) and state(third) == "host_restart")
    issue(third)
    clock.boot_id, clock.boot = str(uuid.uuid4()), 5 * NS
    fourth = grant.Engine(engine.path, clock, "unit-d", OPERATIONS)
    previous = attempt(fourth, lambda c: fourth.startup(c))[0]
    check("early_invalidation", "unit_startup_after_reboot_is_host_restart", previous["state"] == "host_restart")


def replay(unit):
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    first = issue(engine)
    old_ticket = attempt(engine, lambda c: engine.ticket(c, ALPHA, "field", WHITE[0], "0" * 64))[0]
    second = issue(engine)
    check("cross_generation_replay", "unit_old_generation_ticket_rejected",
          denied(attempt(engine, lambda c: engine.commit(c, old_ticket))[1]))
    ticket = attempt(engine, lambda c: engine.ticket(c, ALPHA, "field", WHITE[0], "0" * 64))[0]
    check("cross_generation_replay", "unit_current_ticket_commits",
          attempt(engine, lambda c: engine.commit(c, ticket))[1] is None)

    def approval(current, nonce=None, lifetime=60):
        return {"entry": WHITE[0], "grant_id": current["grant_id"], "grant_generation": current["generation"],
                "revision": "0" * 64, "nonce": nonce or secrets.token_hex(32),
                "expires_at": clock.wall // NS + lifetime}

    def accept(current, revision, now):
        return None

    def reject(current, revision, now):
        raise ValueError

    signed = approval(second)
    _, error = attempt(engine, lambda c: engine.reserve(c, ALPHA, signed, reject))
    check("eip191_single_use", "unit_invalid_approval_rolls_back_without_burning", error is not None
          and attempt(engine, lambda c: c.execute("SELECT count(*) FROM spent").fetchone()[0])[0] == 0)
    reserved, error = attempt(engine, lambda c: engine.reserve(c, ALPHA, signed, accept))
    check("eip191_single_use", "unit_reserve_current_generation", error is None)
    _, error = attempt(engine, lambda c: engine.reserve(c, ALPHA, signed, accept))
    check("eip191_single_use", "unit_nonce_replay_rejected", isinstance(error, sqlite3.IntegrityError))
    check("eip191_single_use", "unit_reserved_check_passes", attempt(engine, lambda c: engine.reserved(c, reserved))[1] is None)
    check("eip191_single_use", "unit_complete_first", attempt(engine, lambda c: engine.complete(c, reserved))[1] is None)
    check("eip191_single_use", "unit_complete_twice_rejected",
          denied(attempt(engine, lambda c: engine.complete(c, reserved))[1]))
    _, error = attempt(engine, lambda c: engine.reserve(c, BETA, approval(second), accept))
    check("principal_whitelist", "unit_other_principal_cannot_reserve", denied(error))
    stale = approval(first)
    check("cross_generation_replay", "unit_old_generation_approval_rejected",
          denied(attempt(engine, lambda c: engine.reserve(c, ALPHA, stale, accept))[1]))
    pending = attempt(engine, lambda c: engine.reserve(c, ALPHA, approval(second), accept))[0]
    third = issue(engine)
    check("cross_generation_replay", "unit_reservation_dies_with_generation",
          denied(attempt(engine, lambda c: engine.complete(c, pending))[1]))
    reused = approval(third, nonce=signed["nonce"])
    _, error = attempt(engine, lambda c: engine.reserve(c, ALPHA, reused, accept))
    check("cross_generation_replay", "unit_nonce_unique_across_generations", isinstance(error, sqlite3.IntegrityError))
    attempt(engine, lambda c: engine.open_lease(c, 60))
    check("manage_lease", "unit_lease_active_in_generation", authorize(engine, "rotate") is None)
    issue(engine)
    check("cross_generation_replay", "unit_lease_not_carried_to_new_generation", denied(authorize(engine, "rotate")))
    current = attempt(engine, lambda c: engine.evaluate(c))[0]
    expiring = attempt(engine, lambda c: engine.reserve(c, ALPHA, approval(current), accept))[0]
    clock.shift(wall=61 * NS, boot=61 * NS)
    check("eip191_single_use", "unit_complete_after_approval_expiry_rejected",
          denied(attempt(engine, lambda c: engine.complete(c, expiring))[1]))


def whitelist(unit):
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    issue(engine)
    check("principal_whitelist", "unit_other_principal_denied", denied(authorize(engine, principal=BETA)))
    check("principal_whitelist", "unit_non_whitelisted_entry_denied", denied(authorize(engine, "inspect", OTHER)))
    check("principal_whitelist", "unit_whitelisted_inspect_allowed", authorize(engine, "inspect", WHITE[1]) is None)
    check("principal_whitelist", "unit_append_on_other_entry_denied", denied(authorize(engine, "field", OTHER)))
    check("principal_whitelist", "unit_missing_entry_denied", denied(authorize(engine, "inspect", None)))
    check("principal_whitelist", "unit_unknown_operation_denied", denied(authorize(engine, "export")))
    bad = {"unsorted": (ALPHA, list(reversed(WHITE)), "append"), "duplicate": (ALPHA, [WHITE[0]] * 2, "append"),
           "empty": (ALPHA, [], "append"), "too_many": (ALPHA, sorted(secrets.token_hex(16) for _ in range(17)), "append"),
           "bad_uuid": (ALPHA, ["X" * 32], "append"), "bad_principal": ("lab:agent:Alpha", WHITE, "append"),
           "bad_role": (ALPHA, WHITE, "admin")}
    for name, (principal, entries, role) in bad.items():
        _, error = attempt(engine, lambda c: engine.issue(c, principal, SCOPE, entries, role))
        check("principal_whitelist", f"unit_issue_rejects_{name}", denied(error))


def append(unit):
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    issue(engine)
    check("append_default", "unit_create_without_entry", authorize(engine, "create", None) is None)
    for operation in ("field", "note", "attachment", "version"):
        check("append_default", f"unit_{operation}_allowed_by_default", authorize(engine, operation) is None)
    for operation in MANAGE:
        check("append_default", f"unit_{operation}_needs_lease", denied(authorize(engine, operation)))
    issue(engine, role="read")
    check("append_default", "unit_read_role_inspect", authorize(engine, "inspect") is None)
    check("append_default", "unit_read_role_create_denied", denied(authorize(engine, "create", None)))
    check("append_default", "unit_read_role_field_denied", denied(authorize(engine, "field")))
    attempt(engine, lambda c: engine.open_lease(c, 30))
    check("append_default", "unit_read_role_field_with_lease", authorize(engine, "field") is None)


def lease(unit):
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    issue(engine)
    for name, seconds in (("zero", 0), ("61", 61), ("negative", -1), ("string", "60"), ("float", 60.0),
                          ("boolean", True)):
        check("manage_lease", f"unit_lease_rejects_{name}",
              denied(attempt(engine, lambda c: engine.open_lease(c, seconds))[1]))
    granted, error = attempt(engine, lambda c: engine.open_lease(c, 60))
    check("manage_lease", "unit_lease_60_seconds", error is None and granted["remaining_ns"] == 60 * NS)
    check("manage_lease", "unit_manage_with_lease", authorize(engine, "rotate") is None)
    clock.shift(wall=60 * NS - 1, boot=60 * NS - 1)
    check("manage_lease", "unit_lease_active_at_60s_minus_1ns", authorize(engine, "delete") is None)
    clock.shift(wall=1, boot=1)
    check("manage_lease", "unit_lease_ends_at_exactly_60s", denied(authorize(engine, "rotate")))
    attempt(engine, lambda c: engine.open_lease(c, 60))
    replaced = attempt(engine, lambda c: engine.open_lease(c, 10))[0]
    check("manage_lease", "unit_new_lease_replaces_old", replaced["remaining_ns"] == 10 * NS)
    clock.shift(wall=10 * NS, boot=10 * NS)
    check("manage_lease", "unit_replaced_lease_not_extended", denied(authorize(engine, "rotate")))
    attempt(engine, lambda c: engine.open_lease(c, 60))
    attempt(engine, lambda c: engine.end_lease(c))
    check("manage_lease", "unit_owner_end_lease", denied(authorize(engine, "rotate")))
    attempt(engine, lambda c: engine.open_lease(c, 60))
    attempt(engine, lambda c: engine.end_active(c, "revoked"))
    issue(engine)
    check("manage_lease", "unit_revoke_ends_lease", denied(authorize(engine, "rotate")))
    row = issue(engine)
    clock.wall, clock.boot = row["expires_wall"] - 10 * NS, row["expires_boot"] - 10 * NS
    capped = attempt(engine, lambda c: engine.open_lease(c, 60))[0]
    check("manage_lease", "unit_lease_capped_by_parent_expiry", capped["remaining_ns"] == 10 * NS)
    clock.shift(wall=10 * NS, boot=10 * NS)
    check("manage_lease", "unit_lease_dies_with_parent", denied(authorize(engine, "rotate")))
    check("manage_lease", "unit_lease_needs_active_parent",
          denied(attempt(engine, lambda c: engine.open_lease(c, 30))[1]))


def make_ticket(engine, operation, entry=WHITE[0], revision="0" * 64):
    return attempt(engine, lambda c: engine.ticket(c, ALPHA, operation, entry, revision))


def commit(engine, ticket, candidate=None):
    return attempt(engine, lambda c: engine.commit(c, ticket, candidate=candidate))[1]


def binding(unit):
    """票据签发与提交绑定原 lease_id；截止取 父授权、租约、30 秒短操作上限 最早值（墙钟与 boot 各一份）；
    提前 end、到期或重开后旧票一律拒绝；默认新增追加不借租约，不受租约变化影响。"""
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    cap = grant.OPERATION_SECONDS * NS
    issue(engine)
    plain, error = make_ticket(engine, "field")
    check("lease_binding", "unit_default_append_ticket_unbound_30s_cap",
          error is None and plain["lease_id"] is None
          and plain["deadline_wall"] == clock.wall + cap and plain["deadline_boot"] == clock.boot + cap)
    check("lease_binding", "unit_manage_ticket_without_lease_denied", denied(make_ticket(engine, "rename")[1]))
    short = attempt(engine, lambda c: engine.open_lease(c, 10))[0]
    bound, error = make_ticket(engine, "rename")
    check("lease_binding", "unit_manage_ticket_binds_lease_id_and_lease_deadline",
          error is None and bound["lease_id"] == short["lease_id"]
          and bound["deadline_wall"] == clock.wall + 10 * NS and bound["deadline_boot"] == clock.boot + 10 * NS)
    long = attempt(engine, lambda c: engine.open_lease(c, 60))[0]
    capped = make_ticket(engine, "rename")[0]
    check("lease_binding", "unit_manage_ticket_30s_cap_under_60s_lease",
          capped["lease_id"] == long["lease_id"] != short["lease_id"]
          and capped["deadline_wall"] == clock.wall + cap and capped["deadline_boot"] == clock.boot + cap)
    check("lease_binding", "unit_ticket_under_replaced_lease_rejected", denied(commit(engine, bound)))
    check("lease_binding", "unit_ticket_under_current_lease_commits", commit(engine, capped) is None)
    early = make_ticket(engine, "delete")[0]
    attempt(engine, lambda c: engine.end_lease(c))
    clock.shift(wall=NS, boot=NS)
    check("lease_binding", "unit_ticket_after_end_lease_rejected", denied(commit(engine, early)))
    reopened = attempt(engine, lambda c: engine.open_lease(c, 60))[0]
    check("lease_binding", "unit_end_then_reopen_rejects_old_ticket_within_deadline",
          reopened["lease_id"] != early["lease_id"] and clock.boot < early["deadline_boot"]
          and denied(commit(engine, early)))
    five = attempt(engine, lambda c: engine.open_lease(c, 5))[0]
    expiring = make_ticket(engine, "rotate")[0]
    check("lease_binding", "unit_ticket_deadline_is_lease_expiry",
          expiring["lease_id"] == five["lease_id"] and expiring["deadline_boot"] == clock.boot + 5 * NS
          and expiring["deadline_wall"] == clock.wall + 5 * NS)
    clock.shift(wall=5 * NS, boot=5 * NS)
    attempt(engine, lambda c: engine.open_lease(c, 60))
    check("lease_binding", "unit_expiry_then_reopen_rejects_old_ticket", denied(commit(engine, expiring)))
    stretched = dict(expiring, deadline_wall=clock.wall + 20 * NS, deadline_boot=clock.boot + 20 * NS)
    check("lease_binding", "unit_lease_id_alone_rejects_stretched_old_ticket", denied(commit(engine, stretched)))
    fresh = make_ticket(engine, "rotate")[0]
    clock.shift(wall=cap, boot=cap - NS)
    check("lease_binding", "unit_wall_deadline_enforced_alone", denied(commit(engine, fresh)))
    fresh = make_ticket(engine, "rotate")[0]
    clock.shift(wall=cap - NS, boot=cap)
    check("lease_binding", "unit_boot_deadline_enforced_alone", denied(commit(engine, fresh)))
    row = issue(engine)
    clock.wall, clock.boot = row["expires_wall"] - 5 * NS, row["expires_boot"] - 5 * NS
    near = make_ticket(engine, "field")[0]
    attempt(engine, lambda c: engine.open_lease(c, 60))
    near_manage = make_ticket(engine, "rename")[0]
    check("lease_binding", "unit_ticket_deadline_capped_by_parent_expiry",
          near["deadline_wall"] == row["expires_wall"] and near["deadline_boot"] == row["expires_boot"]
          and near_manage["deadline_wall"] == row["expires_wall"]
          and near_manage["deadline_boot"] == row["expires_boot"])
    issue(engine, role="read")
    check("lease_binding", "unit_read_role_append_ticket_needs_lease", denied(make_ticket(engine, "field")[1]))
    borrowed_lease = attempt(engine, lambda c: engine.open_lease(c, 60))[0]
    borrowed = make_ticket(engine, "field")[0]
    check("lease_binding", "unit_read_role_append_ticket_binds_borrowed_lease",
          borrowed["lease_id"] == borrowed_lease["lease_id"])
    attempt(engine, lambda c: engine.end_lease(c))
    attempt(engine, lambda c: engine.open_lease(c, 60))
    check("lease_binding", "unit_read_role_borrowed_ticket_rejected_after_reopen", denied(commit(engine, borrowed)))
    again = make_ticket(engine, "field")[0]
    check("lease_binding", "unit_read_role_ticket_under_new_lease_commits", commit(engine, again) is None)
    issue(engine)
    default = make_ticket(engine, "note")[0]
    attempt(engine, lambda c: engine.open_lease(c, 60))
    attempt(engine, lambda c: engine.end_lease(c))
    check("lease_binding", "unit_default_append_unaffected_by_lease_changes",
          default["lease_id"] is None and commit(engine, default) is None)
    # 确认任务绑定发起时的 grant_id：其间重新认证换代后，迟到的确认不得在新授权上开租约。
    confirming = issue(engine)["grant_id"]
    current = issue(engine)["grant_id"]
    stale_open = attempt(engine, lambda c: engine.open_lease(c, 60, grant_id=confirming))[1]
    after_stale = attempt(engine, lambda c: engine.status(c)["manage_remaining_seconds"])[0]
    fresh_open, fresh_error = attempt(engine, lambda c: engine.open_lease(c, 60, grant_id=current))
    check("lease_binding", "unit_open_lease_bound_to_confirming_grant",
          confirming != current and denied(stale_open) and after_stale == 0
          and fresh_error is None and bool(fresh_open["lease_id"]))


def credential(unit):
    """凭据使用只经 EIP-191：没有 use 直调操作，普通票据与提交都不接受审批操作；
    预留（签名覆盖审批所载修订，且须等于当前修订，否则 Conflict 且不消耗 nonce）、
    实际使用（reserved 在同一事务读出该修订的加密库）、提交（complete）三处复核修订；
    预留后修订变化即 Conflict，nonce 保持已消耗、complete=0，修订恢复也不能再用。"""
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    current = issue(engine)
    category = "credential_use_eip191_only"
    check(category, "unit_direct_use_operation_denied", denied(authorize(engine, "use", WHITE[0])))
    for operation in ("use", grant.APPROVED):
        check(category, f"unit_ticket_rejects_{operation}", denied(make_ticket(engine, operation, revision=None)[1]))
    plain = make_ticket(engine, "inspect", revision=None)[0]
    for operation in ("use", grant.APPROVED):
        check(category, f"unit_commit_rejects_{operation}_ticket",
              denied(commit(engine, dict(plain, operation=operation))))
    base = attempt(engine, lambda c: engine.revision(c))[0]
    seen = []

    def approval(revision=base):
        return {"entry": WHITE[0], "grant_id": current["grant_id"], "grant_generation": current["generation"],
                "revision": revision, "nonce": secrets.token_hex(32), "expires_at": clock.wall // NS + 60}

    def accept(row, revision, now):
        seen.append(revision)

    def spent(nonce=None):
        if nonce is None:
            return attempt(engine, lambda c: c.execute("SELECT count(*) FROM spent").fetchone()[0])[0]
        return attempt(engine, lambda c: c.execute("SELECT generation, complete FROM spent WHERE nonce=?",
                                                   (nonce,)).fetchone())[0]

    def change(new):
        old = attempt(engine, lambda c: engine.revision(c))[0]
        ticket = make_ticket(engine, "field", revision=old)[0]
        return commit(engine, ticket, candidate=(old, new, b"unit-synthetic-" + new.encode()))

    for name, value in (("missing", None), ("short", "0" * 63), ("upper", "A" * 64), ("number", 0)):
        signed = approval()
        if value is None:
            del signed["revision"]
        else:
            signed["revision"] = value
        _, error = attempt(engine, lambda c: engine.reserve(c, ALPHA, signed, accept))
        check(category, f"unit_reserve_rejects_{name}_revision",
              denied(error) and not isinstance(error, grant.Conflict) and spent() == 0)
    _, error = attempt(engine, lambda c: engine.reserve(c, ALPHA, approval("1" * 64), accept))
    check(category, "unit_reserve_stale_revision_conflict_not_burned",
          isinstance(error, grant.Conflict) and spent() == 0 and seen[-1] == "1" * 64)
    signed = approval()
    pending, error = attempt(engine, lambda c: engine.reserve(c, ALPHA, signed, accept))
    used, use_error = attempt(engine, lambda c: engine.reserved(c, pending))
    check(category, "unit_use_reads_exactly_approved_revision",
          error is None and use_error is None and pending["revision"] == base and used[0] == base
          and type(used[1]) is bytes)
    check(category, "unit_complete_on_same_revision",
          attempt(engine, lambda c: engine.complete(c, pending))[1] is None
          and spent(signed["nonce"]) == (current["generation"], 1))
    signed = approval()
    pending = attempt(engine, lambda c: engine.reserve(c, ALPHA, signed, accept))[0]
    changed = change("2" * 64)
    _, use_error = attempt(engine, lambda c: engine.reserved(c, pending))
    _, done_error = attempt(engine, lambda c: engine.complete(c, pending))
    check(category, "unit_revision_change_before_use_conflict",
          changed is None and isinstance(use_error, grant.Conflict) and isinstance(done_error, grant.Conflict)
          and spent(signed["nonce"]) == (current["generation"], 0))
    signed = approval("2" * 64)
    pending = attempt(engine, lambda c: engine.reserve(c, ALPHA, signed, accept))[0]
    use_error = attempt(engine, lambda c: engine.reserved(c, pending))[1]
    changed = change("3" * 64)
    done_error = attempt(engine, lambda c: engine.complete(c, pending))[1]
    check(category, "unit_revision_change_before_commit_conflict",
          use_error is None and changed is None and isinstance(done_error, grant.Conflict)
          and spent(signed["nonce"]) == (current["generation"], 0))
    change("2" * 64)
    _, error = attempt(engine, lambda c: engine.reserve(c, ALPHA, signed, accept))
    check(category, "unit_conflicted_nonce_stays_burned_after_revision_restored",
          isinstance(error, sqlite3.IntegrityError))


def reminders(unit):
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    row = issue(engine)

    def poll():
        return attempt(engine, lambda c: engine.reminders(c))[0]

    def remaining(seconds):
        clock.wall, clock.boot = row["expires_wall"] - seconds * NS, row["expires_boot"] - seconds * NS

    check("status_reminders", "unit_none_at_issue", poll() == [])
    remaining(72 * 3600 + 1)
    check("status_reminders", "unit_none_before_72h", poll() == [])
    for threshold, level in ((72 * 3600, "72h"), (24 * 3600, "24h"), (3600, "1h")):
        remaining(threshold)
        due = poll()
        status = attempt(engine, lambda c: engine.status(c, owner=False))[0]
        check("status_reminders", f"unit_reminder_{level}", len(due) == 1 and due[0]["threshold_seconds"] == threshold
              and due[0]["remaining_seconds"] == threshold and status["reminder_level"] == level)
        check("status_reminders", f"unit_reminder_{level}_once", poll() == [])
    check("status_reminders", "unit_principal_view_redacted",
          not {"grant_id", "whitelist", "principal", "generation"} & set(status))
    remaining(0)
    due = poll()
    check("status_reminders", "unit_expired_notice", len(due) == 1 and due[0]["kind"] == "expired"
          and due[0]["reauth_required"])
    check("status_reminders", "unit_expired_notice_once", poll() == [])
    row = issue(engine)
    remaining(1800)
    due = poll()
    check("status_reminders", "unit_skipped_thresholds_collapse", len(due) == 1 and due[0]["threshold_seconds"] == 3600
          and due[0]["suppressed"] == 2)
    attempt(engine, lambda c: engine.end_active(c, "revoked"))
    due = poll()
    check("status_reminders", "unit_ended_notice_reason", len(due) == 1 and due[0]["kind"] == "ended"
          and due[0]["reason"] == "revoked")
    status = attempt(engine, lambda c: engine.status(c))[0]
    check("status_reminders", "unit_status_after_end", status["reminder_level"] == "reauth" and status["reauth_required"])


def integrity(unit):
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    issue(engine)
    attempt(engine, lambda c: engine.end_active(c, "revoked"))
    issue(engine)
    statements = {
        "fixed_expiry": "UPDATE grants SET expires_wall = expires_wall + 1 WHERE generation = 2",
        "fixed_whitelist": "UPDATE grants SET whitelist = '[]' WHERE generation = 2",
        "terminal_state": "UPDATE grants SET state = 'active' WHERE generation = 1",
        "no_delete": "DELETE FROM grants WHERE generation = 1",
        "ttl_check": "INSERT INTO grants VALUES (9, 'x', 'p', 'v', 'g', 'r', '[]', 'append', 'b', 'i', 0, 0, 1, 1, 0, 0, "
                     "'active', NULL, NULL)",
        "lease_check": f"INSERT INTO leases VALUES ('l', 2, 0, 0, {61 * NS}, {61 * NS}, 'active')",
    }
    for name, statement in statements.items():
        connection = sqlite3.connect(engine.path, isolation_level=None)
        try:
            connection.execute(statement)
            rejected = False
        except sqlite3.DatabaseError:
            rejected = True
        finally:
            connection.close()
        check("schema_integrity", f"unit_{name}_enforced", rejected)


def concurrency(unit, rounds=5, workers=8):
    """多进程：worker 同时提交，主进程同时撤销；不变式：成功数=已记提交数，且全部提交早于撤销。"""
    check, clock = unit.check, FakeClock()
    engine = unit.engine(clock)
    for round_number in range(rounds):
        current = issue(engine)
        tickets = [attempt(engine, lambda c: engine.ticket(c, ALPHA, "inspect", WHITE[0]))[0]
                   for _ in range(workers)]
        barrier_read, barrier_write = os.pipe()
        children = []
        for ticket in tickets:
            pid = os.fork()
            if pid == 0:
                code = 3
                try:
                    os.close(barrier_write)
                    os.read(barrier_read, 1)
                    with engine.transaction() as connection:
                        engine.commit(connection, ticket)
                    code = 0
                except grant.Denied:
                    code = 2
                except BaseException:
                    code = 3
                finally:
                    os._exit(code)
            children.append(pid)
        os.close(barrier_read)
        os.write(barrier_write, b"x" * workers)
        if round_number % 2:
            os.sched_yield()
        attempt(engine, lambda c: engine.end_active(c, "revoked"))
        os.close(barrier_write)
        codes = [os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) for pid in children]

        def facts(connection):
            commits = [row[0] for row in connection.execute(
                "SELECT seq FROM journal WHERE generation=? AND kind='commit'", (current["generation"],))]
            ended = connection.execute("SELECT ended_seq FROM grants WHERE generation=?",
                                       (current["generation"],)).fetchone()[0]
            return commits, ended

        commits, ended = attempt(engine, facts)[0]
        check("concurrent_revoke_commit", f"unit_db_race_round_{round_number}",
              3 not in codes and codes.count(0) == len(commits) and all(seq < ended for seq in commits))


def run(check):
    unit = Unit(check)
    for test in (boundary, rollback, invalidation, replay, whitelist, append, lease, binding, credential, reminders,
                 integrity, concurrency):
        try:
            test(unit)
        except Exception as error:  # noqa: BLE001
            check("unit_harness", f"{test.__name__}_{type(error).__name__}", False)
    for path in unit.paths:
        for suffix in ("", "-journal"):
            if os.path.exists(path + suffix):
                os.remove(path + suffix)
