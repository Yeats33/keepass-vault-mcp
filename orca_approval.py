"""Owner-only Orca adapter for metadata approval requests.

The adapter accepts only exact approval tags or a closed structured status
object. Free text, task descriptions, mail bodies, web content, and tool
output are never parsed as approval authority. It renders a secret-free
decision view and delegates the state transition to PortalService.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import approval_portal as portal

DECISIONS = ("approve", "deny", "revoke")
SCHEMA = "keepass-vault-mcp/orca-approval/v1"
TAG = re.compile(r"^kv-approval:(approve|deny|revoke):([0-9a-f]{32})$")
REQUEST_ID = re.compile(r"^[0-9a-f]{32}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
MAX_STATE = 16 * 1024


class OrcaApprovalDenied(ValueError):
    """The approval metadata failed closed without echoing its contents."""


def require(condition):
    if not condition:
        raise OrcaApprovalDenied("orca approval denied")


def _no_duplicate_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def _invalid_constant(_value):
    raise OrcaApprovalDenied("orca approval denied")


@dataclass(frozen=True)
class ApprovalIntent:
    decision: str
    request_id: str
    source: str


def _intent(decision, request_id, source):
    require(type(decision) is str and decision in DECISIONS)
    require(type(request_id) is str and REQUEST_ID.fullmatch(request_id))
    return ApprovalIntent(decision, request_id, source)


def from_tags(tags):
    require(type(tags) is list and len(tags) <= 256)
    approvals = []
    for tag in tags:
        require(type(tag) is str and len(tag) <= 128)
        if not tag.startswith("kv-approval:"):
            continue
        match = TAG.fullmatch(tag)
        require(match is not None)
        approvals.append(_intent(match.group(1), match.group(2), "orca-tag"))
    require(len(approvals) == 1)
    return approvals[0]


def _structured(value):
    require(type(value) is dict and set(value) == {"schema", "decision", "request_id"})
    require(value["schema"] == SCHEMA)
    return _intent(value["decision"], value["request_id"], "orca-structured")


def from_structured(value):
    if type(value) is dict and set(value) == {"kv_approval"}:
        intent = _structured(value["kv_approval"])
        return ApprovalIntent(intent.decision, intent.request_id, "orca-structured")
    return _structured(value)


def from_state(value):
    """Parse a closed Orca task view containing labels and/or structured status."""
    require(type(value) is dict and value)
    allowed = {"labels", "tags", "structured_status"}
    require(set(value) <= allowed)
    require(not ("labels" in value and "tags" in value))
    intents = []
    if "labels" in value or "tags" in value:
        intents.append(from_tags(value["labels"] if "labels" in value else value["tags"]))
    if "structured_status" in value:
        intents.append(from_structured(value["structured_status"]))
    require(len(intents) in (1, 2))
    first = intents[0]
    for other in intents[1:]:
        require((first.decision, first.request_id) == (other.decision, other.request_id))
    return ApprovalIntent(first.decision, first.request_id,
                          "orca-state" if len(intents) == 2 else first.source)


def load_state(path):
    if path == "-":
        raw = sys.stdin.buffer.read(MAX_STATE + 1)
        require(0 < len(raw) <= MAX_STATE)
    else:
        path = Path(path)
        require(path.is_absolute())
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            raise OrcaApprovalDenied("orca approval denied") from None
        try:
            info = os.fstat(descriptor)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and info.st_uid in (0, os.geteuid())
                    and not stat.S_IMODE(info.st_mode) & 0o077
                    and 0 < info.st_size <= MAX_STATE)
            raw = os.read(descriptor, MAX_STATE + 1)
        finally:
            os.close(descriptor)
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_object,
                           parse_constant=_invalid_constant)
    except OrcaApprovalDenied:
        raise
    except Exception:
        raise OrcaApprovalDenied("orca approval denied") from None
    require(type(value) is dict)
    return value


def _utc(timestamp):
    try:
        return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        raise OrcaApprovalDenied("orca approval denied") from None


def render_request(intent, request):
    """Render the mandatory decision fields as control-character-free text."""
    require(isinstance(intent, ApprovalIntent) and type(request) is dict)
    require(request.get("request_id") == intent.request_id)
    require(type(request.get("operation")) is str
            and request["operation"] in portal.OPERATIONS)
    require(type(request.get("request_digest")) is str
            and DIGEST.fullmatch(request["request_digest"]))
    require(type(request.get("entry_fingerprint")) is str
            and DIGEST.fullmatch(request["entry_fingerprint"]))
    require(type(request.get("budget")) is int and 0 <= request["budget"] <= 2**31 - 1)
    require(type(request.get("expires_at")) is int)
    require(request.get("risk") in ("medium", "high"))
    require(type(request.get("state")) is str and request["state"] in {
        "pending", "approved", "denied", "revoked", "expired", "executing", "executed",
        "failed"})
    label = request.get("label")
    require(type(label) is str and portal._safe_label(label) == label)
    warning = ("高风险：只能在本人核对目标指纹、请求摘要与过期时间后批准。"
               if request["risk"] == "high"
               else "中风险：批准前请核对目标指纹、请求摘要与过期时间。")
    return "\n".join([
        f"审批动作: {intent.decision}",
        f"风险提示: {warning}",
        f"请求编号: {intent.request_id}",
        f"状态: {request['state']}",
        f"操作: {request['operation']}",
        f"风险级别: {request['risk']}",
        f"请求摘要: {request['request_digest']}",
        f"目标条目指纹: {request['entry_fingerprint']}",
        f"资源: {request['resource']}",
        f"预算: {request['budget']}",
        f"过期时间(UTC): {_utc(request['expires_at'])} (epoch={request['expires_at']})",
        f"标签: {json.dumps(label, ensure_ascii=False)}",
    ])


def apply_decision(service, owner_token, intent, now=None):
    require(isinstance(service, portal.PortalService) and isinstance(intent, ApprovalIntent))
    request = service.status(owner_token, intent.request_id, now=now)
    rendered = render_request(intent, request)
    updated = service.decide(owner_token, intent.request_id, intent.decision, now=now)
    return rendered, updated


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Apply an exact Orca approval tag/state to a metadata-only portal")
    parser.add_argument("--status-file", required=True,
                        help="absolute JSON file (0600) or '-' with closed Orca state")
    parser.add_argument("--db", required=True, help="approval portal SQLite file")
    parser.add_argument("--owner-token-file", required=True,
                        help="absolute 0600 file containing the owner confirmation token")
    parser.add_argument("--apply", action="store_true",
                        help="commit the decision; without this flag nothing is changed")
    arguments = parser.parse_args(argv)
    try:
        require(os.path.isabs(arguments.db))
        state = load_state(arguments.status_file)
        intent = from_state(state)
        gate = portal.OwnerTokenGate.from_file(arguments.owner_token_file)
        owner_token = portal.read_owner_token(arguments.owner_token_file)
        service = portal.PortalService(arguments.db, gate, None, None)
        request = service.status(owner_token, intent.request_id)
        print(render_request(intent, request))
        if not arguments.apply:
            print("执行模式: dry-run（未改变审批状态）")
            return 0
        updated = service.decide(owner_token, intent.request_id, intent.decision)
        print(f"结果: {updated['state']}")
        return 0
    except Exception:
        print("Orca approval refused", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
