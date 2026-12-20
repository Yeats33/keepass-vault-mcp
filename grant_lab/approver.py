"""EIP-191 "AI Sign" 独立审批进程与审批语句。

沿用 approval_lab：personal_sign（Keccak-256）、低 s、v=27/28、规范 JSON 展示与 USE 语句格式；
在此基础上把审批绑定到父授权：grant_id、grant_generation、principal，并绑定当前加密库修订。
审批私钥只在本进程内随机生成，进程 mlockall、不可转储、seccomp reviewer 角色（禁 open/exec/socket），
对外只输出公钥与签名。服务只持有公钥。时间取自只读实验时钟。
"""
import json
import re
import secrets
import sys

import clock
import reuse
import secure

NS = clock.NS
MAX_LIFETIME = 60


def require(ok):
    if not ok:
        raise ValueError


def statement(protocol, scope, issued, expires, nonce):
    approval = protocol.statement(scope, protocol.USE, issued, expires, nonce)
    approval.update(grant_id=scope["grant_id"], grant_generation=scope["grant_generation"],
                    principal=scope["principal"])
    return approval


def validate(crypto, protocol, scope, approval, signature, now_wall, parent_expires_wall):
    """服务端校验：语句逐字节等于按服务自身状态重建的语句，签名有效，<=60 秒，当前有效，且不超过父授权。"""
    require(type(approval) is dict and type(signature) is str
            and re.fullmatch("0x[0-9a-f]{130}", signature) is not None)
    issued, expires, nonce = approval["issued_at"], approval["expires_at"], approval["nonce"]
    require(type(issued) is int and type(expires) is int and 0 < expires - issued <= MAX_LIFETIME)
    require(type(nonce) is str and re.fullmatch("[0-9a-f]{64}", nonce) is not None)
    message = protocol.display(approval)
    require(message == protocol.display(statement(protocol, scope, issued, expires, nonce)))
    crypto.verify(bytes.fromhex(scope["key"]), message, bytes.fromhex(signature[2:]))
    require(issued * NS <= now_wall < expires * NS)
    require(expires * NS <= parent_expires_wall)


def serve():
    secure.harden_process()
    require(secure.lock_all())
    secure.keep_proc_open()
    crypto, protocol, reviewer = reuse.signing()
    from cryptography.hazmat.primitives.asymmetric import ec
    config = json.loads(sys.stdin.buffer.readline())
    # 默认用只读实验时钟；真实时钟冒烟用 {"clock": "real"}（boot_id 必须在随后禁止 open 之前读取）。
    source = clock.RealClock() if config.get("clock") == "real" else clock.LabClock(config["clock_fd"])
    signing_key = ec.generate_private_key(ec.SECP256K1())
    public_key = reviewer.public(signing_key).hex()
    reuse.restrict("reviewer")

    def send(value):
        sys.stdout.buffer.write(protocol.wire(value))
        sys.stdout.buffer.flush()

    send({"public_key": public_key})
    for line in sys.stdin.buffer:
        request = protocol.parse(line)
        if request["op"] == "sign":
            # 实验审批端按主人请求签名；偏移与时长可构造越界样本，由服务负责拒绝。
            offset, lifetime = request["issued_offset"], request["lifetime"]
            require(type(offset) is int and -600 <= offset <= 600 and type(lifetime) is int
                    and 1 <= lifetime <= 600)
            fields = ("vault", "group", "entry", "revision", "grant_id", "grant_generation", "principal")
            scope = {field: request[field] for field in fields}
            scope["key"] = public_key
            issued = source.now()[0] // NS + offset
            approval = statement(protocol, scope, issued, issued + lifetime, secrets.token_hex(32))
            send({"approval": approval, "signature": reviewer.sign(signing_key, protocol.display(approval))})
        elif request["op"] == "evidence":
            send({"memory": secure.process_evidence(), "seccomp": secure.seccomp_mode()})
        else:
            raise ValueError
