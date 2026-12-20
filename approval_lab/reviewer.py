import secrets
import sys
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from crypto import CURVE_ORDER, PREHASHED_ECDSA, digest, parity
from protocol import ACTIONS, display, parse, require, statement, wire


def public(signing_key):
    return signing_key.public_key().public_bytes(serialization.Encoding.X962,
                                                 serialization.PublicFormat.UncompressedPoint)


def sign(signing_key, message):
    message_hash = digest(message)
    signature_r, signature_s = utils.decode_dss_signature(signing_key.sign(message_hash, PREHASHED_ECDSA))
    signature_s = min(signature_s, CURVE_ORDER - signature_s)
    recovery_byte = 27 + parity(public(signing_key), message_hash, signature_r, signature_s)
    return "0x" + (signature_r.to_bytes(32) + signature_s.to_bytes(32) + bytes([recovery_byte])).hex()


def send(value):
    sys.stdout.buffer.write(wire(value))
    sys.stdout.buffer.flush()


def review():
    signing_key = ec.generate_private_key(ec.SECP256K1())
    send(public(signing_key).hex())
    scope = parse(sys.stdin.buffer.readline())
    require(scope["key"] == public(signing_key).hex())
    for request in sys.stdin.buffer:
        action, case = parse(request)
        require(action in ACTIONS)
        now = int(time.time())
        issued_at, expires_at = {
            "ok": (now, now + 60), "foreign": (now, now + 60),
            "expired": (now - 20, now - 1), "future": (now + 30, now + 50),
            "long": (now, now + 61), "scope": (now, now + 60),
            "parameters": (now, now + 60), "wrong_domain": (now, now + 60),
        }[case]
        approval = statement(scope, action, issued_at, expires_at, secrets.token_hex(32))
        if case == "scope":
            approval["entry"] = secrets.token_hex(16)
        elif case == "parameters":
            approval["parameters"] = {"unapproved": True}
        elif case == "wrong_domain":
            approval["domain"] = "lab.unapproved"
        signer = ec.generate_private_key(ec.SECP256K1()) if case == "foreign" else signing_key
        send({"approval": approval, "signature": sign(signer, display(approval))})
