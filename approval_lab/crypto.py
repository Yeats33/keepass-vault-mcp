from cffi import FFI
from Cryptodome.Hash import keccak
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

CURVE_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
PREHASHED_ECDSA = ec.ECDSA(utils.Prehashed(hashes.SHA256()))


def digest(message):
    prefix = b"\x19Ethereum Signed Message:\n" + str(len(message)).encode("ascii")
    return keccak.new(digest_bits=256, data=prefix + message).digest()


ffi = FFI()
ffi.cdef("""
int OBJ_txt2nid(const char *);
void *EC_GROUP_new_by_curve_name(int);
void EC_GROUP_free(void *);
void *EC_POINT_new(const void *);
void EC_POINT_free(void *);
void *BN_bin2bn(const unsigned char *, int, void *);
void BN_free(void *);
int EC_POINT_oct2point(const void *, void *, const unsigned char *, size_t, void *);
int EC_POINT_mul(const void *, void *, const void *, const void *, const void *, void *);
size_t EC_POINT_point2oct(const void *, const void *, int, unsigned char *, size_t, void *);
""")
library = ffi.dlopen("libcrypto.so.3")
null = ffi.NULL


def managed(pointer, free):
    if pointer == null:
        raise ValueError
    return ffi.gc(pointer, free)


def parity(public_key, message_hash, signature_r, signature_s):
    def big_number(value):
        return managed(library.BN_bin2bn(value.to_bytes(32), 32, null), library.BN_free)

    group = managed(library.EC_GROUP_new_by_curve_name(library.OBJ_txt2nid(b"secp256k1")),
                    library.EC_GROUP_free)
    public_point = managed(library.EC_POINT_new(group), library.EC_POINT_free)
    point = managed(library.EC_POINT_new(group), library.EC_POINT_free)
    inverse_s = pow(signature_s, -1, CURVE_ORDER)
    hash_integer = int.from_bytes(message_hash)
    if library.EC_POINT_oct2point(group, public_point, public_key, len(public_key), null) != 1:
        raise ValueError
    generator_scalar = big_number(hash_integer * inverse_s % CURVE_ORDER)
    public_scalar = big_number(signature_r * inverse_s % CURVE_ORDER)
    if library.EC_POINT_mul(group, point, generator_scalar, public_point, public_scalar, null) != 1:
        raise ValueError
    compressed_point = ffi.new("unsigned char[33]")
    if library.EC_POINT_point2oct(group, point, 2, compressed_point, 33, null) != 33:
        raise ValueError
    if bytes(ffi.buffer(compressed_point))[1:] != signature_r.to_bytes(32):
        raise ValueError
    return compressed_point[0] - 2


def verify(public_key, message, signature):
    if len(signature) != 65:
        raise ValueError
    message_hash = digest(message)
    signature_r, signature_s, recovery_byte = int.from_bytes(signature[:32]), int.from_bytes(signature[32:64]), signature[-1]
    if not (0 < signature_r < CURVE_ORDER and 0 < signature_s <= CURVE_ORDER // 2 and recovery_byte in (27, 28)):
        raise ValueError
    verifying_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public_key)
    verifying_key.verify(utils.encode_dss_signature(signature_r, signature_s), message_hash, PREHASHED_ECDSA)
    if recovery_byte != 27 + parity(public_key, message_hash, signature_r, signature_s):
        raise ValueError
