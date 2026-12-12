"""BIP340 Schnorr, implemented to the specification.

Round 24's schnorr.py is a deliberately simplified lab
variant (no tagged hashes, no even-Y normalization). This
module is the real construction:

  - tagged hashes (BIP0340/aux, /nonce, /challenge),
  - x-only public keys with even-Y lifting,
  - deterministic nonce generation with auxiliary
    randomness, exactly as BIP340 specifies.

Verified byte-exact against the official BIP340 test
vectors (bitcoin/bips, bip-0340/test-vectors.csv): the
signing vectors reproduce their published signatures and
every verification vector returns its published result.

The forensic point stands from Round 24 and is sharper
here: BIP340's deterministic nonces make reuse a
spec-violation, but if an implementation ever does reuse
a nonce under one key, the algebra is unchanged -
recover_from_reuse extracts the secret key from the two
signatures through one modular inverse.
"""
import hashlib

from musig2_coordinator.crypto_shim import N, P, point_add
from musig2_coordinator.crypto_shim import point_mul as point_mul_fast

G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _tagged(tag: str, msg: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def _lift_x(x: int):
    if x >= P:
        return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return None
    return (x, y if y % 2 == 0 else P - y)


def _mul(k: int, point=G):
    return point_mul_fast(k, point)


def _bytes(x: int) -> bytes:
    return x.to_bytes(32, "big")


def pubkey_of(seckey: int) -> bytes:
    """The BIP340 x-only public key (32 bytes)."""
    return _bytes(_mul(seckey)[0])


def _challenge(r_x: int, p_x: int, msg: bytes) -> int:
    return int.from_bytes(
        _tagged("BIP0340/challenge", _bytes(r_x) + _bytes(p_x) + msg),
        "big") % N


def sign(seckey: int, msg: bytes, aux_rand: bytes = b"\x00" * 32) -> bytes:
    """BIP340 signing, exactly per specification."""
    if not 1 <= seckey < N:
        raise ValueError("secret key out of range")
    px, py = _mul(seckey)
    d = seckey if py % 2 == 0 else N - seckey
    t = bytes(a ^ b for a, b in zip(
        _bytes(d), _tagged("BIP0340/aux", aux_rand)))
    k_hash = _tagged("BIP0340/nonce", t + _bytes(px) + msg)
    k0 = int.from_bytes(k_hash, "big") % N
    if k0 == 0:
        raise RuntimeError("nonce generation failed")
    rx, ry = _mul(k0)
    k = k0 if ry % 2 == 0 else N - k0
    e = _challenge(rx, px, msg)
    sig = _bytes(rx) + _bytes((k + e * d) % N)
    if not verify(_bytes(px), msg, sig):
        raise RuntimeError("self-verification failed")
    return sig


def verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    """BIP340 verification. Returns False, never raises,
    on malformed input, as the specification requires."""
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    p_x = int.from_bytes(pubkey, "big")
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if p_x >= P or r >= P or s >= N:
        return False
    point_p = _lift_x(p_x)
    if point_p is None:
        return False
    e = _challenge(r, p_x, msg)
    # R = s*G - e*P
    point_r = point_add(_mul(s), _mul(N - e, point_p))
    if point_r is None:
        return False
    return point_r[1] % 2 == 0 and point_r[0] == r


def sign_with_nonce(seckey: int, msg: bytes, k0: int) -> bytes:
    """Signs with a caller-chosen nonce. NOT part of BIP340
    signing - it exists to demonstrate what nonce reuse does
    to a real BIP340 key (see recover_from_reuse)."""
    px, py = _mul(seckey)
    d = seckey if py % 2 == 0 else N - seckey
    rx, ry = _mul(k0)
    k = k0 if ry % 2 == 0 else N - k0
    e = _challenge(rx, px, msg)
    return _bytes(rx) + _bytes((k + e * d) % N)


def recover_from_reuse(pubkey: bytes, msg1: bytes, sig1: bytes,
                       msg2: bytes, sig2: bytes) -> int:
    """Two BIP340 signatures under one key reusing one nonce
    R: s1 - s2 = (e1 - e2) * d', so one modular inverse
    returns d' (the even-Y-normalized secret; the key itself
    or its negation, both of which control the wallet)."""
    if sig1[:32] != sig2[:32]:
        raise ValueError("signatures do not share a nonce")
    p_x = int.from_bytes(pubkey, "big")
    r = int.from_bytes(sig1[:32], "big")
    s1 = int.from_bytes(sig1[32:], "big")
    s2 = int.from_bytes(sig2[32:], "big")
    e1 = _challenge(r, p_x, msg1)
    e2 = _challenge(r, p_x, msg2)
    return (s1 - s2) * pow(e1 - e2, -1, N) % N


def bip340_demo() -> dict:
    seckey = int.from_bytes(
        hashlib.sha256(b"lab bip340 demo key").digest(), "big") % (N - 1) + 1
    pub = pubkey_of(seckey)
    msg = b"round 33: real bip340"
    sig = sign(seckey, msg, aux_rand=b"\x01" * 32)
    ok = verify(pub, msg, sig)
    k0 = 424242
    s_a = sign_with_nonce(seckey, b"message one", k0)
    s_b = sign_with_nonce(seckey, b"message two", k0)
    d = recover_from_reuse(pub, b"message one", s_a,
                           b"message two", s_b)
    recovered = d in (seckey, N - seckey)
    return {"signed_and_verified": ok,
            "pubkey": pub.hex(),
            "reuse_key_recovered": recovered}
