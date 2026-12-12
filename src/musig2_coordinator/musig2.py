"""MuSig2 (BIP327) key aggregation and two-round signing,
plus the nonce-reuse key extraction it is designed to
resist - and the exact point where that resistance ends.

Implemented to the specification and verified against
the official BIP327 test vectors (key aggregation, nonce
generation, sign/verify, signature aggregation).

Why two nonces? In plain Schnorr, reusing one nonce in
two sessions hands over the secret key (see bip340.py).
MuSig2 gives each signer two nonce scalars k1, k2 and
mixes them with a session coefficient b that nobody
controls: a partial signature is

    s = +/-(k1 + b*k2) + e*a*g*d        (mod n)

Reusing the same secnonce in two sessions leaves two
equations in three unknowns (k1, k2, d) - underdetermined,
which is the defense. Reuse it in a third session and the
system closes: three equations, three unknowns, and the
secret key falls out of a 3x3 linear solve. That is why
BIP327 demands fresh randomness (or the deterministic
nonce construction) for every session, and why the
reference implementation zeroes the secnonce after use.
"""
import secrets

from musig2_coordinator.crypto_shim import G, N, P, point_add, point_mul

from musig2_coordinator.bip340 import _bytes, _tagged, verify as schnorr_verify


# --- point helpers ------------------------------------------------------

def _cbytes(point) -> bytes:
    return (b"\x02" if point[1] % 2 == 0 else b"\x03") \
        + _bytes(point[0])


def _cpoint(raw: bytes):
    if len(raw) != 33 or raw[0] not in (2, 3):
        raise ValueError("not a compressed pubkey")
    x = int.from_bytes(raw[1:], "big")
    if x >= P:
        raise ValueError("x out of range")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if y * y % P != y_sq:
        raise ValueError("not on the curve")
    if (y % 2 == 0) != (raw[0] == 2):
        y = P - y
    return (x, y)


def _cpoint_ext(raw: bytes):
    """Compressed point or the point at infinity (33 zero
    bytes), as aggregate nonces allow."""
    if raw == b"\x00" * 33:
        return None
    return _cpoint(raw)


def _cbytes_ext(point) -> bytes:
    return b"\x00" * 33 if point is None else _cbytes(point)


def _neg(point):
    return None if point is None else (point[0], P - point[1])


def individual_pk(seckey: int) -> bytes:
    return _cbytes(point_mul(seckey))


# --- key aggregation ----------------------------------------------------

def _hash_keys(pubkeys) -> bytes:
    return _tagged("KeyAgg list", b"".join(pubkeys))


def _second_key(pubkeys) -> bytes:
    for pk in pubkeys[1:]:
        if pk != pubkeys[0]:
            return pk
    return b"\x00" * 33


def key_agg_coeff(pubkeys, pk: bytes) -> int:
    if pk == _second_key(pubkeys):
        return 1
    return int.from_bytes(
        _tagged("KeyAgg coefficient", _hash_keys(pubkeys) + pk),
        "big") % N


def key_agg(pubkeys):
    """Returns (Q, gacc, tacc)."""
    q = None
    for pk in pubkeys:
        a = key_agg_coeff(pubkeys, pk)
        q = point_add(q, point_mul(a, _cpoint(pk)))
    assert q is not None
    return q, 1, 0


def apply_tweak(ctx, tweak: bytes, is_xonly: bool):
    q, gacc, tacc = ctx
    g = (N - 1) if (is_xonly and q[1] % 2 == 1) else 1
    t = int.from_bytes(tweak, "big")
    if t >= N:
        raise ValueError("tweak out of range")
    q2 = point_add(point_mul(g, q), point_mul(t))
    if q2 is None:
        raise ValueError("tweak leads to infinity")
    return q2, g * gacc % N, (t + g * tacc) % N


def key_agg_and_tweak(pubkeys, tweaks=(), is_xonly=()):
    ctx = key_agg(pubkeys)
    for tweak, xonly in zip(tweaks, is_xonly):
        ctx = apply_tweak(ctx, tweak, xonly)
    return ctx


def xonly_pk(ctx) -> bytes:
    return _bytes(ctx[0][0])


# --- nonces -------------------------------------------------------------

def _nonce_hash(rand, pk, aggpk, i, msg_prefixed, extra_in):
    buf = (rand + len(pk).to_bytes(1, "big") + pk
           + len(aggpk).to_bytes(1, "big") + aggpk
           + msg_prefixed
           + len(extra_in).to_bytes(4, "big") + extra_in
           + i.to_bytes(1, "big"))
    return int.from_bytes(_tagged("MuSig/nonce", buf), "big") % N


def nonce_gen_internal(rand_: bytes, sk, pk: bytes, aggpk,
                       msg, extra_in):
    if sk is not None:
        aux = _tagged("MuSig/aux", rand_)
        rand = bytes(a ^ b for a, b in zip(sk, aux))
    else:
        rand = rand_
    aggpk = aggpk if aggpk is not None else b""
    if msg is None:
        msg_prefixed = b"\x00"
    else:
        msg_prefixed = b"\x01" + len(msg).to_bytes(8, "big") + msg
    extra_in = extra_in if extra_in is not None else b""
    k1 = _nonce_hash(rand, pk, aggpk, 0, msg_prefixed, extra_in)
    k2 = _nonce_hash(rand, pk, aggpk, 1, msg_prefixed, extra_in)
    assert k1 and k2
    pubnonce = _cbytes(point_mul(k1)) + _cbytes(point_mul(k2))
    secnonce = bytearray(_bytes(k1) + _bytes(k2) + pk)
    return secnonce, pubnonce


def nonce_gen(sk, pk: bytes, aggpk=None, msg=None, extra_in=None):
    return nonce_gen_internal(secrets.token_bytes(32), sk, pk,
                              aggpk, msg, extra_in)


def nonce_agg(pubnonces) -> bytes:
    r1 = r2 = None
    for pn in pubnonces:
        r1 = point_add(r1, _cpoint(pn[:33]))
        r2 = point_add(r2, _cpoint(pn[33:]))
    return _cbytes_ext(r1) + _cbytes_ext(r2)


# --- signing --------------------------------------------------------------

def _session_values(aggnonce, pubkeys, tweaks, is_xonly, msg):
    q, gacc, tacc = key_agg_and_tweak(pubkeys, tweaks, is_xonly)
    b = int.from_bytes(_tagged(
        "MuSig/noncecoef", aggnonce + _bytes(q[0]) + msg),
        "big") % N
    r1 = _cpoint_ext(aggnonce[:33])
    r2 = _cpoint_ext(aggnonce[33:])
    r = point_add(r1, point_mul(b, r2) if r2 else None)
    if r is None:
        r = G
    e = int.from_bytes(_tagged(
        "BIP0340/challenge", _bytes(r[0]) + _bytes(q[0]) + msg),
        "big") % N
    return q, gacc, tacc, b, r, e


def sign(secnonce: bytearray, seckey: int, aggnonce, pubkeys,
         msg, tweaks=(), is_xonly=()) -> bytes:
    q, gacc, _tacc, b, r, e = _session_values(
        aggnonce, pubkeys, tweaks, is_xonly, msg)
    k1_ = int.from_bytes(secnonce[:32], "big")
    k2_ = int.from_bytes(secnonce[32:64], "big")
    pk = bytes(secnonce[64:97])
    # BIP327: destroy the secnonce so it cannot be reused.
    secnonce[:64] = b"\x00" * 64
    if not (0 < k1_ < N and 0 < k2_ < N):
        raise ValueError("secnonce out of range (already used?)")
    if individual_pk(seckey) != pk:
        raise ValueError("seckey does not match secnonce pubkey")
    sign_r = 1 if r[1] % 2 == 0 else N - 1
    k1, k2 = sign_r * k1_ % N, sign_r * k2_ % N
    a = key_agg_coeff(pubkeys, pk)
    g = 1 if q[1] % 2 == 0 else N - 1
    d = g * gacc * seckey % N
    return _bytes((k1 + b * k2 + e * a * d) % N)


def partial_sig_verify(psig, pubnonce, pk, aggnonce, pubkeys,
                       msg, tweaks=(), is_xonly=()) -> bool:
    q, gacc, _t, b, r, e = _session_values(
        aggnonce, pubkeys, tweaks, is_xonly, msg)
    s = int.from_bytes(psig, "big")
    if s >= N:
        return False
    re = point_add(_cpoint(pubnonce[:33]),
                   point_mul(b, _cpoint(pubnonce[33:])))
    if r[1] % 2 == 1:
        re = _neg(re)
    a = key_agg_coeff(pubkeys, pk)
    g = 1 if q[1] % 2 == 0 else N - 1
    rhs = point_add(re, point_mul(e * a * g * gacc % N,
                                  _cpoint(pk)))
    return point_mul(s) == rhs


def partial_sig_agg(psigs, aggnonce, pubkeys, msg,
                    tweaks=(), is_xonly=()) -> bytes:
    q, _g, tacc, _b, r, e = _session_values(
        aggnonce, pubkeys, tweaks, is_xonly, msg)
    s = sum(int.from_bytes(p, "big") for p in psigs) % N
    g = 1 if q[1] % 2 == 0 else N - 1
    s = (s + e * g * tacc) % N
    return _bytes(r[0]) + _bytes(s)


# --- the attack -----------------------------------------------------------

def solve_mod_system(matrix, rhs, mod=N):
    """Gaussian elimination mod a prime. Returns the
    solution list, or None if underdetermined/singular."""
    n = len(rhs)
    rows = [row[:] + [rhs[i]] for i, row in enumerate(matrix)]
    where = [-1] * n
    r = 0
    for c in range(n):
        piv = next((i for i in range(r, n) if rows[i][c] % mod),
                   None)
        if piv is None:
            continue
        rows[r], rows[piv] = rows[piv], rows[r]
        where[c] = r
        inv = pow(rows[r][c], -1, mod)
        rows[r] = [v * inv % mod for v in rows[r]]
        for i in range(n):
            if i != r and rows[i][c]:
                f = rows[i][c]
                rows[i] = [(v - f * w) % mod
                           for v, w in zip(rows[i], rows[r])]
        r += 1
    if any(w == -1 for w in where):
        return None
    return [rows[where[c]][n] % mod for c in range(n)]


def extract_from_reused_nonce(sessions, pubkeys, victim_pk):
    """sessions: list of (psig, aggnonce, msg) from sessions
    where the victim reused one secnonce. Returns the
    victim's secret key, or None if the system is
    underdetermined (fewer than three sessions)."""
    a = key_agg_coeff(pubkeys, victim_pk)
    matrix, rhs = [], []
    for psig, aggnonce, msg in sessions:
        q, _gacc, _t, b, r, e = _session_values(
            aggnonce, pubkeys, (), (), msg)
        g = 1 if q[1] % 2 == 0 else N - 1
        sgn = 1 if r[1] % 2 == 0 else N - 1
        # s = sgn*k1 + sgn*b*k2 + e*a*g*d
        matrix.append([sgn, sgn * b % N, e * a * g % N])
        rhs.append(int.from_bytes(psig, "big"))
    if len(sessions) < 3:
        return None
    sol = solve_mod_system(matrix[:3], rhs[:3])
    return None if sol is None else sol[2]


def musig2_demo() -> dict:
    """2-of-2 MuSig2: honest round trip, then a victim who
    reuses one secnonce across sessions (the VM-snapshot /
    bad-RNG failure) and loses the key on the third."""
    victim_sk = 0x5EED5EED5EED5EED5EED5EED5EED5EED5EED5EED
    peer_sk = 0xB0B5B0B5B0B5B0B5B0B5B0B5B0B5B0B5B0B5B0B5
    pubkeys = [individual_pk(victim_sk), individual_pk(peer_sk)]
    agg = xonly_pk(key_agg(pubkeys))

    # honest session
    msg = b"pay the invoice"
    v_sec, v_pub = nonce_gen(victim_sk.to_bytes(32, "big"),
                             pubkeys[0], agg, msg)
    p_sec, p_pub = nonce_gen(peer_sk.to_bytes(32, "big"),
                             pubkeys[1], agg, msg)
    aggnonce = nonce_agg([v_pub, p_pub])
    psigs = [sign(v_sec, victim_sk, aggnonce, pubkeys, msg),
             sign(p_sec, peer_sk, aggnonce, pubkeys, msg)]
    sig = partial_sig_agg(psigs, aggnonce, pubkeys, msg)
    honest_ok = schnorr_verify(agg, msg, sig)

    # The fatal reuse is the secnonce itself - generated
    # once, then replayed by a snapshot rollback or a
    # client that never destroys it. (A stuck rand input
    # alone would not repeat it: nonce_gen mixes in the
    # message and aggregate key.)
    v_sec, v_pub = nonce_gen_internal(
        b"\x42" * 32, victim_sk.to_bytes(32, "big"),
        pubkeys[0], agg, b"session 0", None)
    observed = []
    for i in range(3):
        m = f"session {i}".encode()
        p_sec, p_pub = nonce_gen(peer_sk.to_bytes(32, "big"),
                                 pubkeys[1], agg, m)
        aggnonce = nonce_agg([v_pub, p_pub])
        # fresh copy each time: the victim's client failed
        # to destroy / regenerate the secnonce
        psig = sign(bytearray(v_sec), victim_sk, aggnonce,
                    pubkeys, m)
        observed.append((psig, aggnonce, m))
    two = extract_from_reused_nonce(observed[:2], pubkeys,
                                    pubkeys[0])
    three = extract_from_reused_nonce(observed, pubkeys,
                                      pubkeys[0])
    return {
        "aggregate_key": agg.hex(),
        "honest_signature_valid": honest_ok,
        "two_sessions_extract": two,
        "three_sessions_recovered": three == victim_sk,
    }
