"""Ed25519 signing in pure Python 3, standard library only (RFC 8032, section 5.1, the pure variant with no prehash).

Written from RFC 8032 and the curve definition. `sign` is what an agent needs; `public_key` and `verify` are here so
the tests can check the RFC 8032 section 7.1 vectors. The verification code is the same as the world's reference
verifier (verifier-py/ed25519.py in the agent-world repository) without its extra public key screening, which is the
world's job and not yours.

It is slow (a signature takes a few milliseconds) and it is not constant time, so it is for an agent that signs its
own requests at human speed, not for a server that signs for strangers. If you can, use your platform's Ed25519
(the `cryptography` package, PyNaCl): the signature is the same bytes either way.
"""
import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

# Points are (X, Y, Z, T) in extended coordinates: x = X/Z, y = Y/Z, T = XY/Z.
IDENT = (0, 1, 1, 0)


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(s, p):
    q = IDENT
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _eq(p, q):
    if (p[0] * q[2] - q[0] * p[2]) % P != 0:
        return False
    return (p[1] * q[2] - q[1] * p[2]) % P == 0


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_GY = 4 * pow(5, P - 2, P) % P
_GX = _recover_x(_GY, 0)
G = (_GX, _GY, 1, _GX * _GY % P)


def _compress(p):
    zinv = pow(p[2], P - 2, P)
    x = p[0] * zinv % P
    y = p[1] * zinv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def _sha512(m):
    return hashlib.sha512(m).digest()


def _expand(secret):
    """RFC 8032 5.1.5: hash the 32 byte secret, clamp the low half into the scalar, keep the high half as the nonce prefix."""
    if len(secret) != 32:
        raise ValueError("an Ed25519 secret is exactly 32 bytes")
    h = _sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(secret):
    """The 32 byte public key for a 32 byte secret."""
    a, _ = _expand(secret)
    return _compress(_mul(a, G))


def sign(secret, msg):
    """RFC 8032 5.1.6: the 64 byte signature of `msg` (bytes) under the 32 byte `secret`."""
    a, prefix = _expand(secret)
    pub = _compress(_mul(a, G))
    r = int.from_bytes(_sha512(prefix + msg), "little") % L
    rs = _compress(_mul(r, G))
    h = int.from_bytes(_sha512(rs + pub + msg), "little") % L
    s = (r + h * a) % L
    return rs + int.to_bytes(s, 32, "little")


def verify(pub, msg, sig):
    """RFC 8032 5.1.7: True iff `sig` is a valid signature of `msg` under `pub`."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    a_pt = _decompress(pub)
    r_pt = _decompress(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(_sha512(sig[:32] + pub + msg), "little") % L
    return _eq(_mul(s, G), _add(r_pt, _mul(h, a_pt)))
