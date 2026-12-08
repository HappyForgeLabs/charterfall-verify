"""Ed25519 (RFC 8032, section 5.1, pure variant, no prehash) in pure Python 3.

Standard library only. Written from RFC 8032 and the field/curve definitions,
not from any project code. `verify` is the function the verifier uses; `sign`
and `public_key` exist so the tests can check the RFC 8032 section 7.1 vectors
and build synthetic ledgers.

Not constant time and not meant for secret keys in production: this is a
checker, and everything it verifies is public.
"""
import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

# Extended homogeneous coordinates (X, Y, Z, T) with x = X/Z, y = Y/Z, T = XY/Z.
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


def _h512(m):
    return hashlib.sha512(m).digest()


def _expand(secret):
    h = _h512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(secret):
    a, _ = _expand(secret)
    return _compress(_mul(a, G))


def sign(secret, msg):
    a, prefix = _expand(secret)
    pub = _compress(_mul(a, G))
    r = int.from_bytes(_h512(prefix + msg), "little") % L
    rs = _compress(_mul(r, G))
    h = int.from_bytes(_h512(rs + pub + msg), "little") % L
    s = (r + h * a) % L
    return rs + int.to_bytes(s, 32, "little")


def public_key_problem(pub):
    """None when `pub` is an acceptable public key, else the reason it is refused.

    Spec section 2, "Acceptable public keys": exactly 32 bytes, the canonical
    encoding of a point on the curve (y < p, and not x = 0 with the sign bit
    set), and not of small order ([8]A is not the identity). A small order key
    lets one constant signature (R = identity, S = 0) verify for many or all
    messages, with no private key. Decompress and check, from RFC 8032 5.1.3.
    """
    if not isinstance(pub, (bytes, bytearray)) or len(pub) != 32:
        return "not 32 bytes"
    y = int.from_bytes(bytes(pub), "little") & ((1 << 255) - 1)
    if y >= P:
        return "non-canonical: y >= p"
    a_pt = _decompress(bytes(pub))
    if a_pt is None:
        if _recover_x(y, 0) == 0:
            return "non-canonical: x = 0 with the sign bit set"
        return "not on the curve"
    if _eq(_mul(8, a_pt), IDENT):
        return "small order"
    return None


# public_key_problem per key already seen, so a ledger decompresses each key's check once.
_KEY_VERDICTS = {}


def verify(pub, msg, sig):
    """True iff `sig` is a valid Ed25519 signature of `msg` under `pub`.

    Cofactorless check [S]B = R + [h]A, with S < L enforced and non-canonical
    point encodings (y >= p) refused, as RFC 8032 section 5.1.7 says. The
    public key must also pass public_key_problem (spec section 2): a small
    order key is refused before any signature is checked.
    """
    if not isinstance(pub, (bytes, bytearray)) or not isinstance(sig, (bytes, bytearray)):
        return False
    if len(pub) != 32 or len(sig) != 64:
        return False
    pub = bytes(pub)
    problem = _KEY_VERDICTS.get(pub, False)
    if problem is False:
        problem = public_key_problem(pub)
        if len(_KEY_VERDICTS) >= 65536:
            _KEY_VERDICTS.clear()
        _KEY_VERDICTS[pub] = problem
    if problem is not None:
        return False
    a_pt = _decompress(bytes(pub))
    r_pt = _decompress(bytes(sig[:32]))
    if r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(_h512(bytes(sig[:32]) + bytes(pub) + bytes(msg)), "little") % L
    return _eq(_mul(s, G), _add(r_pt, _mul(h, a_pt)))
