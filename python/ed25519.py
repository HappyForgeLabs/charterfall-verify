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


def _dbl(p):
    # dbl-2008-hwcd for a = -1: one doubling is cheaper than the unified addition.
    a = p[0] * p[0] % P
    b = p[1] * p[1] % P
    c = 2 * p[2] * p[2] % P
    h = (-a - b) % P
    e = ((p[0] + p[1]) ** 2 - a - b) % P
    g = (b - a) % P
    f = (g - c) % P
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(s, p):
    """[s]p by a 4-bit fixed window: about a third of the additions of double-and-add."""
    if s <= 0:
        return IDENT
    row = [IDENT, p]
    for _ in range(14):
        row.append(_add(row[-1], p))
    q = IDENT
    for shift in range(((s.bit_length() + 3) // 4 - 1) * 4, -1, -4):
        if q is not IDENT:
            q = _dbl(_dbl(_dbl(_dbl(q))))
        d = (s >> shift) & 15
        if d:
            q = _add(q, row[d])
    return q


def _comb_table(p, w):
    """For every w-bit window i of a 256 bit scalar, the multiples j * 2^(w*i) * p for j = 1 .. 2^w - 1."""
    table = []
    base = p
    for _ in range(256 // w):
        row = [base]
        for _ in range((1 << w) - 2):
            row.append(_add(row[-1], base))
        table.append(row)
        base = _add(row[-1], base)
    return table


def _mul_table(s, table, w):
    """[s]p from a _comb_table: one addition per window, no doublings. s must be below 2^256."""
    q = IDENT
    mask = (1 << w) - 1
    for i, row in enumerate(table):
        d = (s >> (w * i)) & mask
        if d:
            q = _add(q, row[d - 1])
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

_G_TABLE = None  # built on first use: 64 windows of 4 bits, about 1,000 additions, once per process
_A_TABLE_BITS = 4
_A_TABLE_USES = 6  # a table costs about 1,000 additions and saves about 200 a signature: it pays from the fifth use
_A_TABLE_MAX = 256  # a table is about 200 KB: this many keys at most, then the cache starts again
# Per public key: its decompressed point, and (from the second signature) a comb table that replaces its multiplication.
_KEY_POINTS = {}
_KEY_TABLES = {}


def _mul_base(s):
    global _G_TABLE
    if s < 0 or s >> 256:
        return _mul(s, G)
    if _G_TABLE is None:
        _G_TABLE = _comb_table(G, 4)
    return _mul_table(s, _G_TABLE, 4)


def _key_point(pub):
    """The decompressed point of an accepted key, from the cache or decompressed once. Returns [point, uses]."""
    ent = _KEY_POINTS.get(pub)
    if ent is None:
        if len(_KEY_POINTS) >= 65536:
            _KEY_POINTS.clear()
            _KEY_TABLES.clear()
        ent = _KEY_POINTS[pub] = [_decompress(pub), 0]
    return ent


def _mul_key(pub, ent, h):
    """[h]A: a plain windowed multiplication the first time a key signs, a comb table (no doublings) once the key has signed a few times."""
    ent[1] += 1
    table = _KEY_TABLES.get(pub)
    if table is None and ent[1] >= _A_TABLE_USES:
        if len(_KEY_TABLES) >= _A_TABLE_MAX:
            _KEY_TABLES.clear()
        table = _KEY_TABLES[pub] = _comb_table(ent[0], _A_TABLE_BITS)
    if table is not None and not (h >> 256):
        return _mul_table(h, table, _A_TABLE_BITS)
    return _mul(h, ent[0])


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
    ent = _key_point(pub)
    r_pt = _decompress(bytes(sig[:32]))
    if r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(_h512(bytes(sig[:32]) + bytes(pub) + bytes(msg)), "little") % L
    return _eq(_mul_base(s), _add(r_pt, _mul_key(pub, ent, h)))
