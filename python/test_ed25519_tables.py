"""H12: the windowed and table multiplications give the same points as plain double-and-add, and the verdicts of verify() do not move."""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ed25519 as e  # noqa: E402


def plain(s, p):
    q = e.IDENT
    while s > 0:
        if s & 1:
            q = e._add(q, p)
        p = e._add(p, p)
        s >>= 1
    return q


class Tables(unittest.TestCase):
    def test_multiplications_agree_with_double_and_add(self):
        rnd = random.Random(12)
        for bits in (0, 1, 4, 5, 63, 252, 253, 255, 256):
            s = rnd.getrandbits(bits) if bits else 0
            p = plain(rnd.getrandbits(250) + 1, e.G)
            self.assertTrue(e._eq(e._mul(s, p), plain(s, p)), bits)
            self.assertTrue(e._eq(e._mul_base(s), plain(s, e.G)), bits)
            self.assertTrue(e._eq(e._mul_table(s, e._comb_table(p, 4), 4), plain(s, p)), bits)
        self.assertTrue(e._eq(e._dbl(e.G), e._add(e.G, e.G)))
        self.assertTrue(e._eq(e._mul_base(e.L), e.IDENT))

    def test_verify_verdicts_through_the_key_table(self):
        secret = bytes(range(32))
        pub = e.public_key(secret)
        msgs = [bytes([i]) * 7 for i in range(e._A_TABLE_USES + 3)]
        sigs = [e.sign(secret, m) for m in msgs]
        for m, sg in zip(msgs, sigs):  # crosses the use count at which the key's table is built
            self.assertTrue(e.verify(pub, m, sg))
            bad = bytearray(sg)
            bad[40] ^= 1
            self.assertFalse(e.verify(pub, m, bytes(bad)))
            self.assertFalse(e.verify(pub, m + b"x", sg))
        self.assertIn(pub, e._KEY_TABLES)


if __name__ == "__main__":
    unittest.main()
