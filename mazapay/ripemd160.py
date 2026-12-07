"""RIPEMD-160 for hash160 — stdlib hashlib fast path + a pure-Python fallback.

hash160 (RIPEMD160(SHA256(x))) is how a P2SH redeem script becomes a
payable address. OpenSSL 3.x builds (Python 3.10+ on many distros) drop
ripemd160 from hashlib, so the bridge cannot assume it exists: this module
always works. When hashlib carries the primitive it is used directly; the
pure-Python fallback below is differential-tested against hashlib in the
test suite (and against the spec vectors when it is not).
"""
import hashlib
import struct
from typing import Optional

# -- pure-Python RIPEMD-160 (Dobbertin/Bosselaers/Preneel compression) -------

_K_LEFT = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_K_RIGHT = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)

# Per-round message-word order (left line), 5 rounds x 16 steps.
_R_LEFT = tuple(
    list(range(16))
    + [7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8]
    + [3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12]
    + [1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2]
    + [4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
)
_R_RIGHT = tuple(
    [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12]
    + [6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2]
    + [15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13]
    + [8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14]
    + [12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
)
# Left-rotate amounts per step, same indexing.
_S_LEFT = tuple(
    [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8]
    + [7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12]
    + [11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5]
    + [11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12]
    + [9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
)
_S_RIGHT = tuple(
    [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6]
    + [9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11]
    + [9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5]
    + [15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8]
    + [8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
)


def _rol(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _ripemd160_pure(data: bytes) -> bytes:
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    # PAD: 0x80, zeros, 8-byte little-endian bit length (RIPEMD pads LE).
    padded = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64)
    padded += struct.pack("<Q", 8 * len(data))
    for off in range(0, len(padded), 64):
        x = struct.unpack("<16I", padded[off : off + 64])
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            # left line: f1..f5 over rounds; right line: f5..f1.
            # Reference macro: a = ROL(a + f(b,c,d) + x + k, s) + e — the E
            # register rides INSIDE the rotated step, before the shuffle.
            tl = (_rol((al + _f(j, bl, cl, dl) + x[_R_LEFT[j]] + _K_LEFT[j // 16]) & 0xFFFFFFFF, _S_LEFT[j]) + el) & 0xFFFFFFFF
            al, bl, cl, dl, el = el, tl, bl, _rol(cl, 10), dl
            jr = 79 - j
            tr = (_rol((ar + _f(jr, br, cr, dr) + x[_R_RIGHT[j]] + _K_RIGHT[j // 16]) & 0xFFFFFFFF, _S_RIGHT[j]) + er) & 0xFFFFFFFF
            ar, br, cr, dr, er = er, tr, br, _rol(cr, 10), dr
        # Reference combination (rmd160.c "combine results"): the diagonal
        # left-line/right-line pairs — MD[0] = h1 + c_L + d_R, MD[1..4] =
        # h2 + d_L + e_R, h3 + e_L + a_R, h4 + a_L + b_R, h0 + b_L + c_R.
        combined = (
            (h[1] + cl + dr) & 0xFFFFFFFF,
            (h[2] + dl + er) & 0xFFFFFFFF,
            (h[3] + el + ar) & 0xFFFFFFFF,
            (h[4] + al + br) & 0xFFFFFFFF,
            (h[0] + bl + cr) & 0xFFFFFFFF,
        )
        h = list(combined)
    return struct.pack("<5I", *h)


_HAS_HASHLIB_RIPEMD: Optional[bool] = None


def _hashlib_has_ripemd160() -> bool:
    global _HAS_HASHLIB_RIPEMD
    if _HAS_HASHLIB_RIPEMD is None:
        try:
            hashlib.new("ripemd160", b"")
            _HAS_HASHLIB_RIPEMD = True
        except (ValueError, TypeError):
            _HAS_HASHLIB_RIPEMD = False
    return _HAS_HASHLIB_RIPEMD


def ripemd160(data: bytes) -> bytes:
    """RIPEMD-160 digest; hashlib fast path when the platform provides it."""
    if _hashlib_has_ripemd160():
        return hashlib.new("ripemd160", data).digest()
    return _ripemd160_pure(data)
