from __future__ import annotations

import hashlib
from typing import Tuple

p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
a = p - 3
b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def on_curve(point):
    x, y = point
    return 0 <= x < p and 0 <= y < p and (y*y - (x*x*x + a*x + b)) % p == 0


def parse_signature(sig):
    if len(sig) == 64:
        r, s = int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')
        fmt = 'raw-p1363'
    else:
        if len(sig) < 2 or sig[0] != 0x30 or sig[1] >= 128 or sig[1] != len(sig)-2:
            return 'invalid', None
        pos = 2
        values = []
        for _ in range(2):
            if pos + 2 > len(sig) or sig[pos] != 2:
                return 'invalid', None
            length = sig[pos+1]
            pos += 2
            raw = sig[pos:pos+length]
            if not 1 <= length < 128 or len(raw) != length or raw[0] & 128 or (raw[0] == 0 and (length == 1 or not raw[1] & 128)):
                return 'invalid', None
            values.append(int.from_bytes(raw, 'big'))
            pos += length
        if pos != len(sig):
            return 'invalid', None
        r, s = values
        fmt = 'asn1-der'
    return (fmt, (r, s)) if 1 <= r < n and 1 <= s < n else ('invalid', None)


def _add(u, v):
    x1, y1, z1 = u
    x2, y2, z2 = v
    if not z1:
        return v
    if not z2:
        return u
    u1, u2 = x1*z2*z2 % p, x2*z1*z1 % p
    s1, s2 = y1*z2*z2*z2 % p, y2*z1*z1*z1 % p
    if u1 == u2:
        if s1 != s2 or not y1:
            return (0, 1, 0)
        m = (3*x1*x1 + a*z1**4) % p
        t = 4*x1*y1*y1 % p
        x3 = (m*m - 2*t) % p
        return x3, (m*(t-x3)-8*y1**4) % p, 2*y1*z1 % p
    h = (u2-u1) % p
    r = (s2-s1) % p
    x3 = (r*r - h**3 - 2*u1*h*h) % p
    return x3, (r*(u1*h*h-x3)-s1*h**3) % p, h*z1*z2 % p


def _mul(k, point):
    result = (0, 1, 0)
    addend = (point[0], point[1], 1)
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def verify_p256_signature(pae: bytes, sig: bytes, point: Tuple[int, int]) -> bool:
    if not on_curve(point):
        return False
    _, values = parse_signature(sig)
    if values is None:
        return False
    r, s = values
    w = pow(s, -1, n)
    e = int.from_bytes(hashlib.sha256(pae).digest(), 'big')
    x, _, z = _add(_mul(e*w % n, G), _mul(r*w % n, point))
    return bool(z) and (x * pow(z, -2, p) % p) % n == r
