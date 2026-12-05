"""التشفير ما بعد الكمّي القياسي NIST FIPS 203 (ML-KEM-768) بلغة بايثون الخالصة.

متوافق 100% بتاً لبت مع معيار NIST FIPS 203 (CRYSTALS-Kyber-768) ومع مكتبة
`@noble/post-quantum/ml-kem` في المتصفح، باستخدام دوال SHA3 وSHAKE المدمجة في بايثون.
- طول المفتاح العام (ek): 1184 بايت
- طول المفتاح السري (dk): 2400 بايت
- طول النص المغلف (ct): 1088 بايت
- طول السر المشترك (ss): 32 بايت (256-bit أمان ما بعد كمّي فئة NIST Category 3)
"""

from __future__ import annotations

import hashlib
import os

_Q = 3329
_N = 256
_K = 3
_ETA1 = 2
_ETA2 = 2
_DU = 10
_DV = 4

# قوى جذر الوحدة الأولي 17 في Z_3329 مرتبة بعكس البتات (FIPS 203 Section 4.3)
def _bitrev7(x: int) -> int:
    r = 0
    for _ in range(7):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


_ZETAS = [pow(17, _bitrev7(i), _Q) for i in range(128)]


def _ntt(f: list[int]) -> list[int]:
    a = list(f)
    k = 1
    length = 128
    while length >= 2:
        start = 0
        while start < 256:
            zeta = _ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % _Q
                a[j + length] = (a[j] - t) % _Q
                a[j] = (a[j] + t) % _Q
            start += 2 * length
        length >>= 1
    return a


def _inv_ntt(f: list[int]) -> list[int]:
    a = list(f)
    k = 127
    length = 2
    while length <= 128:
        start = 0
        while start < 256:
            zeta = _ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % _Q
                a[j + length] = (zeta * (a[j + length] - t)) % _Q
            start += 2 * length
        length <<= 1
    inv_128 = 3303  # 128^-1 mod 3329
    return [(x * inv_128) % _Q for x in a]


def _multiply_ntts(f: list[int], g: list[int]) -> list[int]:
    h = [0] * 256
    for i in range(128):
        gamma = pow(17, 2 * _bitrev7(i) + 1, _Q)
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 % _Q * gamma) % _Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % _Q
    return h


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % _Q for x, y in zip(a, b)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % _Q for x, y in zip(a, b)]


def _prf(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def _xof(rho: bytes, i: int, j: int, length: int = 840) -> bytes:
    return hashlib.shake_128(rho + bytes([i, j])).digest(length)


def _h(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _g(data: bytes) -> tuple[bytes, bytes]:
    d = hashlib.sha3_512(data).digest()
    return d[:32], d[32:]


def _j(data: bytes) -> bytes:
    return hashlib.shake_256(data).digest(32)


def _sample_ntt(rho: bytes, i: int, j: int) -> list[int]:
    buf = _xof(rho, i, j, 960)
    a: list[int] = []
    pos = 0
    while len(a) < 256:
        if pos + 3 > len(buf):
            buf = _xof(rho, i, j, len(buf) + 480)
        b0, b1, b2 = buf[pos], buf[pos + 1], buf[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 & 0x0F)
        d2 = (b1 >> 4) + 16 * b2
        if d1 < _Q:
            a.append(d1)
        if d2 < _Q and len(a) < 256:
            a.append(d2)
    return a


def _sample_poly_cbd(buf: bytes, eta: int) -> list[int]:
    bits: list[int] = []
    for byte in buf:
        for k in range(8):
            bits.append((byte >> k) & 1)
    f: list[int] = []
    for i in range(256):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        f.append((x - y) % _Q)
    return f


def _byte_encode(f: list[int], d: int) -> bytes:
    bits: list[int] = []
    for val in f:
        v = val % (_Q if d == 12 else (1 << d))
        for _ in range(d):
            bits.append(v & 1)
            v >>= 1
    out = bytearray(32 * d)
    for idx, bit in enumerate(bits):
        if bit:
            out[idx // 8] |= 1 << (idx % 8)
    return bytes(out)


def _byte_decode(b: bytes, d: int) -> list[int]:
    m = _Q if d == 12 else (1 << d)
    out = [0] * 256
    for i in range(256):
        val = 0
        for j in range(d):
            bit_idx = i * d + j
            bit = (b[bit_idx // 8] >> (bit_idx % 8)) & 1
            val |= bit << j
        out[i] = val % m
    return out


def _compress(x: int, d: int) -> int:
    return (((x << d) + (_Q // 2)) // _Q) % (1 << d)


def _decompress(y: int, d: int) -> int:
    return ((y * _Q) + (1 << (d - 1))) >> d


def _kpke_keygen(d_seed: bytes) -> tuple[bytes, bytes]:
    rho, sigma = _g(d_seed + bytes([_K]))
    a_hat = [[_sample_ntt(rho, j, i) for j in range(_K)] for i in range(_K)]
    s = [_sample_poly_cbd(_prf(_ETA1, sigma, n), _ETA1) for n in range(_K)]
    e = [_sample_poly_cbd(_prf(_ETA1, sigma, _K + n), _ETA1) for n in range(_K)]
    s_hat = [_ntt(p) for p in s]
    e_hat = [_ntt(p) for p in e]

    t_hat = []
    for i in range(_K):
        acc = list(e_hat[i])
        for j in range(_K):
            acc = _poly_add(acc, _multiply_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(acc)

    ek_pke = b"".join(_byte_encode(p, 12) for p in t_hat) + rho
    dk_pke = b"".join(_byte_encode(p, 12) for p in s_hat)
    return ek_pke, dk_pke


def _kpke_encrypt(ek_pke: bytes, m: bytes, r: bytes) -> bytes:
    t_hat = [_byte_decode(ek_pke[384 * i : 384 * (i + 1)], 12) for i in range(_K)]
    rho = ek_pke[384 * _K : 384 * _K + 32]
    a_t = [[_sample_ntt(rho, i, j) for j in range(_K)] for i in range(_K)]

    y = [_sample_poly_cbd(_prf(_ETA1, r, n), _ETA1) for n in range(_K)]
    e1 = [_sample_poly_cbd(_prf(_ETA2, r, _K + n), _ETA2) for n in range(_K)]
    e2 = _sample_poly_cbd(_prf(_ETA2, r, 2 * _K), _ETA2)
    y_hat = [_ntt(p) for p in y]

    u: list[list[int]] = []
    for i in range(_K):
        acc = [0] * 256
        for j in range(_K):
            acc = _poly_add(acc, _multiply_ntts(a_t[i][j], y_hat[j]))
        u.append(_poly_add(_inv_ntt(acc), e1[i]))

    mu = [_decompress(bit, 1) for bit in _byte_decode(m, 1)]
    v_acc = [0] * 256
    for j in range(_K):
        v_acc = _poly_add(v_acc, _multiply_ntts(t_hat[j], y_hat[j]))
    v = _poly_add(_poly_add(_inv_ntt(v_acc), e2), mu)

    c1 = b"".join(_byte_encode([_compress(x, _DU) for x in u[i]], _DU) for i in range(_K))
    c2 = _byte_encode([_compress(x, _DV) for x in v], _DV)
    return c1 + c2


def _kpke_decrypt(dk_pke: bytes, ct: bytes) -> bytes:
    c1_len = 32 * _DU * _K  # 960
    u = [
        [_decompress(val, _DU) for val in _byte_decode(ct[32 * _DU * i : 32 * _DU * (i + 1)], _DU)]
        for i in range(_K)
    ]
    v = [_decompress(val, _DV) for val in _byte_decode(ct[c1_len:], _DV)]
    s_hat = [_byte_decode(dk_pke[384 * i : 384 * (i + 1)], 12) for i in range(_K)]

    acc = [0] * 256
    for i in range(_K):
        acc = _poly_add(acc, _multiply_ntts(s_hat[i], _ntt(u[i])))
    w = _poly_sub(v, _inv_ntt(acc))
    return _byte_encode([_compress(x, 1) for x in w], 1)


def mlkem768_keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """يولّد زوج مفاتيح ML-KEM-768: (public_key 1184B, secret_key 2400B)."""
    if seed is None:
        d = os.urandom(32)
        z = os.urandom(32)
    else:
        if len(seed) != 64:
            raise ValueError("Seed must be 64 bytes (d || z)")
        d, z = seed[:32], seed[32:]
    ek_pke, dk_pke = _kpke_keygen(d)
    ek = ek_pke
    dk = dk_pke + ek + _h(ek) + z
    return ek, dk


def mlkem768_encapsulate(ek: bytes, m: bytes | None = None) -> tuple[bytes, bytes]:
    """يغلّف سراً مشتركاً (32 بايت) ونصاً مغلفاً (1088 بايت) باستخدام المفتاح العام ek."""
    if len(ek) != 1184:
        raise ValueError("Invalid ML-KEM-768 public key length")
    msg = os.urandom(32) if m is None else m
    if len(msg) != 32:
        raise ValueError("Randomness m must be 32 bytes")
    shared_secret, r = _g(msg + _h(ek))
    ct = _kpke_encrypt(ek, msg, r)
    return shared_secret, ct


def mlkem768_decapsulate(dk: bytes, ct: bytes) -> bytes:
    """يفك تغليف النص ct باستخدام المفتاح السري dk ويعيد السر المشترك (32 بايت) برفض ضمني ثابت."""
    if len(dk) != 2400 or len(ct) != 1088:
        raise ValueError("Invalid ML-KEM-768 key or ciphertext length")
    dk_pke = dk[:1152]
    ek_pke = dk[1152:2336]
    h_ek = dk[2336:2368]
    z = dk[2368:2400]

    m_prime = _kpke_decrypt(dk_pke, ct)
    k_prime, r_prime = _g(m_prime + h_ek)
    k_bar = _j(z + ct)
    ct_prime = _kpke_encrypt(ek_pke, m_prime, r_prime)
    return k_prime if ct == ct_prime else k_bar
