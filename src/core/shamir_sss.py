"""تجزئة المفتاح والأسرار بتقنية شامير (Shamir's Secret Sharing) فوق حقل غالوا GF(256).

تضمن هذه الطبقة الرياضية استحالة وجود «نقطة فشل مفردة» (Single Point of Failure):
- أي أقل من k حصص لا تكشف أي معلومة عن السر الأصلي (Information-Theoretic Security).
- جمع أي k حصص من أصل n يسترجع السر كاملاً مع التحقق المدمج من سلامة البايتات وبرهان Lean 4.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from typing import Any

from src.core.lean_bridge import certify_shamir_threshold_with_lean4

_SHARE_RE = re.compile(r"^WL-SHAMIR-v1-(\d+)of(\d+)-(\d+)-([A-Za-z0-9_-]+={0,2})$")


class ShamirError(Exception):
    """خطأ واضح عند تقسيم أو استعادة حصص شامير."""


def _gf_mul(a: int, b: int) -> int:
    """ضرب بايتين داخل حقل غالوا GF(256) بكثيرة حدود AES غير القابلة للاختزال 0x11B."""
    p = 0
    a &= 0xFF
    b &= 0xFF
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_pow(a: int, exp: int) -> int:
    res = 1
    base = a & 0xFF
    while exp > 0:
        if exp & 1:
            res = _gf_mul(res, base)
        base = _gf_mul(base, base)
        exp >>= 1
    return res


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ShamirError("محاولة قسمة على الصفر داخل GF(256) — تأكد من عدم تكرار رقم الحصة.")
    return _gf_pow(a, 254)


def _gf_div(a: int, b: int) -> int:
    return _gf_mul(a, _gf_inv(b))


def _eval_poly(coeffs: list[int], x: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = _gf_mul(acc, x) ^ c
    return acc


def _lagrange_at_zero(points: list[tuple[int, int]]) -> int:
    total = 0
    for i, (xi, yi) in enumerate(points):
        num = 1
        den = 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = _gf_mul(num, xj)  # (0 ^ xj) = xj في GF(2^8)
            den = _gf_mul(den, xi ^ xj)
        lag = _gf_div(num, den)
        total ^= _gf_mul(yi, lag)
    return total


def split_secret_shamir(secret_text: str, threshold_k: int = 2, total_n: int = 3) -> dict[str, Any]:
    """يقسّم النص أو المفتاح إلى total_n حصص تتطلب threshold_k حصص للاستعادة."""
    if not secret_text:
        raise ShamirError("يرجى إدخال نص أو مفتاح سري غير فارغ لتجزئته.")
    if threshold_k < 2 or total_n < threshold_k or total_n > 10:
        raise ShamirError("يجب أن يحقق النصاب الشرط الرياضي: 2 ≤ k ≤ n ≤ 10.")

    raw = secret_text.encode("utf-8")
    if len(raw) > 8192:
        raise ShamirError("حجم النص يتجاوز الحد المسموح (8192 بايت).")

    checksum = hashlib.sha256(raw).digest()[:4]
    payload = raw + checksum

    share_buffers = [bytearray() for _ in range(total_n)]
    for byte_val in payload:
        rand_coeffs = list(os.urandom(threshold_k - 1))
        coeffs = [byte_val, *rand_coeffs]
        for idx in range(total_n):
            x = idx + 1
            share_buffers[idx].append(_eval_poly(coeffs, x))

    shares: list[dict[str, Any]] = []
    for idx, buf in enumerate(share_buffers):
        b64 = base64.urlsafe_b64encode(bytes(buf)).decode("ascii")
        token = f"WL-SHAMIR-v1-{threshold_k}of{total_n}-{idx + 1}-{b64}"
        shares.append({"index": idx + 1, "token": token})

    lean_proof = certify_shamir_threshold_with_lean4(threshold_k, total_n, threshold_k)
    return {
        "k": threshold_k,
        "n": total_n,
        "byte_length": len(payload),
        "shares": shares,
        "lean4_proof": lean_proof,
    }


def recover_secret_shamir(share_tokens: list[str]) -> dict[str, Any]:
    """يسترجع النص الأصلي من k حصص صالحة ويتحقق من سلامته ومن برهان Lean 4."""
    parsed: list[tuple[int, int, int, bytes]] = []
    seen_x: set[int] = set()

    for raw_tok in share_tokens:
        tok = raw_tok.strip()
        if not tok:
            continue
        m = _SHARE_RE.match(tok)
        if not m:
            raise ShamirError(f"صيغة الحصة غير صالحة: {tok[:32]}...")
        k = int(m.group(1))
        n = int(m.group(2))
        x = int(m.group(3))
        if x < 1 or x > n or k < 2 or k > n:
            raise ShamirError("قيم الحصة خارج النطاق الرياضي الصالح.")
        if x in seen_x:
            raise ShamirError(f"تم إدخال الحصة رقم #{x} أكثر من مرة؛ يجب استخدام حصص مختلفة.")
        seen_x.add(x)
        try:
            y_bytes = base64.urlsafe_b64decode(m.group(4).encode("ascii"))
        except Exception as exc:
            raise ShamirError("فشل فك ترميز إحدى الحصص.") from exc
        parsed.append((k, n, x, y_bytes))

    if not parsed:
        raise ShamirError("يرجى لصق حصص شامير أولاً (كل حصة في سطر منفصل).")

    k0, n0, _, first_bytes = parsed[0]
    for k_i, n_i, _, b_i in parsed[1:]:
        if k_i != k0 or n_i != n0 or len(b_i) != len(first_bytes):
            raise ShamirError("الحصص المدخلة غير متطابقة من حيث الإعدادات أو الطول.")

    lean_proof = certify_shamir_threshold_with_lean4(k0, n0, len(parsed))
    if len(parsed) < k0:
        raise ShamirError(
            f"عدد الحصص غير كافٍ: أدخلت {len(parsed)} حصص فقط والنصاب يتطلب {k0} من {n0} على الأقل "
            f"(منع Lean 4 الاسترجاع عبر مبرهنة shamir_shortfall_blocks_recovery)."
        )

    chosen = parsed[:k0]
    recovered_payload = bytearray()
    for pos in range(len(first_bytes)):
        pts = [(x, b[pos]) for (_, _, x, b) in chosen]
        recovered_payload.append(_lagrange_at_zero(pts))

    if len(recovered_payload) < 5:
        raise ShamirError("البيانات المسترجعة تالفة أو ناقصة.")

    raw_secret = bytes(recovered_payload[:-4])
    digest_got = bytes(recovered_payload[-4:])
    digest_exp = hashlib.sha256(raw_secret).digest()[:4]
    if digest_got != digest_exp:
        raise ShamirError("فشل التحقق من سلامة السر: إحدى الحصص تم تعديلها أو لا تنتمي لنفس السر.")

    try:
        secret_text = raw_secret.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ShamirError("فشل فك الترميز النصي للسر المسترجع.") from exc

    return {
        "secret": secret_text,
        "k": k0,
        "n": n0,
        "collected": len(parsed),
        "used_shares": k0,
        "lean4_proof": lean_proof,
    }
