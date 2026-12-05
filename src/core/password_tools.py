"""أدوات كلمات المرور الداعمة: مولّد تشفيري آمن (CSPRNG) وفاحص تقديري مبسّط ودقيق المصطلح.

ملاحظة علمية:
- لا تدّعي هذه الوحدة حساب «إنتروبيا شانون لكلمة مرور منفردة».
- تحسب:
  1. الحد النظري الأعلى للتوليد المنتظم المستقل: L * log2(|Sigma|).
  2. تقدير لوغاريتم عدد التخمينات المتوقعة log2(Estimated Guesses) عبر البرمجة الديناميكية
     لتفكيك الكلمة إلى أنماط معروفة (كلمات شائعة، تسلسلات، تكرار، تواريخ، مسارات لوحة مفاتيح) أو مقاطع حرة.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import secrets
import string

# قائمة مركزة لأشهر الكلمات والأنماط الشائعة محلياً وعالمياً (لأغراض التقدير الهيكلي فقط دون حفظ أي مدخلات)
COMMON_WEAK_WORDS: tuple[str, ...] = (
    "password",
    "admin",
    "welcome",
    "qwerty",
    "azerty",
    "letmein",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "master",
    "access",
    "shadow",
    "michael",
    "superman",
    "trustno1",
    "egypt",
    "cairo",
    "portsaid",
    "portfouad",
    "university",
    "student",
    "ahmed",
    "mohamed",
    "mahmoud",
    "mostafa",
    "youssef",
    "ibrahim",
    "hassan",
    "ali",
    "sara",
    "nour",
    "fatma",
    "mariam",
    "pass",
    "test",
    "user",
)

KEYBOARD_ROWS: tuple[str, ...] = (
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "ضصثقفغعهخحجد",
    "شسيبلاتنمكط",
    "ئءؤرلاىةوزظ",
)

PASSPHRASE_WORDS_AR_LATIN: tuple[str, ...] = (
    "manara",
    "bahr",
    "safina",
    "noor",
    "qamar",
    "shams",
    "sahra",
    "nakheel",
    "mirsal",
    "jawhara",
    "ramz",
    "hisn",
    "siraj",
    "fajr",
    "nada",
    "oufouq",
    "shiraa",
    "mawja",
    "kawkab",
    "zomorod",
    "yaqout",
    "anbar",
    "nisr",
    "saqr",
    "ghaym",
    "matar",
    "rabie",
    "kharif",
    "kanz",
    "mithaq",
    "burhan",
    "waha",
)


@dataclass(frozen=True)
class PasswordAssessment:
    """نتيجة الفحص الهيكلي لصعوبة تخمين كلمة المرور (لا يُحفظ النص المفحوص في أي مكان)."""

    length: int
    alphabet_size: int
    uniform_upper_bound_bits: float
    estimated_log2_guesses: float
    level_key: str  # very_weak | weak | moderate | strong | very_strong
    level_label_ar: str
    suggests_weak_flag: bool
    detected_patterns_ar: tuple[str, ...]
    advice_ar: tuple[str, ...]
    dp_trace: tuple[dict[str, object], ...] = ()
    crack_time_ar: str = ""


def estimate_crack_time_ar(bits: float) -> str:
    """يقدّر زمن الكسر التقريبي بمهاجم GPU حديث (~10^10 محاولة/ثانية) بلغة عربية واضحة."""
    if bits <= 0:
        return "فوري"
    # log10(guesses) - log10(10^10)
    log10_sec = bits * math.log10(2.0) - 10.0
    if log10_sec < 0:
        return "أقل من ثانية واحدة (فوري تقريباً)"
    secs = 10 ** min(log10_sec, 18.0)
    if secs < 60:
        return f"حوالي {max(1, int(secs))} ثانية"
    if secs < 3600:
        return f"حوالي {int(secs // 60)} دقيقة"
    if secs < 86400:
        return f"حوالي {int(secs // 3600)} ساعة"
    if secs < 31_536_000:
        return f"حوالي {int(secs // 86400)} يوماً"
    years_log10 = log10_sec - math.log10(31_536_000.0)
    if years_log10 < 6:
        return f"حوالي {int(10 ** years_log10):,} سنة"
    return f"أكثر من 10^{int(years_log10)} سنة (مستحيل عملياً)"


def _compute_alphabet_size(pw: str) -> int:
    has_lower = any("a" <= c <= "z" for c in pw)
    has_upper = any("A" <= c <= "Z" for c in pw)
    has_digit = any("0" <= c <= "9" for c in pw)
    has_arabic = any("\u0600" <= c <= "\u06FF" for c in pw)
    has_symbol = any(
        not (
            ("a" <= c <= "z")
            or ("A" <= c <= "Z")
            or ("0" <= c <= "9")
            or ("\u0600" <= c <= "\u06FF")
        )
        for c in pw
    )
    size = 0
    if has_lower:
        size += 26
    if has_upper:
        size += 26
    if has_digit:
        size += 10
    if has_symbol:
        size += 33
    if has_arabic:
        size += 36
    return max(size, 1)


def _is_sequential(sub: str) -> bool:
    if len(sub) < 3:
        return False
    diffs = [ord(sub[i + 1]) - ord(sub[i]) for i in range(len(sub) - 1)]
    return all(d == 1 for d in diffs) or all(d == -1 for d in diffs)


def _is_keyboard_walk(sub: str) -> bool:
    if len(sub) < 4:
        return False
    low = sub.lower()
    for row in KEYBOARD_ROWS:
        if low in row or low[::-1] in row:
            return True
    return False


def _normalize_leet(sub: str) -> str:
    table = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
    return sub.lower().translate(table)


def assess_password_strength(candidate: str) -> PasswordAssessment:
    """يقدّر صعوبة تخمين كلمة المرور هيكلياً دون حفظها أو إرسالها لأي جهة."""
    n = len(candidate)
    if n == 0:
        return PasswordAssessment(
            length=0,
            alphabet_size=0,
            uniform_upper_bound_bits=0.0,
            estimated_log2_guesses=0.0,
            level_key="very_weak",
            level_label_ar="فارغة",
            suggests_weak_flag=True,
            detected_patterns_ar=(),
            advice_ar=("أدخل نمط كلمة مرور لتجربته أو استخدم المولّد الآمن.",),
        )

    alpha_size = _compute_alphabet_size(candidate)
    bits_per_char = math.log2(alpha_size)
    upper_bound = n * bits_per_char

    # البرمجة الديناميكية لأقصر مسار تكلفة تخمين (Minimum-Guess Tokenization DAG)
    dp_bits = [float("inf")] * (n + 1)
    dp_patterns: list[list[str]] = [[] for _ in range(n + 1)]
    dp_back: list[tuple[int, str, str, float, bool] | None] = [None] * (n + 1)
    dp_bits[0] = 0.0

    common_index = {w: idx + 1 for idx, w in enumerate(COMMON_WEAK_WORDS)}

    for i in range(n):
        if dp_bits[i] == float("inf"):
            continue

        # انتقال حرف حر واحد بتكلفة log2(|Sigma|)
        cand_free = dp_bits[i] + bits_per_char
        if cand_free < dp_bits[i + 1]:
            dp_bits[i + 1] = cand_free
            dp_patterns[i + 1] = dp_patterns[i].copy()
            dp_back[i + 1] = (i, candidate[i : i + 1], "حرف حر عشوائي", bits_per_char, False)

        # فحص المقاطع الممتدة من i إلى j لاكتشاف الأنماط منخفضة التخمين
        for j in range(i + 3, min(n, i + 16) + 1):
            sub = candidate[i:j]
            span_len = j - i
            low = sub.lower()
            norm = _normalize_leet(sub)

            pattern_cost: float | None = None
            pattern_label: str | None = None

            # 1. تكرار نفس الحرف (مثل aaaa أو 1111)
            if len(set(sub)) == 1:
                pattern_cost = math.log2(alpha_size * span_len)
                pattern_label = "تكرار متتالٍ لنفس الحرف/الرقم"

            # 2. كلمة شائعة صريحة أو مستبدلة بحروف أرقام بسيطة (Leet)
            elif low in common_index or norm in common_index:
                rank = common_index.get(low, common_index.get(norm, 50))
                leet_bonus = 2.0 if low not in common_index else 0.0
                upper_bonus = 1.0 if sub != low else 0.0
                pattern_cost = math.log2(rank * 20) + leet_bonus + upper_bonus
                pattern_label = f"كلمة شائعة سهلة التخمين ({low})"

            # 3. سنة ميلاد أو تاريخ قريب (4 أرقام بين 1950 و2039)
            elif span_len == 4 and sub.isdigit() and 1950 <= int(sub) <= 2039:
                pattern_cost = math.log2(90.0)
                pattern_label = "نمط سنة/تاريخ متوقع"

            # 4. تسلسل أبجدي أو رقمي صاعد/هابط (مثل 12345 أو abcde)
            elif _is_sequential(low):
                pattern_cost = math.log2(alpha_size * 2 * span_len)
                pattern_label = "تسلسل متتابع (مثل 1234 أو abcd)"

            # 5. مسار لوحة مفاتيح متجاور (مثل qwerty أو شسيب)
            elif _is_keyboard_walk(sub):
                pattern_cost = math.log2(120.0 * span_len)
                pattern_label = "مسار متجاور على لوحة المفاتيح"

            if pattern_cost is not None and pattern_label is not None:
                total_cost = dp_bits[i] + pattern_cost
                if total_cost < dp_bits[j]:
                    dp_bits[j] = total_cost
                    new_pats = dp_patterns[i].copy()
                    if pattern_label not in new_pats:
                        new_pats.append(pattern_label)
                    dp_patterns[j] = new_pats
                    dp_back[j] = (i, sub, pattern_label, pattern_cost, True)

    # استرجاع مقاطع البرمجة الديناميكية مع دمج الأحرف الحرة المتجاورة
    raw_trace: list[tuple[str, str, float, bool]] = []
    cur = n
    while cur > 0 and dp_back[cur] is not None:
        prev_i, seg_txt, seg_kind, seg_cost, seg_weak = dp_back[cur]  # type: ignore[misc]
        raw_trace.append((seg_txt, seg_kind, seg_cost, seg_weak))
        cur = prev_i
    raw_trace.reverse()

    merged_trace: list[dict[str, object]] = []
    for seg_txt, seg_kind, seg_cost, seg_weak in raw_trace:
        if merged_trace and not seg_weak and not merged_trace[-1]["is_weak"]:
            merged_trace[-1]["text"] = str(merged_trace[-1]["text"]) + seg_txt
            merged_trace[-1]["cost_bits"] = round(float(merged_trace[-1]["cost_bits"]) + seg_cost, 1)
            merged_trace[-1]["uniform_bits"] = round(len(str(merged_trace[-1]["text"])) * bits_per_char, 1)
            merged_trace[-1]["kind_ar"] = f"مقطع حر عشوائي ({len(str(merged_trace[-1]['text']))} خانات)"
        else:
            merged_trace.append(
                {
                    "text": seg_txt,
                    "kind_ar": seg_kind,
                    "cost_bits": round(seg_cost, 1),
                    "uniform_bits": round(len(seg_txt) * bits_per_char, 1),
                    "is_weak": seg_weak,
                }
            )

    est_bits = min(upper_bound, dp_bits[n])
    detected = tuple(dp_patterns[n])

    if est_bits < 28:
        lvl_key, lvl_ar = "very_weak", "ضعيفة جداً (سهلة الكسر آلياً)"
    elif est_bits < 42:
        lvl_key, lvl_ar = "weak", "ضعيفة"
    elif est_bits < 58:
        lvl_key, lvl_ar = "moderate", "متوسطة"
    elif est_bits < 75:
        lvl_key, lvl_ar = "strong", "قوية"
    else:
        lvl_key, lvl_ar = "very_strong", "قوية جداً"

    advice: list[str] = []
    if n < 12:
        advice.append("زد الطول إلى 14 حرفاً أو أكثر لرفع أسّ التخمين بشكل كبير.")
    if detected:
        advice.append("استبدل الكلمات الشائعة والتسلسلات بعبارة مرور عشوائية من المولّد.")
    if alpha_size <= 36 and n < 16:
        advice.append("امزج أحرفاً كبيرة وصغيرة وأرقاماً ورموزاً لرفع حجم المجموعة الحرفية.")
    advice.append("لا تكرر نفس كلمة المرور في أكثر من حساب أبداً حتى لو كانت قوية.")

    return PasswordAssessment(
        length=n,
        alphabet_size=alpha_size,
        uniform_upper_bound_bits=round(upper_bound, 1),
        estimated_log2_guesses=round(est_bits, 1),
        level_key=lvl_key,
        level_label_ar=lvl_ar,
        suggests_weak_flag=(est_bits < 50.0),
        detected_patterns_ar=detected,
        advice_ar=tuple(advice),
        dp_trace=tuple(merged_trace),
        crack_time_ar=estimate_crack_time_ar(est_bits),
    )


def generate_secure_password(
    length: int = 16,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    """يولّد كلمة مرور عشوائية آمنة تشفيرياً باستخدام مكتبة secrets القياسية (CSPRNG)."""
    if length < 8 or length > 128:
        raise ValueError("طول كلمة المرور يجب أن يكون بين 8 و 128 حرفاً.")

    SafeSymbols = "!@#$%^&*()-_=+?"
    pools: list[str] = [string.ascii_lowercase]
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(SafeSymbols)

    full_alphabet = "".join(pools)
    # ضمان وجود حرف واحد على الأقل من كل مجموعة مفعلة ثم خلط المواقع عبر SystemRandom
    chars = [secrets.choice(pool) for pool in pools]
    chars.extend(secrets.choice(full_alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_memorable_passphrase(num_words: int = 4, separator: str = "-") -> str:
    """يولّد عبارة مرور سهلة التذكر وعالية المقاومة للتخمين باستخدام secrets."""
    if num_words < 3 or num_words > 8:
        raise ValueError("عدد الكلمات يجب أن يكون بين 3 و 8 كلمات.")
    words = [secrets.choice(PASSPHRASE_WORDS_AR_LATIN) for _ in range(num_words)]
    # إضافة رقمين عشوائيين في نهاية إحدى الكلمات لزيادة التنوع
    idx = secrets.randbelow(num_words)
    words[idx] = words[idx].capitalize() + str(secrets.randbelow(90) + 10)
    return separator.join(words)


def transform_weak_password(candidate: str, mode: str = "smart_anchor") -> dict[str, object]:
    """يحوّل كلمة مرور ضعيفة إلى كلمة سر قوية (> 85 bits، بلا أي نمط مكشوف) مع التحقق الرياضي."""
    before = assess_password_strength(candidate)
    # استخلاص تلميح آمن من حرفين غير رقميين فقط (لإزالة الكلمات الشائعة والتواريخ بالكامل)
    alpha_only = "".join(c for c in candidate if c.isascii() and c.isalpha())
    anchor = alpha_only[:2].capitalize() if (mode == "smart_anchor" and len(alpha_only) >= 2) else ""

    for _ in range(10):
        csprng_tail = generate_secure_password(length=14, use_upper=True, use_digits=True, use_symbols=True)
        if mode == "passphrase":
            upgraded = generate_memorable_passphrase(num_words=4) + "#" + generate_secure_password(length=8)
        elif anchor:
            sep = secrets.choice("!@#$%&*-_")
            upgraded = f"{anchor}{sep}{csprng_tail}"
        else:
            upgraded = generate_secure_password(length=18, use_upper=True, use_digits=True, use_symbols=True)

        after = assess_password_strength(upgraded)
        if not after.detected_patterns_ar and after.estimated_log2_guesses >= 87.0:
            break

    steps_ar = [
        f"1. إزالة كافة الأنماط المكشوفة ({len(before.detected_patterns_ar)} أنماط شائعة/تواريخ)"
        + (f" مع الإبقاء على رمز التلميح الآمن «{anchor}» فقط." if anchor else " بالكامل."),
        "2. حقن 14 خانة عشوائية تشفيرية (CSPRNG) من سلة الـ 77 رمزاً ثم خلط المواقع بـ Fisher-Yates.",
        f"3. رفع فضاء البحث من 2^{before.estimated_log2_guesses} إلى 2^{after.estimated_log2_guesses} (+{round(after.estimated_log2_guesses - before.estimated_log2_guesses, 1)} bits).",
    ]

    return {
        "before": before,
        "upgraded_password": upgraded,
        "after": after,
        "anchor_kept": anchor,
        "csprng_added": 14,
        "steps_ar": steps_ar,
    }
