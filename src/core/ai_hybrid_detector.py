"""محرك الذكاء الاصطناعي الهجين الخفيف (Zero-Latency Client-Parity ML).

1) مصنّف أنماط كلمات المرور بنموذج انتقال محارف (Markov + PCFG Logistic Scorer):
   يعمل محلياً لحظياً بدون أي تحميل خارجي، ويحسب مدى تشابه الكلمة مع عادات البشر.
2) محلل روابط التصيد والهندسة الاجتماعية (Phishing URL & Lexical ML Detector):
   يستخرج السمات البنيوية للرابط (Punycode، Homoglyphs، إنتروبيا النطاق، كلمات الاستعجال)
   ويُخرج درجة خطر مفسَّرة بالعربية تتكامل مع تحميل BERT/MiniLM الاختياري في المتصفح.
"""

from __future__ import annotations

import math
import re
from typing import Any
from urllib.parse import urlparse

_COMMON_BIGRAMS = frozenset(
    {
        "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or",
        "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha",
        "as", "ou", "io", "le", "mo", "ha", "ma", "me", "sa", "ah", "yo", "12", "23",
        "34", "45", "56", "78", "89", "90", "20", "19", "00", "99", "qw", "we", "rt",
        "ty", "df", "fg", "gh", "jk", "zx", "cv", "vb",
    }
)
_LOOKALIKE_BRANDS = (
    "paypal", "microsoft", "google", "facebook", "instagram", "apple", "icloud",
    "binance", "metamask", "bank", "cib", "nbe", "vodafone", "instapay", "fawry",
)
_URGENCY_TOKENS = (
    "verify", "urgent", "suspended", "login", "signin", "update", "confirm", "unlock",
    "wallet", "password", "otp", "security-alert", "تأكيد", "موقوف", "تحقق", "عاجل",
    "تحديث", "جائزة", "انستاباي", "تحويل فوري", "إيقاف البطاقة", "كود التفعيل",
    "الرقم السري", "تحديث بياناتك", "منحة",
)
_SHORTENER_HOSTS = ("bit.ly", "tinyurl.com", "cutt.ly", "t.co", "rb.gy")
_SUSPICIOUS_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".click", ".zip")


def _sigmoid(x: float) -> float:
    if x >= 20:
        return 1.0
    if x <= -20:
        return 0.0
    return 1.0 / (1.0 + math.exp(-x))


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def score_password_markov_ml(password: str) -> dict[str, Any]:
    """نموذج انحدار لوجستي مبني على انتقالات Markov وخصائص PCFG لتقييم طابع كلمة المرور."""
    if not password:
        return {
            "model_name": "Markov-PCFG Logistic Scorer (Zero-Latency)",
            "human_likeness_pct": 0.0,
            "verdict_ar": "أدخل كلمة سر ليعمل نموذج الذكاء الاصطناعي.",
            "signals_ar": [],
        }

    low = password.lower()
    n = len(low)
    bigram_hits = 0
    if n >= 2:
        for i in range(n - 1):
            if low[i : i + 2] in _COMMON_BIGRAMS:
                bigram_hits += 1
    bigram_ratio = bigram_hits / max(1, n - 1)

    has_title_digits_tail = bool(re.match(r"^[A-Z][a-z]{2,}[0-9]{2,4}[!@#$%^&*]?$", password))
    has_year = bool(re.search(r"(19[6-9]\d|20[0-3]\d)", password))
    has_leet = bool(re.search(r"[a-zA-Z]+[@$!310][a-zA-Z]+", password))
    char_classes = sum(
        1
        for pat in (r"[a-z]", r"[A-Z]", r"\d", r"[^a-zA-Z0-9]")
        if re.search(pat, password)
    )
    ent = _shannon_entropy(password)
    ent_norm = min(1.0, ent / 4.2)

    # معادلة الانحدار اللوجستي للأنماط البشرية (1 = نمط بشري متوقع، 0 = عشوائي تشفيري)
    logit = (
        -0.35
        + 2.8 * bigram_ratio
        + (1.85 if has_title_digits_tail else 0.0)
        + (1.25 if has_year else 0.0)
        + (0.95 if has_leet else 0.0)
        - 1.65 * ent_norm
        - 0.38 * char_classes
        - (0.14 * max(0, n - 13))
    )
    human_pct = round(_sigmoid(logit) * 100.0, 1)

    signals: list[str] = []
    if bigram_ratio >= 0.25:
        signals.append(f"نسبة انتقالات Markov المتوقعة بين المحارف ({round(bigram_ratio * 100)}%)")
    if has_title_digits_tail:
        signals.append("بنية PCFG كلاسيكية: [حرف كبير + كلمة + أرقام في النهاية]")
    if has_year:
        signals.append("احتواء الكلمة على نمط سنة/تاريخ يسهل استهدافه بالهجمات الذكية")
    if has_leet:
        signals.append("استبدال أحرف برموز مشابهة (Leet-Speak) تتوقعه قواميس الجيل الجديد")
    if not signals and human_pct < 35.0:
        signals.append("توزيع عشوائي عالي الإنتروبيا غير مطابق للأنماط البشرية المعتادة")

    if human_pct >= 68.0:
        verdict = "نمط بشري واضح — نموذج Markov يتنبأ بأغلب مقاطعه بسهولة"
    elif human_pct >= 38.0:
        verdict = "نمط متوسط التوقع — يحمل ملامح تركيب بشري جزئي"
    else:
        verdict = "توزيع غير بشري (عشوائي قوي) — يصعب تنبؤه بنماذج اللغة"

    return {
        "model_name": "Markov-PCFG Logistic Scorer (Zero-Latency)",
        "human_likeness_pct": human_pct,
        "bigram_predictability_pct": round(bigram_ratio * 100.0, 1),
        "verdict_ar": verdict,
        "signals_ar": signals,
    }


def _has_mixed_scripts(host: str) -> bool:
    has_latin = bool(re.search(r"[A-Za-z]", host))
    has_non_ascii_alpha = any(ord(c) > 127 and c.isalpha() for c in host)
    return has_latin and has_non_ascii_alpha


def analyze_phishing_url_ml(text_or_url: str) -> dict[str, Any]:
    """يحلّل أي رابط أو نص رسالة تصيّد بالسمات البنيوية واللغوية دون إرسالها لخادم خارجي."""
    raw = (text_or_url or "").strip()
    if not raw:
        return {
            "model_name": "Lexical + Homoglyph Phishing ML Detector",
            "risk_score_pct": 0.0,
            "risk_level": "safe",
            "verdict_ar": "أدخل رابطاً أو نص رسالة لفحصه بالذكاء الاصطناعي المحلي.",
            "signals_ar": [],
            "extracted_host": "",
        }

    url_match = re.search(r"(https?://[^\s]+|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s]*)?)", raw)
    candidate = url_match.group(0) if url_match else raw
    parsed = urlparse(candidate if "://" in candidate else f"https://{candidate}")
    host = (parsed.hostname or "").lower()
    full_low = raw.lower()

    signals: list[str] = []
    score = -2.1  # الأساس لرابط سليم

    if "xn--" in host:
        score += 2.6
        signals.append("وجود ترميز Punycode (xn--) المحتمل لتزوير أحرف النطاق (IDN Homograph)")
    if _has_mixed_scripts(host):
        score += 2.8
        signals.append("خلط أحرف غير لاتينية مع لاتينية داخل اسم النطاق (خداع بصري Homoglyph)")
    if host and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        score += 2.3
        signals.append("استخدام عنوان IP مباشر بدلاً من نطاق رسمي موثق")
    if "@" in candidate:
        score += 2.1
        signals.append("وجود الرمز @ في الرابط لإخفاء الوجهة الحقيقية للمتصفح")

    sub_dots = host.count(".")
    if sub_dots >= 3:
        score += 1.25
        signals.append(f"تعدد النطاقات الفرعية بشكل مريب ({sub_dots} نقاط في النطاق)")

    # كشف تقليد علامة تجارية بأرقام بديلة مثل paypa1 أو g00gle
    de_leeted = host.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
    for brand in _LOOKALIKE_BRANDS:
        if (brand in host or brand in de_leeted) and not host.endswith(f"{brand}.com") and not host.endswith(f"{brand}.edu.eg"):
            score += 2.25
            signals.append(f"اشتباه انتحال علامة معروفة ({brand}) داخل نطاق غير رسمي ({host})")
            break

    if any(host.endswith(tld) for tld in _SUSPICIOUS_TLDS):
        score += 1.35
        signals.append("امتداد نطاق (.xyz/.top/.click...) شائع بكثرة في حملات التصيّد")
    if host in _SHORTENER_HOSTS:
        score += 1.45
        signals.append(f"استخدام رابط مختصر ({host}) يخفي الوجهة النهائية عن المستخدم")

    urg_hits = [tok for tok in _URGENCY_TOKENS if tok in full_low]
    if urg_hits:
        score += min(2.2, 0.85 * len(urg_hits))
        signals.append(f"مؤشرات هندسة اجتماعية واستعجال ({', '.join(urg_hits[:3])})")

    if host and _shannon_entropy(host.split(".")[0]) >= 3.6 and len(host.split(".")[0]) >= 10:
        score += 1.0
        signals.append("إنتروبيا عالية في اسم النطاق تشير إلى نطاق مولّد آلياً (DGA)")

    if parsed.scheme == "http" and "://" in candidate:
        score += 0.9
        signals.append("اتصال غير مشفر HTTP بدون TLS")

    risk_pct = round(_sigmoid(score) * 100.0, 1)
    if risk_pct >= 65.0:
        level = "danger"
        verdict = "🚨 احتمال تصيّد واحتيال مرتفع جداً — لا تدخل أي بيانات أو باسوورد هنا!"
    elif risk_pct >= 35.0:
        level = "warning"
        verdict = "⚠️ رابط أو رسالة مثيرة للشك — تحقّق من النطاق الرسمي أولاً"
    else:
        level = "safe"
        verdict = "✅ لم يرصد المصنّف المحلي مؤشرات تصيّد واضحة (استخدم Passkey دائماً للأمان الأقصى)"

    return {
        "model_name": "Lexical + Homoglyph Phishing ML Detector",
        "risk_score_pct": risk_pct,
        "risk_level": level,
        "verdict_ar": verdict,
        "signals_ar": signals,
        "extracted_host": host,
    }
