"""محرك الذكاء الاصطناعي الهجين المُدرّب (Trained Logistic Regression + Markov-PCFG + Phishing ML).

يقرأ الأوزان ومقاييس الاختبار الفعلية من `src/core/trained_ml_weights.json`
المُصدَّرة عبر `scripts/train_ml_models.py` (بنفس الميزات والوزن حرفياً في Python وJavaScript).
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse

_WEIGHTS_PATH = Path(__file__).resolve().parent / "trained_ml_weights.json"
_WEIGHTS_CACHE: dict[str, Any] | None = None

_COMMON_BIGRAMS = frozenset(
    {
        "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or",
        "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha",
        "as", "ou", "io", "le", "mo", "ma", "me", "sa", "ah", "yo", "12", "23",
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
_SHORTENER_HOSTS = frozenset({"bit.ly", "tinyurl.com", "cutt.ly", "t.co", "rb.gy"})
_SUSPICIOUS_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".click", ".zip")


def _load_trained_weights() -> dict[str, Any]:
    global _WEIGHTS_CACHE
    if _WEIGHTS_CACHE is None:
        _WEIGHTS_CACHE = json.loads(_WEIGHTS_PATH.read_text(encoding="utf-8"))
    return _WEIGHTS_CACHE


def _sigmoid(x: float) -> float:
    if x >= 20.0:
        return 1.0
    if x <= -20.0:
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
    """مصنّف انحدار لوجستي مُدرّب على ميزات انتقالات Markov وخصائص PCFG."""
    mdl = _load_trained_weights()["password_markov_model"]
    if not password:
        return {
            "model_name": "Trained Markov-PCFG Classifier (Zero-Latency)",
            "human_likeness_pct": 0.0,
            "verdict_ar": "أدخل كلمة سر ليعمل نموذج الذكاء الاصطناعي.",
            "signals_ar": [],
            "model_metrics": mdl["metrics"],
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
        1 for pat in (r"[a-z]", r"[A-Z]", r"\d", r"[^a-zA-Z0-9]") if re.search(pat, password)
    ) / 4.0
    ent_norm = min(1.0, _shannon_entropy(password) / 4.2)
    extra_len = max(0, n - 12) / 10.0

    feats = [
        bigram_ratio,
        1.0 if has_title_digits_tail else 0.0,
        1.0 if has_year else 0.0,
        1.0 if has_leet else 0.0,
        char_classes,
        ent_norm,
        extra_len,
    ]
    w = mdl["weights"]
    logit = float(mdl["bias"]) + sum(float(w[i]) * feats[i] for i in range(len(feats)))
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
        verdict = "نمط بشري واضح — النموذج المُدرّب يتنبأ بأغلب مقاطعه بسهولة"
    elif human_pct >= 38.0:
        verdict = "نمط متوسط التوقع — يحمل ملامح تركيب بشري جزئي"
    else:
        verdict = "توزيع غير بشري (عشوائي قوي) — يصعب تنبؤه بنماذج اللغة"

    return {
        "model_name": "Trained Markov-PCFG Classifier (Zero-Latency)",
        "human_likeness_pct": human_pct,
        "bigram_predictability_pct": round(bigram_ratio * 100.0, 1),
        "verdict_ar": verdict,
        "signals_ar": signals,
        "model_metrics": mdl["metrics"],
    }


def _has_mixed_scripts(host: str) -> bool:
    has_latin = bool(re.search(r"[A-Za-z]", host))
    has_non_ascii_alpha = any(ord(c) > 127 and c.isalpha() for c in host)
    return has_latin and has_non_ascii_alpha


def analyze_phishing_url_ml(text_or_url: str) -> dict[str, Any]:
    """يحلّل أي رابط أو نص رسالة تصيّد باستخدام أوزان الانحدار اللوجستي المُدرّب."""
    mdl = _load_trained_weights()["phishing_url_model"]
    raw = (text_or_url or "").strip()
    if not raw:
        return {
            "model_name": "Trained Phishing URL ML Classifier",
            "risk_score_pct": 0.0,
            "risk_level": "safe",
            "verdict_ar": "أدخل رابطاً أو نص رسالة لفحصه بالذكاء الاصطناعي المحلي.",
            "signals_ar": [],
            "extracted_host": "",
            "model_metrics": mdl["metrics"],
        }

    url_match = re.search(r"(https?://[^\s]+|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s]*)?)", raw)
    candidate = url_match.group(0) if url_match else raw
    parsed = urlparse(candidate if "://" in candidate else f"https://{candidate}")
    host = (parsed.hostname or "").lower()
    full_low = raw.lower()

    signals: list[str] = []
    has_puny = 1.0 if "xn--" in host else 0.0
    if has_puny:
        signals.append("وجود ترميز Punycode (xn--) المحتمل لتزوير أحرف النطاق (IDN Homograph)")

    has_homoglyph = 1.0 if _has_mixed_scripts(host) else 0.0
    if has_homoglyph:
        signals.append("خلط أحرف غير لاتينية مع لاتينية داخل اسم النطاق (خداع بصري Homoglyph)")

    has_ip = 1.0 if (host and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host)) else 0.0
    if has_ip:
        signals.append("استخدام عنوان IP مباشر بدلاً من نطاق رسمي موثق")

    has_at = 1.0 if "@" in candidate else 0.0
    if has_at:
        signals.append("وجود الرمز @ في الرابط لإخفاء الوجهة الحقيقية للمتصفح")

    sub_dots = host.count(".")
    many_sub = 1.0 if sub_dots >= 3 else 0.0
    if many_sub:
        signals.append(f"تعدد النطاقات الفرعية بشكل مريب ({sub_dots} نقاط في النطاق)")

    de_leeted = host.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
    brand_spoof = 0.0
    for brand in _LOOKALIKE_BRANDS:
        if (brand in host or brand in de_leeted) and not host.endswith(f"{brand}.com") and not host.endswith(f"{brand}.edu.eg"):
            brand_spoof = 1.0
            signals.append(f"اشتباه انتحال علامة معروفة ({brand}) داخل نطاق غير رسمي ({host})")
            break

    susp_tld = 1.0 if any(host.endswith(tld) for tld in _SUSPICIOUS_TLDS) else 0.0
    if susp_tld:
        signals.append("امتداد نطاق (.xyz/.top/.click...) شائع بكثرة في حملات التصيّد")

    is_shortener = 1.0 if host in _SHORTENER_HOSTS else 0.0
    if is_shortener:
        signals.append(f"استخدام رابط مختصر ({host}) يخفي الوجهة النهائية عن المستخدم")

    urg_hits = [tok for tok in _URGENCY_TOKENS if tok in full_low]
    urg_ratio = min(3, len(urg_hits)) / 3.0
    if urg_hits:
        signals.append(f"مؤشرات هندسة اجتماعية واستعجال ({', '.join(urg_hits[:3])})")

    first_lbl = host.split(".")[0] if host else ""
    dga_ent = 1.0 if (len(first_lbl) >= 10 and _shannon_entropy(first_lbl) >= 3.6) else 0.0
    if dga_ent:
        signals.append("إنتروبيا عالية في اسم النطاق تشير إلى نطاق مولّد آلياً (DGA)")

    is_http = 1.0 if (parsed.scheme == "http" and "://" in candidate) else 0.0
    if is_http:
        signals.append("اتصال غير مشفر HTTP بدون TLS")

    feats = [
        has_puny, has_homoglyph, has_ip, has_at, many_sub,
        brand_spoof, susp_tld, is_shortener, urg_ratio, dga_ent, is_http,
    ]
    w = mdl["weights"]
    logit = float(mdl["bias"]) + sum(float(w[i]) * feats[i] for i in range(len(feats)))
    risk_pct = round(_sigmoid(logit) * 100.0, 1)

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
        "model_name": "Trained Phishing URL ML Classifier",
        "risk_score_pct": risk_pct,
        "risk_level": level,
        "verdict_ar": verdict,
        "signals_ar": signals,
        "extracted_host": host,
        "model_metrics": mdl["metrics"],
    }
