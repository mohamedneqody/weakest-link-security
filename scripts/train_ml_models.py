"""تدريب وتقييم نموذجين للتعلم الآلي (Logistic Regression منتظم L2) بدون تبعيات خارجية.

النموذج 1: مصنّف أنماط كلمات المرور (Markov-PCFG Password Classifier)
النموذج 2: مصنّف روابط ورسائل التصيّد الاحتيالي (Lexical + Homoglyph + Arabic Phishing Detector)

يُصدر هذا السكربت الأوزان المدربة ومقاييس الدقة على مجموعة الاختبار المحجوزة (Accuracy / Precision / Recall / F1)
إلى `src/core/trained_ml_weights.json` و `src/ui/static/trained_ml_weights.json`
مع استخدام نفس الميزات حرفياً في Python و JavaScript لضمان تطابق 1:1.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import random
import re
from typing import Any
from urllib.parse import urlparse

COMMON_BIGRAMS = frozenset(
    {
        "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or",
        "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha",
        "as", "ou", "io", "le", "mo", "ma", "me", "sa", "ah", "yo", "12", "23",
        "34", "45", "56", "78", "89", "90", "20", "19", "00", "99", "qw", "we", "rt",
        "ty", "df", "fg", "gh", "jk", "zx", "cv", "vb",
    }
)

LOOKALIKE_BRANDS = (
    "paypal", "microsoft", "google", "facebook", "instagram", "apple", "icloud",
    "binance", "metamask", "bank", "cib", "nbe", "vodafone", "instapay", "fawry",
)
URGENCY_TOKENS = (
    "verify", "urgent", "suspended", "login", "signin", "update", "confirm", "unlock",
    "wallet", "password", "otp", "security-alert", "تأكيد", "موقوف", "تحقق", "عاجل",
    "تحديث", "جائزة", "انستاباي", "تحويل فوري", "إيقاف البطاقة", "كود التفعيل",
    "الرقم السري", "تحديث بياناتك", "منحة",
)
SHORTENER_HOSTS = frozenset({"bit.ly", "tinyurl.com", "cutt.ly", "t.co", "rb.gy"})
SUSPICIOUS_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".click", ".zip")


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


def extract_password_features(password: str) -> list[float]:
    low = password.lower()
    n = len(low)
    hits = 0
    if n >= 2:
        for i in range(n - 1):
            if low[i : i + 2] in COMMON_BIGRAMS:
                hits += 1
    bigram_ratio = hits / max(1, n - 1)
    has_title_digits_tail = 1.0 if re.match(r"^[A-Z][a-z]{2,}[0-9]{2,4}[!@#$%^&*]?$", password) else 0.0
    has_year = 1.0 if re.search(r"(19[6-9]\d|20[0-3]\d)", password) else 0.0
    has_leet = 1.0 if re.search(r"[a-zA-Z]+[@$!310][a-zA-Z]+", password) else 0.0
    char_classes = sum(
        1 for pat in (r"[a-z]", r"[A-Z]", r"\d", r"[^a-zA-Z0-9]") if re.search(pat, password)
    ) / 4.0
    ent_norm = min(1.0, _shannon_entropy(password) / 4.2)
    extra_len = max(0, n - 12) / 10.0
    return [bigram_ratio, has_title_digits_tail, has_year, has_leet, char_classes, ent_norm, extra_len]


def extract_url_features(text_or_url: str) -> tuple[list[float], str]:
    raw = (text_or_url or "").strip()
    url_match = re.search(r"(https?://[^\s]+|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s]*)?)", raw)
    candidate = url_match.group(0) if url_match else raw
    parsed = urlparse(candidate if "://" in candidate else f"https://{candidate}")
    host = (parsed.hostname or "").lower()
    full_low = raw.lower()

    has_puny = 1.0 if "xn--" in host else 0.0
    has_latin = bool(re.search(r"[A-Za-z]", host))
    has_non_ascii = any(ord(c) > 127 and c.isalpha() for c in host)
    has_homoglyph = 1.0 if (has_latin and has_non_ascii) else 0.0
    has_ip = 1.0 if (host and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host)) else 0.0
    has_at = 1.0 if "@" in candidate else 0.0
    many_sub = 1.0 if host.count(".") >= 3 else 0.0

    de_leeted = host.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
    brand_spoof = 0.0
    for brand in LOOKALIKE_BRANDS:
        if (brand in host or brand in de_leeted) and not host.endswith(f"{brand}.com") and not host.endswith(f"{brand}.edu.eg"):
            brand_spoof = 1.0
            break

    susp_tld = 1.0 if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0.0
    is_shortener = 1.0 if host in SHORTENER_HOSTS else 0.0
    urg_count = min(3, sum(1 for tok in URGENCY_TOKENS if tok in full_low)) / 3.0
    first_lbl = host.split(".")[0] if host else ""
    dga_ent = 1.0 if (len(first_lbl) >= 10 and _shannon_entropy(first_lbl) >= 3.6) else 0.0
    is_http = 1.0 if (parsed.scheme == "http" and "://" in candidate) else 0.0

    feats = [
        has_puny, has_homoglyph, has_ip, has_at, many_sub,
        brand_spoof, susp_tld, is_shortener, urg_count, dga_ent, is_http,
    ]
    return feats, host


def _train_logistic_regression(
    samples: list[tuple[list[float], int]],
    lr: float = 0.45,
    l2: float = 0.015,
    epochs: int = 900,
    seed: int = 2026,
) -> dict[str, Any]:
    rng = random.Random(seed)
    pos = [s for s in samples if s[1] == 1]
    neg = [s for s in samples if s[1] == 0]
    rng.shuffle(pos)
    rng.shuffle(neg)

    p_split = max(1, int(len(pos) * 0.8))
    n_split = max(1, int(len(neg) * 0.8))
    train_set = pos[:p_split] + neg[:n_split]
    test_set = pos[p_split:] + neg[n_split:]
    rng.shuffle(train_set)

    d = len(samples[0][0])
    w = [0.0] * d
    b = 0.0
    m = len(train_set)

    for _ in range(epochs):
        gw = [0.0] * d
        gb = 0.0
        for x, y in train_set:
            z = b + sum(w[i] * x[i] for i in range(d))
            p = _sigmoid(z)
            err = p - y
            gb += err
            for i in range(d):
                gw[i] += err * x[i]
        b -= lr * (gb / m)
        for i in range(d):
            w[i] -= lr * ((gw[i] / m) + l2 * w[i])

    tp = fp = tn = fn = 0
    for x, y in test_set:
        pred = 1 if _sigmoid(b + sum(w[i] * x[i] for i in range(d))) >= 0.5 else 0
        if pred == 1 and y == 1:
            tp += 1
        elif pred == 1 and y == 0:
            fp += 1
        elif pred == 0 and y == 0:
            tn += 1
        else:
            fn += 1

    acc = (tp + tn) / max(1, len(test_set))
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = (2 * prec * rec) / max(1e-9, prec + rec)

    return {
        "bias": round(b, 4),
        "weights": [round(val, 4) for val in w],
        "metrics": {
            "train_samples": len(train_set),
            "test_samples": len(test_set),
            "accuracy_pct": round(acc * 100.0, 1),
            "precision_pct": round(prec * 100.0, 1),
            "recall_pct": round(rec * 100.0, 1),
            "f1_pct": round(f1 * 100.0, 1),
        },
    }


def _build_password_dataset(seed: int = 42) -> list[tuple[list[float], int]]:
    rng = random.Random(seed)
    names = [
        "Ahmed", "Mohamed", "Sara", "Youssef", "Mona", "Nour", "Omar", "Portsaid",
        "Khaled", "Heba", "Ali", "Tarek", "Karim", "Salma", "Ziad", "Hassan", "Mariam", "Cairo",
    ]
    years = ["1995", "1998", "1999", "2000", "2001", "2002", "2003", "2004", "2005", "2006", "2023", "2024", "2025", "2026", "1234", "123", "007"]
    leets = ["P@ssword", "M0hamed", "S3cur3", "P0rtsaid", "Adm1n", "W3lcome", "B@nking", "L0gin", "Dr@gon", "F00tball", "M@ster"]
    kb_walks = ["qwerty12345", "asdfgh123", "zxcvbn2025", "password123!", "iloveyou99", "qazwsx123", "1234567890a", "admin2026@", "letmein2024", "welcome123!"]
    rows: list[tuple[list[float], int]] = []

    # 600 عينة بشرية متوقعة متنوعة (label = 1)
    for i in range(600):
        roll = i % 5
        if roll == 0:
            pw = f"{rng.choice(names)}{rng.choice(years)}{rng.choice(['!', '@', '#', '$', ''])}"
        elif roll == 1:
            pw = f"{rng.choice(names).lower()}{rng.choice(['_', '.', ''])}{rng.choice(years)}"
        elif roll == 2:
            pw = f"{rng.choice(leets)}{rng.choice(years[:4] + ['!', '@', '#'])}"
        elif roll == 3:
            pw = f"{rng.choice(names).lower()}{rng.choice(names).lower()[:4]}{rng.randint(10, 99)}"
        else:
            pw = rng.choice(kb_walks)
        rows.append((extract_password_features(pw), 1))

    # 600 عينة قوية غير بشرية تشفيرياً (label = 0)
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+?"
    dice_words = ["nebula", "quartz", "cipher", "lantern", "falcon", "summit", "canyon", "cobalt", "velvet", "matrix", "vertex", "beacon"]
    for i in range(600):
        if i % 4 == 0:
            # عبارات مرور عشوائية طويلة عالية الإنتروبيا مع أرقام ورموز
            w_pick = [rng.choice(dice_words) for _ in range(4)]
            pw = "-".join(w_pick) + f"#{rng.randint(10, 99)}!"
        else:
            ln = rng.randint(14, 24)
            pw = "".join(rng.choice(alphabet) for _ in range(ln))
        rows.append((extract_password_features(pw), 0))
    return rows


def _build_url_dataset(seed: int = 99) -> list[tuple[list[float], int]]:
    rng = random.Random(seed)
    brands = ["paypal", "microsoft", "google", "facebook", "instapay", "cib", "nbe", "apple", "vodafone", "binance", "metamask", "fawry", "icloud", "bank"]
    tlds = [".xyz", ".top", ".click", ".icu", ".tk", ".ml", ".ga", ".zip", ".buzz"]
    shorteners = ["bit.ly", "tinyurl.com", "cutt.ly", "t.co", "rb.gy"]
    urg_en = ["verify", "urgent", "suspended", "otp", "login", "signin", "confirm", "unlock", "security-alert"]
    urg_ar = [
        "عاجل تأكيد الحساب الموقوف",
        "تحويل فوري على انستاباي تحديث بياناتك",
        "إيقاف البطاقة أدخل كود التفعيل والرقم السري",
        "جائزة منحة مالية تحديث عبر الرابط",
    ]
    dga_consonants = "bcdfghjklmnpqrstvwxz0123456789"

    rows: list[tuple[list[float], int]] = []
    # 600 رابط/رسالة تصيّد احتيالية متنوعة (label = 1)
    for i in range(600):
        b = rng.choice(brands)
        leet_b = b.replace("a", "4").replace("o", "0").replace("l", "1").replace("e", "3").replace("s", "5")
        kind = i % 9
        if kind == 0:
            txt = f"https://{leet_b}-security-{rng.choice(urg_en)}{rng.choice(tlds)}/login?{rng.choice(urg_en)}=1"
        elif kind == 1:
            txt = f"https://xn--{b[:4]}-{rng.randint(1, 9)}ua{rng.choice(tlds)}/{rng.choice(urg_en)}-account"
        elif kind == 2:
            txt = f"{rng.choice(urg_ar)} عبر https://{rng.choice(shorteners)}/{rng.choice(urg_en)}-{b}-{i}"
        elif kind == 3:
            txt = f"http://{rng.randint(45, 210)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}/{b}/{rng.choice(urg_en)}"
        elif kind == 4:
            txt = f"https://{leet_b}-support-desk{rng.choice(['.net', '.org', rng.choice(tlds)])}/account-review?{rng.choice(urg_en)}=true"
        elif kind == 5:
            homo = b.replace("a", "\u0430", 1).replace("o", "\u043e", 1)
            if homo == b:
                homo = b + "\u0430"
            txt = f"https://{homo}-auth.com/login?{rng.choice(urg_en)}=1"
        elif kind == 6:
            txt = f"https://portal.{b}.security.account.{rng.choice(urg_en)}{rng.choice(tlds)}/user@{b}.com"
        elif kind == 7:
            dga = "".join(rng.choice(dga_consonants) for _ in range(14))
            txt = f"http://{dga}{rng.choice(tlds)}/{rng.choice(urg_en)}"
        else:
            txt = f"{rng.choice(urg_ar)} http://{b}-eg-alert{rng.choice(tlds)}/auth@{b}.com"
        rows.append((extract_url_features(txt)[0], 1))

    # 600 رابط موثوق ومتنوّع بنطاقات فرعية حقيقية ومقالات وأنظمة بنكية وتعليمية (label = 0)
    safe_domains = [
        "https://student.psu.edu.eg/portal",
        "https://eng.psu.edu.eg/departments",
        "https://psu.edu.eg/en/news/2026",
        "https://github.com/mohamedneqody/weakest-link-security",
        "https://docs.github.com/en/get-started/quickstart",
        "https://www.google.com/search?q=lean4",
        "https://mail.google.com/mail/u/0/",
        "https://scholar.google.com/scholar?q=post+quantum+cryptography",
        "https://www.microsoft.com/en-us/security",
        "https://learn.microsoft.com/en-us/windows/security/",
        "https://developer.mozilla.org/en-US/docs/Web/API/Web_Authentication_API",
        "https://www.cloudflare.com/learning/ssl/what-is-post-quantum-cryptography/",
        "https://blog.cloudflare.com/pq-2024/",
        "https://nbe.com.eg/main",
        "https://www.cibeg.com/en/personal",
        "https://online.cibeg.com/retail/landing",
        "https://instapay.eg/faq",
        "https://haveibeenpwned.com/API/v3",
        "https://huggingface.co/docs/transformers.js",
        "https://digital.gov.eg/categories",
        "https://en.wikipedia.org/wiki/Shamir%27s_secret_sharing",
        "https://leanprover-community.github.io/",
        "https://paypal.com/myaccount/summary",
        "https://accounts.google.com/ServiceLogin",
        "https://apple.com/icloud/",
    ]
    for i in range(600):
        base = safe_domains[i % len(safe_domains)]
        sep = "&" if "?" in base else "?"
        txt = f"{base}{sep}page={i % 25}&lang=ar" if i >= len(safe_domains) else base
        rows.append((extract_url_features(txt)[0], 0))
    return rows


def main() -> None:
    pw_model = _train_logistic_regression(_build_password_dataset(), lr=0.65, l2=0.008, epochs=1300, seed=2026)
    url_model = _train_logistic_regression(_build_url_dataset(), lr=0.7, l2=0.006, epochs=1300, seed=2026)

    artifact = {
        "schema_version": 3,
        "trainer": "L2-Regularized Batch Gradient Descent Logistic Regression (Deterministic, 2400 samples)",
        "password_markov_model": {
            "feature_names": [
                "bigram_ratio", "has_title_digits_tail", "has_year", "has_leet",
                "char_classes_norm", "entropy_norm", "extra_len_norm",
            ],
            **pw_model,
        },
        "phishing_url_model": {
            "feature_names": [
                "has_punycode", "has_homoglyph", "has_ip_host", "has_at_trap", "many_subdomains",
                "brand_spoof", "suspicious_tld", "is_shortener", "urgency_ratio", "dga_entropy", "is_http",
            ],
            **url_model,
        },
    }

    root = Path(__file__).resolve().parent.parent
    out_py = root / "src" / "core" / "trained_ml_weights.json"
    out_js = root / "src" / "ui" / "static" / "trained_ml_weights.json"
    raw = json.dumps(artifact, ensure_ascii=False, indent=2)
    out_py.write_text(raw, encoding="utf-8")
    out_js.write_text(raw, encoding="utf-8")
    print("Password ML metrics:", pw_model["metrics"])
    print("Phishing URL ML metrics:", url_model["metrics"])
    print(f"Exported weights ({len(raw)} bytes) to {out_py} and {out_js}")


if __name__ == "__main__":
    main()
