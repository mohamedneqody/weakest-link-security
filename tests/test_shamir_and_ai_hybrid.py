"""اختبارات طبقة تجزئة شامير GF(256) ونموذج الذكاء الاصطناعي الهجين وبرهان Lean 4."""

from __future__ import annotations

import pytest

from src.core.ai_hybrid_detector import analyze_phishing_url_ml, score_password_markov_ml
from src.core.lean_bridge import certify_shamir_threshold_with_lean4, find_lean_verifier_binary
from src.core.shamir_sss import ShamirError, recover_secret_shamir, split_secret_shamir


def test_shamir_gf256_split_and_quorum_recovery() -> None:
    secret = "سر-طوارئ-الحلقة-الأضعف-PortSaid2026!"
    split_res = split_secret_shamir(secret, threshold_k=3, total_n=5)
    assert split_res["k"] == 3
    assert split_res["n"] == 5
    shares = [s["token"] for s in split_res["shares"]]
    assert len(shares) == 5

    # استعادة بأي 3 حصص غير متجاورة (1 و 3 و 5)
    rec = recover_secret_shamir([shares[0], shares[2], shares[4]])
    assert rec["secret"] == secret
    assert rec["used_shares"] == 3

    # فشل الاستعادة بأقل من النصاب (2 من 3)
    with pytest.raises(ShamirError):
        recover_secret_shamir([shares[0], shares[4]])


def test_shamir_tamper_detection_and_lean4_threshold() -> None:
    split_res = split_secret_shamir("TestKey#2026", threshold_k=2, total_n=3)
    s1 = split_res["shares"][0]["token"]
    s2 = split_res["shares"][1]["token"]

    # تخريب حرف واحد داخل الحصة الثانية
    bad_char = "A" if s2[-1] != "A" else "B"
    tampered_s2 = s2[:-1] + bad_char
    with pytest.raises(ShamirError):
        recover_secret_shamir([s1, tampered_s2])

    ok_cert = certify_shamir_threshold_with_lean4(2, 3, 2)
    fail_cert = certify_shamir_threshold_with_lean4(2, 3, 1)
    assert ok_cert["theorems_proven"] == 12
    assert ok_cert["sorry_count"] == 0
    assert ok_cert["lean4_verified"] is True
    assert fail_cert["lean4_verified"] is False
    if find_lean_verifier_binary() is not None:
        assert ok_cert["lean4_available"] is True
        assert fail_cert["lean4_available"] is True


def test_ai_hybrid_markov_and_phishing_url_scorers() -> None:
    weak_ai = score_password_markov_ml("Ahmed2004!")
    strong_ai = score_password_markov_ml("X#9v!Kp2m$Zq8@R4wN")
    assert weak_ai["human_likeness_pct"] > strong_ai["human_likeness_pct"]
    assert weak_ai["human_likeness_pct"] >= 55.0
    assert strong_ai["human_likeness_pct"] <= 40.0

    phish = analyze_phishing_url_ml("https://paypa1-security-verify.xyz/login?urgent=otp")
    puny = analyze_phishing_url_ml("https://xn--gogle-1ua.click/confirm-account")
    safe = analyze_phishing_url_ml("https://student.psu.edu.eg/portal")
    assert phish["risk_level"] == "danger"
    assert puny["risk_level"] in ("warning", "danger")
    assert safe["risk_level"] == "safe"
