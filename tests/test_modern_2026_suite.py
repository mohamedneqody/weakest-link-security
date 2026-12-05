"""اختبارات ميزات 2026 الحديثة والوحدات المقتبسة: Passkeys/AiTM، نواة Lean 4.36.0، SARIF 2.1.0، والمستشار المانع للهلوسة."""

from __future__ import annotations

import json

from src.core.audit_exporter import export_executive_audit_html, export_sarif_report
from src.core.graph_model import AccountGraph, AccountNode
from src.core.lean_bridge import certify_plan_with_lean4, find_lean_verifier_binary
from src.core.optimizer_bnb import optimize_defense_plan
from src.core.presets import build_university_student_10_accounts
from src.core.sovereign_advisor import generate_sovereign_advice, verify_no_hallucinated_numbers
from src.core.target_shield import analyze_target_shield


def test_passkey_vs_totp_under_aitm_phishing_mode() -> None:
    nodes = [
        AccountNode("totp_acc", "حساب بتطبيق مصادقة", kind="digital", reused_or_weak_password=False, two_factor_mode="app_or_key"),
        AccountNode("pk_acc", "حساب بمفتاح مرور", kind="digital", reused_or_weak_password=False, two_factor_mode="passkey"),
    ]
    g = AccountGraph(nodes)
    # في الوضع القياسي كلاهما محصّن ضد الدخول المباشر
    assert g.evaluate_risk("standard").at_risk_count == 0
    # في وضع التصيّد الوسيط الحديث AiTM، وحده Passkey يظل محصّناً!
    aitm_risk = g.evaluate_risk("aitm_phishing")
    assert aitm_risk.at_risk_count == 1
    assert aitm_risk.exposed_entry_ids == ("totp_acc",)

    opt = optimize_defense_plan(g, budget_minutes=5, threat_mode="aitm_phishing")
    assert opt.after_metrics.at_risk_count == 0
    assert len(opt.selected_actions) == 1
    assert opt.selected_actions[0].action_type == "adopt_passkey"

    shield = analyze_target_shield(g, "totp_acc", threat_mode="aitm_phishing")
    assert shield.isolated_verified is True


def test_lean4_kernel_certification_and_seal() -> None:
    g = build_university_student_10_accounts()
    opt = optimize_defense_plan(g, budget_minutes=12, threat_mode="standard")
    cert = certify_plan_with_lean4(opt, threat_mode="standard")

    assert cert["sorry_count"] == 0
    assert cert["theorems_proven"] == 12
    assert len(cert["sha256"]) == 64
    if find_lean_verifier_binary() is not None:
        assert cert["lean4_available"] is True
        assert cert["lean4_verified"] is True
        assert str(cert["seal_id"]).startswith("LEAN4-PROOF-")


def test_sarif_2_1_0_and_executive_report_export() -> None:
    g = build_university_student_10_accounts()
    opt = optimize_defense_plan(g, budget_minutes=12, threat_mode="aitm_phishing")
    cert = certify_plan_with_lean4(opt, threat_mode="aitm_phishing")
    adv = generate_sovereign_advice(g, opt, threat_mode="aitm_phishing", try_local_ollama=False)

    sarif_raw = export_sarif_report(g, opt, cert, threat_mode="aitm_phishing")
    sarif = json.loads(sarif_raw)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1

    exec_html = export_executive_audit_html(g, opt, cert, str(adv["advice_ar"]), threat_mode="aitm_phishing")
    assert cert["seal_id"] in exec_html
    assert cert["sha256"] in exec_html


def test_numeric_hallucination_firewall() -> None:
    allowed = {0, 2, 10, 12}
    assert verify_no_hallucinated_numbers("انخفض الخطر من 10 حسابات إلى 2 خلال 12 دقيقة.", allowed) is True
    assert verify_no_hallucinated_numbers("انخفض الخطر بنسبة 99 بالمئة إلى 7 حسابات.", allowed) is False
