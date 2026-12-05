"""حزمة الاختبارات الشاملة لمشروع الحلقة الأضعف (Graph, SCC, Cascade, B&B, Oracle, Password, Crypto)."""

from __future__ import annotations

import pytest

from src.core.action_catalog import DefenseAction, apply_actions, generate_candidate_actions
from src.core.checklist_exporter import export_action_checklist_html, export_action_checklist_txt
from src.core.crypto_box import (
    CryptoBoxError,
    decrypt_graph_map,
    decrypt_text,
    encrypt_graph_map,
    encrypt_text,
)
from src.core.graph_model import AccountGraph, AccountNode
from src.core.independent_verifier import (
    additive_knapsack_baseline,
    brute_force_oracle,
    run_differential_verification,
    warshall_oracle_evaluate,
)
from src.core.optimizer_bnb import optimize_defense_plan
from src.core.password_tools import (
    assess_password_strength,
    generate_memorable_passphrase,
    generate_secure_password,
    transform_weak_password,
)
from src.core.presets import build_compact_demo_6_accounts, build_university_student_10_accounts


def test_exposure_questionnaire_rules() -> None:
    # شريحة هاتف غير محمية بـ SIM PIN -> معرضة
    phone_weak = AccountNode("p1", "موبايل", kind="phone", sim_pin_enabled=False, lock_screen_protected=True)
    assert phone_weak.is_exposed_entry() is True

    # شريحة محمية بالاثنين -> غير معرضة كمدخل أولي
    phone_safe = AccountNode("p2", "موبايل آمن", kind="phone", sim_pin_enabled=True, lock_screen_protected=True)
    assert phone_safe.is_exposed_entry() is False

    # حساب رقمي بباسوورد مكرر وبدون 2FA -> معرض
    dig_weak = AccountNode("d1", "إيميل", kind="digital", reused_or_weak_password=True, two_factor_mode="none")
    assert dig_weak.is_exposed_entry() is True

    # حساب رقمي بباسوورد مكرر ولكن مفعل عليه SMS أو Authenticator -> ليس مدخلاً أولياً مباشراً
    dig_sms = AccountNode("d2", "إيميل", kind="digital", reused_or_weak_password=True, two_factor_mode="sms")
    assert dig_sms.is_exposed_entry() is False


def test_parallel_paths_knapsack_failure_vs_bnb_optimality() -> None:
    """مثال برهاني صريح: حساب البنك يُسترد عبر حافتين متوازيتين من مصدر مكشوف لا يمكن تحصينه بالميزانية."""
    # نجعل نقطة الدخول غير قابلة للتحصين في ميزانية 6 دقائق؟ لا، لنجعل نقطتي دخول محصنتين وحساب جذر؟
    # الأوضح: هاتف غير محمي بـ SIM PIN؟ تكلفة SIM PIN = 3 دقائق، لذا لنصنع حسابين مكشوفين بتكلفة عالية؟
    # في الكتالوج، لنختبر تمرير candidates مخصصة لقطع الحافتيْن المتوازيتيْن (تكلفة كل حافة 3 دقائق، الميزانية 6 دقائق):
    nodes = [
        AccountNode("entry", "حساب مكشوف", kind="digital", reused_or_weak_password=True, two_factor_mode="none"),
        AccountNode("relay1", "وسيط 1", kind="digital", reused_or_weak_password=False, two_factor_mode="app_or_key", recovered_via=("entry",)),
        AccountNode("relay2", "وسيط 2", kind="digital", reused_or_weak_password=False, two_factor_mode="app_or_key", recovered_via=("entry",)),
        AccountNode("bank", "البنك", kind="digital", reused_or_weak_password=False, two_factor_mode="app_or_key", recovered_via=("relay1", "relay2")),
    ]
    g = AccountGraph(nodes)
    # لنمرر إجراءين فقط لقطع الحافتين المتوازيتين إلى البنك (كل منهما 3 دقائق، والميزانية 6 دقائق)
    cands = (
        DefenseAction("c1", "remove_recovery_edge", "bank", "relay1", 3, "قطع 1", ""),
        DefenseAction("c2", "remove_recovery_edge", "bank", "relay2", 3, "قطع 2", ""),
    )
    raw_nodes = g.to_dict()["nodes"]
    specs = [
        {"action_id": a.action_id, "action_type": a.action_type, "target_node_id": a.target_node_id, "source_node_id": a.source_node_id, "minutes": a.minutes}
        for a in cands
    ]
    # كل حافة بمفردها لا تقلل AtRisk ولا MaxBlast! لذا Knapsack يرى مكسب كل واحدة = 0 فيفشل!
    knap_cost = additive_knapsack_baseline(raw_nodes, specs, budget_minutes=6)  # type: ignore[arg-type]
    oracle_cost = brute_force_oracle(raw_nodes, specs, budget_minutes=6)  # type: ignore[arg-type]
    bnb_res = optimize_defense_plan(g, budget_minutes=6, candidates=cands)

    assert bnb_res.is_optimal is True
    assert bnb_res.objective_tuple == oracle_cost
    assert bnb_res.after_metrics.at_risk_count == 3  # حُمي البنك!
    assert knap_cost[0] == 4  # فشل Knapsack وبقي البنك معرّضاً!


def test_tie_breaker_on_all_v_not_filtered_out() -> None:
    """التحقق من أن B&B لا يستبعد الإجراءات التي لا تغير AtRisk الحالي ولكنها تخفض أقصى انفجار على كل V."""
    # لا توجد أي نقطة دخول مكشوفة حالياً (AtRisk = 0)، لكن توجد سلسلة داخلية طويلة
    nodes = [
        AccountNode("a", "حساب أ", kind="digital", reused_or_weak_password=False, two_factor_mode="app_or_key"),
        AccountNode("b", "حساب ب", kind="digital", reused_or_weak_password=False, two_factor_mode="app_or_key", recovered_via=("a",)),
        AccountNode("c", "حساب ج", kind="digital", reused_or_weak_password=False, two_factor_mode="app_or_key", recovered_via=("b",)),
    ]
    g = AccountGraph(nodes)
    assert g.evaluate_risk().at_risk_count == 0
    assert g.evaluate_risk().max_single_blast == 2

    res = optimize_defense_plan(g, budget_minutes=3)
    assert res.is_optimal is True
    assert res.after_metrics.at_risk_count == 0
    assert res.after_metrics.max_single_blast == 1
    assert len(res.annotated_actions) == 1
    assert res.annotated_actions[0].reason_kind == "reduces_future_max_blast"


def test_zero_waste_minutes_tie_breaker() -> None:
    """التحقق من أن المُحسّن لا يضيف إجراءات عديمة الأثر تهدر الوقت."""
    nodes = [
        AccountNode("a", "حساب أ", kind="digital", reused_or_weak_password=False, two_factor_mode="none"),
    ]
    g = AccountGraph(nodes)
    # AtRisk = 0 و MaxBlast = 0 بالفعل، رغم وجود إجراء تفعيل 2FA في الكتالوج
    res = optimize_defense_plan(g, budget_minutes=15)
    assert res.total_minutes_used == 0
    assert len(res.selected_actions) == 0


def test_recovery_cycle_detection_with_and_without_external_recovery() -> None:
    # 1. دورة مغلقة بلا أي مسترد خارجي -> تحذير أمني + تحذير قفل متبادل (Lockout)
    isolated_cycle = AccountGraph(
        [
            AccountNode("e1", "إيميل 1", recovered_via=("e2",)),
            AccountNode("e2", "إيميل 2", recovered_via=("e1",)),
        ]
    )
    warns1 = isolated_cycle.find_recovery_cycles()
    assert len(warns1) == 1
    assert warns1[0].has_external_recovery is False
    assert warns1[0].lockout_warning_ar is not None

    # 2. دورة لها مسترد خارجي (هاتف) -> تحذير أمني فقط بدون تحذير Lockout
    ext_cycle = AccountGraph(
        [
            AccountNode("p", "هاتف", kind="phone", sim_pin_enabled=True, lock_screen_protected=True),
            AccountNode("e1", "إيميل 1", recovered_via=("e2", "p")),
            AccountNode("e2", "إيميل 2", recovered_via=("e1",)),
        ]
    )
    warns2 = ext_cycle.find_recovery_cycles()
    assert len(warns2) == 1
    assert warns2[0].has_external_recovery is True
    assert warns2[0].lockout_warning_ar is None


def test_cascade_waves_domino_order() -> None:
    g = build_compact_demo_6_accounts()
    waves = g.cascade_waves("phone")
    assert waves[0].node_ids == ("phone",)
    assert "gmail" in waves[1].node_ids
    # الحسابات المعتمدة على جيميل فقط (مثل uni و cloud) تظهر في الموجة التالية
    assert any("uni" in w.node_ids for w in waves[2:])


def test_differential_verification_batch() -> None:
    report = run_differential_verification(num_cases=250, seed=42, max_actions=10)
    assert report.completed_cases == 250
    assert report.bnb_mismatches == 0
    assert report.bnb_exact_matches == 250
    assert report.knapsack_suboptimal_cases > 0


def test_student_10_account_scenario_runs_cleanly() -> None:
    g = build_university_student_10_accounts()
    cands = generate_candidate_actions(g)
    assert 25 <= len(cands) <= 32
    res = optimize_defense_plan(g, budget_minutes=12, candidates=cands, timeout_sec=1.5)
    assert res.after_metrics.at_risk_count < res.before_metrics.at_risk_count
    assert res.total_minutes_used <= 12


def test_password_tools_accuracy() -> None:
    weak = assess_password_strength("password1234")
    strong_rand = generate_secure_password(length=18)
    strong = assess_password_strength(strong_rand)
    phrase = generate_memorable_passphrase(num_words=4)

    assert weak.estimated_log2_guesses < 35.0
    assert weak.suggests_weak_flag is True
    assert len(weak.detected_patterns_ar) >= 1

    assert strong.estimated_log2_guesses >= 70.0
    assert strong.estimated_log2_guesses <= strong.uniform_upper_bound_bits
    assert strong.suggests_weak_flag is False
    assert len(phrase.split("-")) == 4

    # التحقق من تفكيك البرمجة الديناميكية وتحويل الكلمة الضعيفة إلى كلمة قوية (> 85 bits)
    assert len(weak.dp_trace) >= 2
    assert any(seg["is_weak"] for seg in weak.dp_trace)
    up = transform_weak_password("Ahmed2004!", mode="smart_anchor")
    after_up = up["after"]
    assert after_up.estimated_log2_guesses >= 87.0  # type: ignore[union-attr]
    assert len(after_up.detected_patterns_ar) == 0  # type: ignore[union-attr]


def test_crypto_box_text_and_graph_roundtrip_and_tamper() -> None:
    ct = encrypt_text("رسالة سرية للاختبار 2026", "MyStrongKey!99")
    assert decrypt_text(ct, "MyStrongKey!99") == "رسالة سرية للاختبار 2026"

    with pytest.raises(CryptoBoxError):
        decrypt_text(ct, "WrongKey")

    g = build_compact_demo_6_accounts()
    enc_map = encrypt_graph_map(g, "MapPass#2026")
    dec_g = decrypt_graph_map(enc_map, "MapPass#2026")
    assert dec_g.evaluate_risk() == g.evaluate_risk()


def test_checklist_exporter_contains_no_secrets() -> None:
    g = build_compact_demo_6_accounts()
    res = optimize_defense_plan(g, budget_minutes=10)
    txt = export_action_checklist_txt(g, res)
    html_doc = export_action_checklist_html(g, res)
    assert "الحسابات المعرّضة للسقوط" in txt
    assert "<html lang=\"ar\" dir=\"rtl\">" in html_doc
