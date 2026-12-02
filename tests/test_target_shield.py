"""اختبارات محرك «عقل المهاجم وعزل الحساب السيادي» (Red-Team Kill-Chain & Edmonds-Karp Min-Cut)."""

from __future__ import annotations

from src.core.graph_model import AccountGraph, AccountNode
from src.core.presets import build_compact_demo_6_accounts, build_university_student_10_accounts
from src.core.target_shield import analyze_target_shield


def test_student_wallet_backdoor_and_root_chokepoint_min_cut() -> None:
    """المحفظة البنكية محمية ضد الدخول المباشر لكنها تُخترق التفافياً، والقطع الأدنى يحصّن جذر الهاتف بـ 3 دقائق بدل قطع حافتين بـ 6 دقائق."""
    g = build_university_student_10_accounts()
    shield = analyze_target_shield(g, "wallet_bank")

    assert shield.is_compromisable is True
    assert shield.is_directly_exposed is False
    assert shield.shortest_backdoor_path == ("phone_sim", "wallet_bank")
    assert "phone_sim" in shield.chokepoint_ids
    # قطع الحافتين (phone->wallet و gmail->wallet) يكلف 6 دقائق، بينما تحصين phone_sim يكلف 3 دقائق فقط!
    assert shield.min_cut_minutes == 3
    assert len(shield.min_cut_actions) == 1
    assert shield.min_cut_actions[0].action_id == "sim_pin:phone_sim"
    assert shield.isolated_verified is True


def test_every_account_in_presets_is_100_percent_isolated_by_min_cut() -> None:
    for g in (build_university_student_10_accounts(), build_compact_demo_6_accounts()):
        for node in g.nodes:
            shield = analyze_target_shield(g, node.node_id)
            assert shield.isolated_verified is True


def test_multi_entry_direct_and_indirect_min_cut() -> None:
    """حساب مستهدف مكشوف بنفسه وله أيضاً مساران من مدخلين مختلفين -> Min-Cut يعزل الثلاثة جميعاً."""
    nodes = [
        AccountNode("p1", "هاتف", kind="phone", sim_pin_enabled=False, lock_screen_protected=False),
        AccountNode("e1", "بريد مكشوف", kind="digital", reused_or_weak_password=True, two_factor_mode="none"),
        AccountNode(
            "crown",
            "حساب مستهدف",
            kind="digital",
            reused_or_weak_password=True,
            two_factor_mode="none",
            recovered_via=("p1", "e1"),
        ),
    ]
    g = AccountGraph(nodes)
    shield = analyze_target_shield(g, "crown")
    assert shield.is_directly_exposed is True
    assert shield.isolated_verified is True
    # عزل الحساب يتطلب تحصينه شخصياً (4 د) + قطع/تحصين مساري p1 (3 د) و e1 (قطع الحافة 3 د أرخص من تحصين e1 بـ 4 د!) = 10 دقائق
    assert shield.min_cut_minutes == 10
