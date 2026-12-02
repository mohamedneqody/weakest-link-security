"""المُتحقق المرجعي المستقل (Warshall Brute-Force Oracle) ومقارنة قصور 0-1 Knapsack الجمعي.

ملاحظة هندسية حرجة:
- منطق حساب الوصول وتطبيق الإجراءات هنا مكتوب بالكامل بشكل مستقل تماماً (بمصفوفات بوليانية وخوارزمية Warshall)
  دون مشاركة دوال التقييم أو التطبيق مع `graph_model.py` أو `optimizer_bnb.py`، لكشف أي خطأ محتمل في النواة.
"""

from __future__ import annotations

from dataclasses import dataclass
import random
import time
from typing import Callable

from src.core.action_catalog import DefenseAction, generate_candidate_actions
from src.core.graph_model import AccountGraph, AccountNode
from src.core.optimizer_bnb import ObjectiveTuple, optimize_defense_plan


def warshall_oracle_evaluate(
    raw_nodes: list[dict[str, object]],
    chosen_specs: list[dict[str, object]],
) -> ObjectiveTuple:
    """حساب مرجعي مستقل تماماً للثلاثية المعجمية باستخدام مصفوفة Warshall O(n^3)."""
    n = len(raw_nodes)
    id_to_i = {str(nd["node_id"]): i for i, nd in enumerate(raw_nodes)}
    phone_indices = {i for i, nd in enumerate(raw_nodes) if nd["kind"] == "phone"}

    # نسخ الحالة الأولية بشكل صريح
    pw_weak = [bool(nd["reused_or_weak_password"]) for nd in raw_nodes]
    tfa = [str(nd["two_factor_mode"]) for nd in raw_nodes]
    sim_pin = [bool(nd["sim_pin_enabled"]) for nd in raw_nodes]
    lock_ok = [bool(nd["lock_screen_protected"]) for nd in raw_nodes]
    was_sms = [t == "sms" for t in tfa]

    # مصفوفة مجاورة بوليانية مستقلة adj[src][dst]
    adj = [[False] * n for _ in range(n)]
    for dst_i, nd in enumerate(raw_nodes):
        for src_id in nd["recovered_via"]:  # type: ignore[union-attr]
            s_id = str(src_id)
            if s_id in id_to_i and id_to_i[s_id] != dst_i:
                adj[id_to_i[s_id]][dst_i] = True

    total_minutes = 0
    for spec in chosen_specs:
        total_minutes += int(spec["minutes"])  # type: ignore[arg-type]
        atype = str(spec["action_type"])
        t_i = id_to_i[str(spec["target_node_id"])]
        if atype == "set_sim_pin":
            sim_pin[t_i] = True
            lock_ok[t_i] = True
        elif atype == "fix_password":
            pw_weak[t_i] = False
        elif atype == "enable_app_2fa":
            tfa[t_i] = "app_or_key"
            if was_sms[t_i]:
                for p_i in phone_indices:
                    adj[p_i][t_i] = False
        elif atype == "remove_recovery_edge":
            s_i = id_to_i[str(spec["source_node_id"])]
            adj[s_i][t_i] = False

    # مصفوفة الإغلاق المتعدي المستقلة بخوارزمية Floyd-Warshall
    reach = [[adj[i][j] or (i == j) for j in range(n)] for i in range(n)]
    for k in range(n):
        for i in range(n):
            if reach[i][k]:
                for j in range(n):
                    if reach[k][j]:
                        reach[i][j] = True

    exposed = [False] * n
    for i, nd in enumerate(raw_nodes):
        if nd["kind"] == "phone":
            exposed[i] = not (sim_pin[i] and lock_ok[i])
        else:
            exposed[i] = pw_weak[i] and (tfa[i] == "none")

    at_risk_set: set[int] = set()
    max_blast = 0
    for u in range(n):
        blast_u = sum(1 for v in range(n) if v != u and reach[u][v])
        if blast_u > max_blast:
            max_blast = blast_u
        if exposed[u]:
            for v in range(n):
                if reach[u][v]:
                    at_risk_set.add(v)

    return (len(at_risk_set), max_blast, total_minutes)


def brute_force_oracle(
    raw_nodes: list[dict[str, object]],
    action_specs: list[dict[str, object]],
    budget_minutes: int,
) -> ObjectiveTuple:
    """حصر شامل مرجعي يجرب كل مجموعة جزئية صالحة (2^m) ويعيد أفضل ثلاثية معجمية."""
    m = len(action_specs)
    best = warshall_oracle_evaluate(raw_nodes, [])
    costs = [int(a["minutes"]) for a in action_specs]  # type: ignore[arg-type]

    for mask in range(1, 1 << m):
        spent = 0
        valid = True
        for bit in range(m):
            if mask & (1 << bit):
                spent += costs[bit]
                if spent > budget_minutes:
                    valid = False
                    break
        if not valid:
            continue
        subset = [action_specs[bit] for bit in range(m) if mask & (1 << bit)]
        cand = warshall_oracle_evaluate(raw_nodes, subset)
        if cand < best:
            best = cand
    return best


def additive_knapsack_baseline(
    raw_nodes: list[dict[str, object]],
    action_specs: list[dict[str, object]],
    budget_minutes: int,
) -> ObjectiveTuple:
    """خوارزمية 0-1 Knapsack الجمعية التقليدية (تحسب فائدة كل إجراء منفرداً ثم تحل DP).

    تُستخدم لإثبات وقياس النسبة المئوية للحالات التي يفشل فيها الافتراض الجمعي على الجراف.
    """
    base_ar, base_mb, _ = warshall_oracle_evaluate(raw_nodes, [])
    m = len(action_specs)
    if m == 0 or budget_minutes <= 0:
        return (base_ar, base_mb, 0)

    # مكسب كل إجراء على حدة: (تخفيض AtRisk، تخفيض MaxBlast)
    gains: list[tuple[int, int]] = []
    costs: list[int] = []
    for spec in action_specs:
        ar_1, mb_1, c_1 = warshall_oracle_evaluate(raw_nodes, [spec])
        gains.append((max(0, base_ar - ar_1), max(0, base_mb - mb_1)))
        costs.append(c_1)

    # DP لمسألة 0-1 Knapsack لتعظيم (مجموع تخفيض AtRisk، مجموع تخفيض MaxBlast، -الزمن)
    neg_inf = (-10**9, -10**9, -10**9)
    dp: list[tuple[int, int, int]] = [neg_inf] * (budget_minutes + 1)
    dp[0] = (0, 0, 0)
    choice_masks: list[int] = [0] * (budget_minutes + 1)

    for i in range(m):
        w = costs[i]
        g_ar, g_mb = gains[i]
        if g_ar == 0 and g_mb == 0:
            # Knapsack الجمعي يتجاهل أي إجراء فائدته الفردية صفر (مثل أحد مسارين متوازيين!)
            continue
        for b in range(budget_minutes, w - 1, -1):
            prev = dp[b - w]
            if prev == neg_inf:
                continue
            cand = (prev[0] + g_ar, prev[1] + g_mb, prev[2] - w)
            if cand > dp[b]:
                dp[b] = cand
                choice_masks[b] = choice_masks[b - w] | (1 << i)

    best_dp = max(range(budget_minutes + 1), key=lambda b: dp[b])
    chosen_mask = choice_masks[best_dp]
    chosen_specs = [action_specs[i] for i in range(m) if chosen_mask & (1 << i)]
    return warshall_oracle_evaluate(raw_nodes, chosen_specs)


@dataclass(frozen=True)
class DifferentialVerificationReport:
    """تقرير المقارنة التجريبية الثلاثية (Oracle مقابل B&B مقابل Knapsack الجمعي)."""

    total_cases: int
    completed_cases: int
    cancelled: bool
    bnb_exact_matches: int
    bnb_mismatches: int
    bnb_timeouts: int
    knapsack_suboptimal_cases: int
    knapsack_worse_at_risk_cases: int
    knapsack_suboptimal_pct: float
    elapsed_ms: float


def generate_random_small_graph(rng: random.Random, max_actions: int = 11) -> tuple[AccountGraph, int]:
    """يولّد جراف حسابات عشوائي صغير (4 إلى 6 حسابات، وعدد إجراءات <= max_actions) للاختبار التجريبي."""
    while True:
        n = rng.randint(4, 6)
        has_phone = rng.random() < 0.75
        nodes_temp: list[AccountNode] = []
        ids = [f"acc_{i}" for i in range(n)]

        for i in range(n):
            if i == 0 and has_phone:
                nodes_temp.append(
                    AccountNode(
                        node_id=ids[i],
                        name=f"هاتف {i}",
                        kind="phone",
                        sim_pin_enabled=(rng.random() < 0.35),
                        lock_screen_protected=(rng.random() < 0.5),
                        recovered_via=(),
                    )
                )
            else:
                tfa = rng.choice(["none", "none", "sms", "app_or_key"])
                nodes_temp.append(
                    AccountNode(
                        node_id=ids[i],
                        name=f"حساب {i}",
                        kind="digital",
                        reused_or_weak_password=(rng.random() < 0.55),
                        two_factor_mode=tfa,  # type: ignore[arg-type]
                        recovered_via=(),
                    )
                )

        # توليد حواف استرداد عشوائية (تشمل مسارات متوازية ومتسلسلة ودورات أحياناً)
        final_nodes: list[AccountNode] = []
        for i, nd in enumerate(nodes_temp):
            if nd.kind == "phone":
                final_nodes.append(nd)
                continue
            others = [ids[j] for j in range(n) if j != i]
            k_via = rng.choices([0, 1, 2], weights=[0.2, 0.45, 0.35], k=1)[0]
            via = tuple(rng.sample(others, k=min(k_via, len(others))))
            final_nodes.append(
                AccountNode(
                    node_id=nd.node_id,
                    name=nd.name,
                    kind=nd.kind,
                    reused_or_weak_password=nd.reused_or_weak_password,
                    two_factor_mode=nd.two_factor_mode,
                    sim_pin_enabled=nd.sim_pin_enabled,
                    lock_screen_protected=nd.lock_screen_protected,
                    recovered_via=via,
                )
            )

        graph = AccountGraph(final_nodes)
        actions = generate_candidate_actions(graph)
        if 2 <= len(actions) <= max_actions:
            total_cost = sum(a.minutes for a in actions)
            budget = rng.randint(3, max(3, int(total_cost * 0.75)))
            return graph, budget


def _action_to_spec(act: DefenseAction) -> dict[str, object]:
    return {
        "action_id": act.action_id,
        "action_type": act.action_type,
        "target_node_id": act.target_node_id,
        "source_node_id": act.source_node_id,
        "minutes": act.minutes,
    }


def run_differential_verification(
    num_cases: int = 300,
    seed: int = 20261209,
    max_actions: int = 11,
    progress_callback: Callable[[int, int], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> DifferentialVerificationReport:
    """يشغّل المقارنة التجريبية بين الحل المرجعي المستقل ومُحسّن B&B وخوارزمية Knapsack."""
    t0 = time.perf_counter()
    rng = random.Random(seed)

    matches = 0
    mismatches = 0
    timeouts = 0
    knapsack_suboptimal = 0
    knapsack_worse_ar = 0
    completed = 0
    cancelled = False

    for idx in range(1, num_cases + 1):
        if cancel_check is not None and cancel_check():
            cancelled = True
            break

        graph, budget = generate_random_small_graph(rng, max_actions=max_actions)
        actions = generate_candidate_actions(graph)
        raw_nodes = graph.to_dict()["nodes"]  # type: ignore[assignment]
        specs = [_action_to_spec(a) for a in actions]

        oracle_obj = brute_force_oracle(raw_nodes, specs, budget)  # type: ignore[arg-type]
        bnb_res = optimize_defense_plan(graph, budget_minutes=budget, candidates=actions, timeout_sec=2.0)
        knap_obj = additive_knapsack_baseline(raw_nodes, specs, budget)  # type: ignore[arg-type]

        if bnb_res.timed_out:
            timeouts += 1
        elif bnb_res.objective_tuple == oracle_obj:
            matches += 1
        else:
            mismatches += 1

        if knap_obj > oracle_obj:
            knapsack_suboptimal += 1
        if knap_obj[0] > oracle_obj[0]:
            knapsack_worse_ar += 1

        completed = idx
        if progress_callback is not None and (idx % 10 == 0 or idx == num_cases):
            progress_callback(idx, num_cases)

    subopt_pct = (knapsack_suboptimal / completed * 100.0) if completed > 0 else 0.0
    return DifferentialVerificationReport(
        total_cases=num_cases,
        completed_cases=completed,
        cancelled=cancelled,
        bnb_exact_matches=matches,
        bnb_mismatches=mismatches,
        bnb_timeouts=timeouts,
        knapsack_suboptimal_cases=knapsack_suboptimal,
        knapsack_worse_at_risk_cases=knapsack_worse_ar,
        knapsack_suboptimal_pct=round(subopt_pct, 2),
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )
