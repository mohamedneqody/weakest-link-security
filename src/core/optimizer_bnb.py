"""مُحسّن التفريع والتحديد الدقيق (Exact Branch-and-Bound) على الثلاثية المعجمية الموحّدة.

يصغّر المُحسّن الثلاثية المعجمية المطابقة تماماً لما تعرضه الواجهة:
    Cost(S) = ( |AtRisk(G_S)| , max_{u in V} |Reach_{G_S}(u) \\ {u}| , sum_{a in S} minutes(a) )

ضوابط الصحة الصارمة:
1. لا يتم استبعاد أي إجراء لا يؤثر على |AtRisk| وحده، لأنه قد يحسّن كسر التعادل الأول (أقصى انفجار على كل V).
2. يعتمد التقليم حصرياً على حدود سفلية رتيبة صحيحة رياضياً (Monotone Super-Set Bound + Disjoint Entry-Hardening Bound)
   على الثلاثية المعجمية كاملة.
3. يعمل ضمن مهلة زمنية صريحة (timeout_sec) ويعيد is_optimal=False بأمانة كاملة إن انتهت المهلة قبل اكتمال البحث.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import time
from typing import Literal

from src.core.action_catalog import DefenseAction, apply_actions, generate_candidate_actions
from src.core.graph_model import AccountGraph, GraphRiskMetrics, ThreatMode

ObjectiveTuple = tuple[int, int, int]
SelectionReasonKind = Literal["reduces_current_at_risk", "reduces_future_max_blast"]


@dataclass(frozen=True)
class AnnotatedAction:
    """إجراء مختار ضمن الخطة مرفقاً بسبب اختياره الواضح للمستخدم."""

    action: DefenseAction
    reason_kind: SelectionReasonKind
    reason_ar: str


@dataclass(frozen=True)
class OptimizationResult:
    """النتيجة الكاملة لعملية التحسين شاملة القياس الزمني وحالة ضمان الأمثلية."""

    budget_minutes: int
    selected_actions: tuple[DefenseAction, ...]
    annotated_actions: tuple[AnnotatedAction, ...]
    before_metrics: GraphRiskMetrics
    after_metrics: GraphRiskMetrics
    after_graph: AccountGraph
    objective_tuple: ObjectiveTuple
    total_minutes_used: int
    is_optimal: bool
    timed_out: bool
    nodes_explored: int
    elapsed_ms: float


@dataclass(frozen=True)
class _IndexedAction:
    original_idx: int
    action: DefenseAction
    minutes: int
    # أثر الإجراء بتمثيل الفهرس والبتات لحساب فائق السرعة أثناء البحث
    target_idx: int
    hardens_phone: bool
    fixes_pw: bool
    enables_app_2fa: bool
    adopts_passkey: bool
    removed_edge_mask_by_src: tuple[tuple[int, int], ...]  # (src_idx, bit_to_clear)


def _evaluate_fast(
    n: int,
    adj_masks: list[int],
    exposed_mask: int,
) -> tuple[int, int]:
    """يحسب (|AtRisk|, max_{u in V} |Reach(u) \\ {u}|) باستخدام أقنعة البتات."""
    at_risk_mask = 0
    max_blast = 0

    for start in range(n):
        visited = 1 << start
        # BFS سريع عبر قناع البتات
        frontier = adj_masks[start] & ~visited
        while frontier:
            visited |= frontier
            next_frontier = 0
            temp = frontier
            while temp:
                lsb = temp & -temp
                idx = lsb.bit_length() - 1
                next_frontier |= adj_masks[idx]
                temp ^= lsb
            frontier = next_frontier & ~visited

        blast = (visited & ~(1 << start)).bit_count()
        if blast > max_blast:
            max_blast = blast
        if exposed_mask & (1 << start):
            at_risk_mask |= visited

    return at_risk_mask.bit_count(), max_blast


def optimize_defense_plan(
    graph: AccountGraph,
    budget_minutes: int,
    candidates: tuple[DefenseAction, ...] | None = None,
    timeout_sec: float = 1.5,
    threat_mode: ThreatMode = "standard",
) -> OptimizationResult:
    """يجد أفضل خطة حماية ضمن ميزانية الوقت المحددة باستخدام Branch-and-Bound."""
    t0 = time.perf_counter()
    if budget_minutes < 0:
        raise ValueError("ميزانية الوقت لا يمكن أن تكون سالبة.")

    all_actions = (
        candidates
        if candidates is not None
        else generate_candidate_actions(graph, threat_mode=threat_mode)
    )
    before_metrics = graph.evaluate_risk(threat_mode=threat_mode)
    n = graph.node_count

    if n == 0 or budget_minutes == 0 or not all_actions:
        return OptimizationResult(
            budget_minutes=budget_minutes,
            selected_actions=(),
            annotated_actions=(),
            before_metrics=before_metrics,
            after_metrics=before_metrics,
            after_graph=graph,
            objective_tuple=(before_metrics.at_risk_count, before_metrics.max_single_blast, 0),
            total_minutes_used=0,
            is_optimal=True,
            timed_out=False,
            nodes_explored=1,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    # تجهيز التمثيل البتّي الأساسي للجراف
    phone_mask = 0
    base_sim_ok = [False] * n
    base_pw_weak = [False] * n
    base_tfa: list[str] = [""] * n
    base_adj_masks = [0] * n

    for idx, node in enumerate(graph.nodes):
        if node.kind == "phone":
            phone_mask |= 1 << idx
            base_sim_ok[idx] = bool(node.sim_pin_enabled and node.lock_screen_protected)
        else:
            base_pw_weak[idx] = bool(node.reused_or_weak_password)
            base_tfa[idx] = node.two_factor_mode

    for dst_idx, node in enumerate(graph.nodes):
        dst_bit = 1 << dst_idx
        for src_id in node.recovered_via:
            src_idx = graph.index_of(src_id)
            base_adj_masks[src_idx] |= dst_bit

    # فلترة الإجراءات التي تتجاوز تكلفتها الفردية كامل الميزانية (غير قابلة للاختيار أصلاً)
    indexed_list: list[_IndexedAction] = []
    for orig_i, act in enumerate(all_actions):
        if act.minutes > budget_minutes:
            continue
        t_idx = graph.index_of(act.target_node_id)
        rem_edges: list[tuple[int, int]] = []
        if act.action_type == "remove_recovery_edge" and act.source_node_id is not None:
            s_idx = graph.index_of(act.source_node_id)
            if base_adj_masks[s_idx] & (1 << t_idx):
                rem_edges.append((s_idx, 1 << t_idx))
        elif act.action_type in ("enable_app_2fa", "adopt_passkey") and base_tfa[t_idx] == "sms":
            for p_idx in range(n):
                if (phone_mask & (1 << p_idx)) and (base_adj_masks[p_idx] & (1 << t_idx)):
                    rem_edges.append((p_idx, 1 << t_idx))

        indexed_list.append(
            _IndexedAction(
                original_idx=orig_i,
                action=act,
                minutes=act.minutes,
                target_idx=t_idx,
                hardens_phone=(act.action_type == "set_sim_pin"),
                fixes_pw=(act.action_type == "fix_password"),
                enables_app_2fa=(act.action_type == "enable_app_2fa"),
                adopts_passkey=(act.action_type == "adopt_passkey"),
                removed_edge_mask_by_src=tuple(rem_edges),
            )
        )

    def state_masks(chosen: list[_IndexedAction]) -> tuple[list[int], int]:
        adj = base_adj_masks.copy()
        sim_ok = base_sim_ok.copy()
        pw_weak = base_pw_weak.copy()
        tfa = base_tfa.copy()

        for ia in chosen:
            u = ia.target_idx
            if ia.hardens_phone:
                sim_ok[u] = True
            if ia.fixes_pw or ia.adopts_passkey:
                pw_weak[u] = False
            if ia.adopts_passkey:
                tfa[u] = "passkey"
            elif ia.enables_app_2fa and tfa[u] != "passkey":
                tfa[u] = "app_or_key"
            for s_idx, clear_bit in ia.removed_edge_mask_by_src:
                adj[s_idx] &= ~clear_bit

        exp_mask = 0
        for i in range(n):
            if phone_mask & (1 << i):
                if not sim_ok[i]:
                    exp_mask |= 1 << i
            elif threat_mode == "aitm_phishing":
                if tfa[i] != "passkey":
                    exp_mask |= 1 << i
            else:
                if pw_weak[i] and tfa[i] == "none":
                    exp_mask |= 1 << i
        return adj, exp_mask

    # ترتيب الإجراءات مبدئياً حسب الأثر الفردي التنازلي لتسريع الوصول لحل قوي مبكراً (Upper Bound قوي)
    base_pair = (before_metrics.at_risk_count, before_metrics.max_single_blast)
    scored_actions: list[tuple[tuple[int, int, int, int], _IndexedAction]] = []
    for ia in indexed_list:
        adj_1, exp_1 = state_masks([ia])
        ar_1, mb_1 = _evaluate_fast(n, adj_1, exp_1)
        # نفضل في الترتيب من يخفض AtRisk ثم MaxBlast ثم الأقل تكلفة
        priority = (ar_1 - base_pair[0], mb_1 - base_pair[1], ia.minutes, ia.original_idx)
        scored_actions.append((priority, ia))

    scored_actions.sort(key=lambda item: item[0])
    ordered_actions = [item[1] for item in scored_actions]
    m = len(ordered_actions)

    best_cost: ObjectiveTuple = (before_metrics.at_risk_count, before_metrics.max_single_blast, 0)
    best_selection: list[_IndexedAction] = []
    nodes_explored = 0
    timed_out = False
    deadline = t0 + timeout_sec

    # تهيئة حل جشع سريع في البداية لتحسين best_cost قبل بدء شجرة البحث
    greedy_sel: list[_IndexedAction] = []
    greedy_spent = 0
    current_best_pair = base_pair
    for ia in ordered_actions:
        if greedy_spent + ia.minutes <= budget_minutes:
            trial = greedy_sel + [ia]
            t_adj, t_exp = state_masks(trial)
            t_pair = _evaluate_fast(n, t_adj, t_exp)
            if t_pair < current_best_pair:
                greedy_sel = trial
                greedy_spent += ia.minutes
                current_best_pair = t_pair
                cand_obj = (t_pair[0], t_pair[1], greedy_spent)
                if cand_obj < best_cost:
                    best_cost = cand_obj
                    best_selection = greedy_sel.copy()

    current_chosen: list[_IndexedAction] = []

    def dfs(pos: int, spent_minutes: int) -> None:
        nonlocal best_cost, best_selection, nodes_explored, timed_out
        if timed_out:
            return
        nodes_explored += 1
        if (nodes_explored & 255) == 0 and time.perf_counter() >= deadline:
            timed_out = True
            return

        rem_budget = budget_minutes - spent_minutes
        # جمع الإجراءات المتبقية التي تتسع منفردة في الميزانية المتبقية
        feasible_rem: list[_IndexedAction] = []
        min_rem_cost = rem_budget + 1
        for k in range(pos, m):
            ia = ordered_actions[k]
            if ia.minutes <= rem_budget:
                feasible_rem.append(ia)
                if ia.minutes < min_rem_cost:
                    min_rem_cost = ia.minutes

        if not feasible_rem:
            return

        # 1. حد سفلي رتيب شامل (Super-Action Relaxation): تطبيق كل الإجراءات الممكنة المتبقية دفعة واحدة
        super_sel = current_chosen + feasible_rem
        sup_adj, sup_exp = state_masks(super_sel)
        lb_at_risk, lb_max_blast = _evaluate_fast(n, sup_adj, sup_exp)

        # 2. حد سفلي إضافي سليم على |AtRisk| من تكلفة تحصين نقاط الدخول المكشوفة المنفصلة
        cur_adj, cur_exp = state_masks(current_chosen)
        if cur_exp:
            # لكل نقطة دخول مكشوفة حالياً، ما أرخص إجراء في feasible_rem يحصّنها؟
            min_harden_costs: list[int] = []
            unhardenable_entries = 0
            temp_exp = cur_exp
            while temp_exp:
                lsb = temp_exp & -temp_exp
                u_idx = lsb.bit_length() - 1
                temp_exp ^= lsb
                cheapest_u = rem_budget + 1
                for ia in feasible_rem:
                    can_harden = (
                        ia.hardens_phone
                        or ia.adopts_passkey
                        or (threat_mode == "standard" and (ia.fixes_pw or ia.enables_app_2fa))
                    )
                    if ia.target_idx == u_idx and can_harden:
                        if ia.minutes < cheapest_u:
                            cheapest_u = ia.minutes
                if cheapest_u > rem_budget:
                    unhardenable_entries += 1
                else:
                    min_harden_costs.append(cheapest_u)

            min_harden_costs.sort()
            budget_copy = rem_budget
            max_hardenable = 0
            for c_u in min_harden_costs:
                if c_u <= budget_copy:
                    budget_copy -= c_u
                    max_hardenable += 1
                else:
                    break
            still_exposed_lb = unhardenable_entries + (len(min_harden_costs) - max_hardenable)
            if still_exposed_lb > lb_at_risk:
                lb_at_risk = still_exposed_lb

        # أي امتداد غير فارغ يستهلك على الأقل spent_minutes + min_rem_cost
        lb_tuple: ObjectiveTuple = (lb_at_risk, lb_max_blast, spent_minutes + min_rem_cost)
        if lb_tuple >= best_cost:
            return

        # التفرع على الإجراءات المتبقية
        for idx_in_rem, ia in enumerate(feasible_rem):
            if timed_out:
                return
            next_pos = ordered_actions.index(ia, pos) + 1
            new_spent = spent_minutes + ia.minutes

            # فحص تهيئة الكسب عندما يكون حساب الهدف الحالي متساوياً أصلاً مع الحد السفلي:
            current_chosen.append(ia)
            n_adj, n_exp = state_masks(current_chosen)
            n_ar, n_mb = _evaluate_fast(n, n_adj, n_exp)
            cand_tuple: ObjectiveTuple = (n_ar, n_mb, new_spent)
            if cand_tuple < best_cost:
                best_cost = cand_tuple
                best_selection = current_chosen.copy()

            # نتعمق فقط إذا بقي وقت لإجراء إضافي
            if idx_in_rem + 1 < len(feasible_rem) and new_spent < budget_minutes:
                dfs(next_pos, new_spent)

            current_chosen.pop()

    dfs(0, 0)

    # ترتيب الإجراءات المختارة بترتيب منطقي ثابت وتفسير دور كل إجراء في الخطة
    chosen_actions = tuple(
        ia.action for ia in sorted(best_selection, key=lambda x: x.original_idx)
    )
    after_graph = apply_actions(graph, chosen_actions)
    after_metrics = after_graph.evaluate_risk(threat_mode=threat_mode)
    total_used = sum(a.minutes for a in chosen_actions)

    annotated = _annotate_selected_actions(graph, chosen_actions, after_metrics, threat_mode=threat_mode)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return OptimizationResult(
        budget_minutes=budget_minutes,
        selected_actions=chosen_actions,
        annotated_actions=annotated,
        before_metrics=before_metrics,
        after_metrics=after_metrics,
        after_graph=after_graph,
        objective_tuple=(after_metrics.at_risk_count, after_metrics.max_single_blast, total_used),
        total_minutes_used=total_used,
        is_optimal=(not timed_out),
        timed_out=timed_out,
        nodes_explored=nodes_explored,
        elapsed_ms=elapsed_ms,
    )


def _annotate_selected_actions(
    base_graph: AccountGraph,
    chosen_actions: tuple[DefenseAction, ...],
    final_metrics: GraphRiskMetrics,
    threat_mode: ThreatMode = "standard",
) -> tuple[AnnotatedAction, ...]:
    """يحدد سبب وجود كل إجراء في الخطة النهائية (تقليل الخطر الحالي أم تحصين الانفجار المحتمل)."""
    if not chosen_actions:
        return ()

    results: list[AnnotatedAction] = []
    for idx, act in enumerate(chosen_actions):
        without_act = chosen_actions[:idx] + chosen_actions[idx + 1 :]
        metrics_without = apply_actions(base_graph, without_act).evaluate_risk(threat_mode=threat_mode)
        if final_metrics.at_risk_count < metrics_without.at_risk_count:
            diff = metrics_without.at_risk_count - final_metrics.at_risk_count
            account_word = "حساب واحد" if diff == 1 else (
                "حسابين" if diff == 2 else f"{diff} حسابات"
            )
            results.append(
                AnnotatedAction(
                    action=act,
                    reason_kind="reduces_current_at_risk",
                    reason_ar=f"أساسي لتقليل الحسابات المعرّضة حالياً (يحمي {account_word} من السقوط ضمن الخطة).",
                )
            )
        else:
            blast_diff = metrics_without.max_single_blast - final_metrics.max_single_blast
            results.append(
                AnnotatedAction(
                    action=act,
                    reason_kind="reduces_future_max_blast",
                    reason_ar=(
                        f"تحصين وقائي داخلي: يقلل أقصى انفجار منفرد بمقدار {max(blast_diff, 1)} "
                        "لو اختُرق أي حساب مستقبلاً (مثلاً بالتصيّد)."
                    ),
                )
            )
    return tuple(results)
