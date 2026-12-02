"""محرك «عقل المهاجم وعزل الحساب السيادي» (Red-Team Kill-Chain & Edmonds-Karp Max-Flow Min-Cut).

يحلل هذا المحرك استهداف حساب بعينه (مثل المحفظة البنكية أو البريد الأساسي) دون أي أسرار:
1. يكتشف أقصر مسار اختراق خلفي (Shortest Exploit Chain) من نقاط الدخول المكشوفة إلى الحساب المستهدف.
2. يكتشف عقد الاختناق الحاكمة (Chokepoints / Dominators) التي تمر عبرها مسارات الهجوم.
3. يبني شبكة تدفق موجهة (Flow Network) ويطبق خوارزمية Edmonds-Karp (Max-Flow Min-Cut Theorem)
   لإيجاد أصغر مجموعة إجراءات (بالدقائق التقديرية) تعزل الحساب المستهدف عزلاً رياضياً تاماً (0 مسارات وصول).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from src.core.action_catalog import (
    DEFAULT_MINUTES_ADOPT_PASSKEY,
    DEFAULT_MINUTES_FIX_PASSWORD,
    DEFAULT_MINUTES_REMOVE_EDGE,
    DEFAULT_MINUTES_SET_SIM_PIN,
    DefenseAction,
    apply_actions,
    generate_candidate_actions,
)
from src.core.graph_model import AccountGraph, RecoveryEdge, ThreatMode


@dataclass(frozen=True)
class TargetShieldAnalysis:
    """نتيجة تحليل استهداف حساب محدد وخطة عزله بالقطع الأدنى (Min-Cut)."""

    target_id: str
    target_name: str
    is_compromisable: bool
    is_directly_exposed: bool
    attacking_entry_ids: tuple[str, ...]
    shortest_backdoor_path: tuple[str, ...]
    shortest_backdoor_edges: tuple[RecoveryEdge, ...]
    chokepoint_ids: tuple[str, ...]
    min_cut_minutes: int
    min_cut_actions: tuple[DefenseAction, ...]
    isolated_verified: bool
    summary_ar: str


def _find_shortest_backdoor_path(
    graph: AccountGraph,
    target_id: str,
    exposed_ids: set[str],
) -> tuple[str, ...]:
    """يجد أقصر مسار اختراق غير مباشر (طول >= 2 عقد) من أي مدخل مكشوف إلى target_id عبر BFS."""
    other_entries = [eid for eid in exposed_ids if eid != target_id]
    if not other_entries:
        return ()

    adj: dict[str, list[str]] = {n.node_id: [] for n in graph.nodes}
    for e in graph.edges:
        adj[e.source_id].append(e.target_id)

    parent: dict[str, str | None] = {}
    queue: deque[str] = deque()
    for e_id in other_entries:
        parent[e_id] = None
        queue.append(e_id)

    found = False
    while queue:
        curr = queue.popleft()
        if curr == target_id:
            found = True
            break
        for nxt in adj[curr]:
            if nxt not in parent:
                parent[nxt] = curr
                queue.append(nxt)

    if not found:
        return ()

    path: list[str] = []
    cur_id: str | None = target_id
    while cur_id is not None:
        path.append(cur_id)
        cur_id = parent[cur_id]
    path.reverse()
    return tuple(path)


def _find_chokepoints(
    graph: AccountGraph,
    target_id: str,
    attacking_entries: tuple[str, ...],
) -> tuple[str, ...]:
    """يكتشف العقد الوسيطة الحرجة التي يقطع تحصينها/عزلها جميع مسارات الالتفاف إلى target_id."""
    non_self_entries = [e for e in attacking_entries if e != target_id]
    if not non_self_entries:
        return ()

    adj: dict[str, list[str]] = {n.node_id: [] for n in graph.nodes}
    for e in graph.edges:
        adj[e.source_id].append(e.target_id)

    def can_reach_without(blocked_id: str) -> bool:
        visited: set[str] = set()
        q: deque[str] = deque()
        for src in non_self_entries:
            if src == blocked_id:
                continue
            visited.add(src)
            q.append(src)
        while q:
            u = q.popleft()
            if u == target_id:
                return True
            for v in adj[u]:
                if v != blocked_id and v not in visited:
                    visited.add(v)
                    q.append(v)
        return False

    chokepoints: list[str] = []
    for node in graph.nodes:
        nid = node.node_id
        if nid == target_id:
            continue
        if not can_reach_without(nid):
            chokepoints.append(nid)
    return tuple(chokepoints)


def _edmonds_karp_min_cut(
    num_vertices: int,
    source: int,
    sink: int,
    edges_spec: list[tuple[int, int, int, str]],
) -> tuple[int, list[str]]:
    """خوارزمية Edmonds-Karp لحساب التدفق الأقصى واستخراج حواف القطع الأدنى (s-t Min-Cut)."""
    # تمثيل الشبكة المتبقية بقائمة حواف أمامية وعكسية
    # كل عنصر في القائمة: [to, residual_cap, rev_index, action_id_or_empty, initial_cap]
    graph_res: list[list[list[object]]] = [[] for _ in range(num_vertices)]

    def add_directed_edge(u: int, v: int, cap: int, action_id: str) -> None:
        fwd_idx = len(graph_res[u])
        rev_idx = len(graph_res[v])
        graph_res[u].append([v, cap, rev_idx, action_id, cap])
        graph_res[v].append([u, 0, fwd_idx, "", 0])

    for u, v, cap, act_id in edges_spec:
        add_directed_edge(u, v, cap, act_id)

    max_flow = 0
    while True:
        parent_v = [-1] * num_vertices
        parent_e = [-1] * num_vertices
        parent_v[source] = source
        q: deque[int] = deque([source])

        while q and parent_v[sink] == -1:
            u = q.popleft()
            for ei, e_data in enumerate(graph_res[u]):
                v = int(e_data[0])  # type: ignore[arg-type]
                rem_cap = int(e_data[1])  # type: ignore[arg-type]
                if parent_v[v] == -1 and rem_cap > 0:
                    parent_v[v] = u
                    parent_e[v] = ei
                    if v == sink:
                        break
                    q.append(v)

        if parent_v[sink] == -1:
            break

        # إيجاد سعة عنق الزجاجة على المسار المعزز
        push = 10**9
        curr = sink
        while curr != source:
            p = parent_v[curr]
            ei = parent_e[curr]
            rem_cap = int(graph_res[p][ei][1])  # type: ignore[arg-type]
            if rem_cap < push:
                push = rem_cap
            curr = p

        curr = sink
        while curr != source:
            p = parent_v[curr]
            ei = parent_e[curr]
            rev_i = int(graph_res[p][ei][2])  # type: ignore[arg-type]
            graph_res[p][ei][1] = int(graph_res[p][ei][1]) - push  # type: ignore[arg-type]
            graph_res[curr][rev_i][1] = int(graph_res[curr][rev_i][1]) + push  # type: ignore[arg-type]
            curr = p

        max_flow += push

    # العقد القابلة للوصول من المصدر في الشبكة المتبقية النهائية تحدد طرف القطع الأدنى S_cut
    reachable = [False] * num_vertices
    reachable[source] = True
    q_cut: deque[int] = deque([source])
    while q_cut:
        u = q_cut.popleft()
        for e_data in graph_res[u]:
            v = int(e_data[0])  # type: ignore[arg-type]
            rem_cap = int(e_data[1])  # type: ignore[arg-type]
            if rem_cap > 0 and not reachable[v]:
                reachable[v] = True
                q_cut.append(v)

    cut_action_ids: list[str] = []
    for u in range(num_vertices):
        if not reachable[u]:
            continue
        for e_data in graph_res[u]:
            v = int(e_data[0])  # type: ignore[arg-type]
            init_cap = int(e_data[4])  # type: ignore[arg-type]
            act_id = str(e_data[3])
            if init_cap > 0 and not reachable[v] and act_id:
                cut_action_ids.append(act_id)

    return max_flow, cut_action_ids


def analyze_target_shield(
    graph: AccountGraph,
    target_id: str,
    threat_mode: ThreatMode = "standard",
) -> TargetShieldAnalysis:
    """يحلل مسارات اختراق الحساب المستهدف ويحسب درع العزل الرياضي التام بأقل دقائق (Min-Cut)."""
    target_node = graph.get_node(target_id)
    metrics = graph.evaluate_risk(threat_mode=threat_mode)
    exposed_set = set(metrics.exposed_entry_ids)

    # تحديد جميع المداخل المكشوفة التي تستطيع الوصول إلى target_id
    attacking_entries: list[str] = []
    for e_id in metrics.exposed_entry_ids:
        if e_id == target_id or target_id in graph.reachable_from(e_id, include_self=False):
            attacking_entries.append(e_id)

    is_compromisable = len(attacking_entries) > 0
    is_directly_exposed = target_id in exposed_set

    if not is_compromisable:
        return TargetShieldAnalysis(
            target_id=target_id,
            target_name=target_node.name,
            is_compromisable=False,
            is_directly_exposed=False,
            attacking_entry_ids=(),
            shortest_backdoor_path=(),
            shortest_backdoor_edges=(),
            chokepoint_ids=(),
            min_cut_minutes=0,
            min_cut_actions=(),
            isolated_verified=True,
            summary_ar=f"الحساب «{target_node.name}» معزول حالياً عن جميع نقاط الدخول المكشوفة (0 مسارات اختراق نشطة).",
        )

    backdoor_path = _find_shortest_backdoor_path(graph, target_id, exposed_set)
    backdoor_edges = tuple(
        RecoveryEdge(backdoor_path[i], backdoor_path[i + 1])
        for i in range(len(backdoor_path) - 1)
    )
    chokepoints = _find_chokepoints(graph, target_id, tuple(attacking_entries))

    # بناء شبكة التدفق N_t:
    # الفهرس n يمثل المصدر الفائق S*، والفهرس idx(target_id) يمثل المصب t
    n = graph.node_count
    super_source = n
    sink = graph.index_of(target_id)
    candidates = generate_candidate_actions(graph, threat_mode=threat_mode)
    action_by_id = {a.action_id: a for a in candidates}

    flow_edges: list[tuple[int, int, int, str]] = []
    for e_id in attacking_entries:
        u_node = graph.get_node(e_id)
        u_idx = graph.index_of(e_id)
        if u_node.kind == "phone":
            act_id = f"sim_pin:{e_id}"
            cap = action_by_id[act_id].minutes if act_id in action_by_id else DEFAULT_MINUTES_SET_SIM_PIN
        elif threat_mode == "aitm_phishing":
            act_id = f"passkey:{e_id}"
            cap = action_by_id[act_id].minutes if act_id in action_by_id else DEFAULT_MINUTES_ADOPT_PASSKEY
        else:
            act_id = f"fix_pw:{e_id}"
            cap = action_by_id[act_id].minutes if act_id in action_by_id else DEFAULT_MINUTES_FIX_PASSWORD
        flow_edges.append((super_source, u_idx, cap, act_id))

    for edge in graph.edges:
        u_idx = graph.index_of(edge.source_id)
        v_idx = graph.index_of(edge.target_id)
        act_id = f"cut_edge:{edge.source_id}->{edge.target_id}"
        cap = action_by_id[act_id].minutes if act_id in action_by_id else DEFAULT_MINUTES_REMOVE_EDGE
        flow_edges.append((u_idx, v_idx, cap, act_id))

    min_minutes, cut_ids = _edmonds_karp_min_cut(
        num_vertices=n + 1,
        source=super_source,
        sink=sink,
        edges_spec=flow_edges,
    )

    seen_ids: set[str] = set()
    cut_actions: list[DefenseAction] = []
    for aid in cut_ids:
        if aid in action_by_id and aid not in seen_ids:
            seen_ids.add(aid)
            cut_actions.append(action_by_id[aid])

    isolated_graph = apply_actions(graph, cut_actions)
    isolated_ok = target_id not in isolated_graph.evaluate_risk(threat_mode=threat_mode).at_risk_ids

    if not is_directly_exposed and backdoor_path:
        chain_names = " ← ".join(graph.get_node(nid).name for nid in backdoor_path)
        summary = (
            f"رغم أن «{target_node.name}» محمي ضد الدخول المباشر، يستطيع المهاجم اختراقه التفافياً عبر المسار: "
            f"({chain_names}). جدار العزل الأدنى (Min-Cut) يغلق جميع المسارات إليه في {min_minutes} دقائق تقديرية."
        )
    elif is_directly_exposed and backdoor_path:
        chain_names = " ← ".join(graph.get_node(nid).name for nid in backdoor_path)
        summary = (
            f"«{target_node.name}» مكشوف مباشرةً وله أيضاً مسار التفاف خلفي ({chain_names}). "
            f"جدار العزل الأدنى (Min-Cut) يحصّنه ويعزله بالكامل في {min_minutes} دقائق تقديرية."
        )
    else:
        summary = (
            f"«{target_node.name}» مكشوف مباشرةً كمدخل أولي؛ تحصينه يتطلب {min_minutes} دقائق تقديرية."
        )

    return TargetShieldAnalysis(
        target_id=target_id,
        target_name=target_node.name,
        is_compromisable=True,
        is_directly_exposed=is_directly_exposed,
        attacking_entry_ids=tuple(attacking_entries),
        shortest_backdoor_path=backdoor_path,
        shortest_backdoor_edges=backdoor_edges,
        chokepoint_ids=chokepoints,
        min_cut_minutes=sum(a.minutes for a in cut_actions),
        min_cut_actions=tuple(cut_actions),
        isolated_verified=isolated_ok,
        summary_ar=summary,
    )
