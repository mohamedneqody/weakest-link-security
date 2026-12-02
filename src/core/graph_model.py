"""تمثيل جراف استرداد الحسابات، الاستبيان الموضوعي للانكشاف، الإغلاق المتعدي، وكشف الدورات.

لا يطلب هذا النموذج ولا يخزّن أي كلمات مرور حقيقية أو أكواد استرداد (Zero-Secret Policy).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field, replace
from typing import Literal

AccountKind = Literal["digital", "phone"]
TwoFactorMode = Literal["none", "sms", "app_or_key", "passkey"]
ThreatMode = Literal["standard", "aitm_phishing"]


@dataclass(frozen=True)
class AccountNode:
    """عقدة تمثل حساباً رقمياً أو شريحة هاتف مع إجابات الاستبيان الموضوعي القصير."""

    node_id: str
    name: str
    kind: AccountKind = "digital"
    # إعدادات الحسابات الرقمية
    reused_or_weak_password: bool = False
    two_factor_mode: TwoFactorMode = "none"
    # إعدادات شريحة الهاتف (SIM)
    sim_pin_enabled: bool = False
    lock_screen_protected: bool = False
    # قائمة معرفات الحسابات التي يمكن استرداد هذا الحساب عن طريقها (تولّد الحواف تلقائياً)
    recovered_via: tuple[str, ...] = field(default_factory=tuple)

    def is_exposed_entry(self, threat_mode: ThreatMode = "standard") -> bool:
        """يحدد تلقائياً ما إذا كانت العقدة نقطة دخول أولية معرّضة بناءً على الاستبيان ونموذج التهديد."""
        if self.kind == "phone":
            # شريحة الهاتف معرّضة عند سرقة الجهاز/الشريحة إذا غاب SIM PIN أو حماية قفل الشاشة
            return not (self.sim_pin_enabled and self.lock_screen_protected)
        if threat_mode == "aitm_phishing":
            # في نموذج التصيّد الوسيط العكسي الحديث (AiTM 2026)، رموز SMS و OTP قابلة للاعتراض الحي؛
            # وحدها مفاتيح المرور المرتبطة بالنطاق (Passkeys / FIDO2) تقاوم التصيّد رياضياً.
            return self.two_factor_mode != "passkey"
        # الوضع القياسي: الحساب الرقمي معرّض للدخول المباشر إذا كانت كلمة المرور مكررة/ضعيفة بدون مصادقة ثنائية
        return bool(self.reused_or_weak_password and self.two_factor_mode == "none")

    def exposure_reason_ar(self, threat_mode: ThreatMode = "standard") -> str:
        """سبب تصنيف الحساب كنقطة دخول معرّضة بلغة واضحة للمستخدم."""
        if not self.is_exposed_entry(threat_mode):
            if self.kind == "digital" and self.two_factor_mode == "passkey":
                return "محصّن بمفتاح مرور (Passkey / FIDO2) مقاوم للتخمين والتصيّد الوسيط"
            return "محصّن ضد الدخول الأولي المباشر"
        if self.kind == "phone":
            reasons: list[str] = []
            if not self.sim_pin_enabled:
                reasons.append("رمز SIM PIN غير مفعّل")
            if not self.lock_screen_protected:
                reasons.append("إشعارات شاشة القفل غير محمية")
            return "شريحة هاتف معرّضة عند سرقة الجهاز (" + "، ".join(reasons) + ")"
        if threat_mode == "aitm_phishing" and not (self.reused_or_weak_password and self.two_factor_mode == "none"):
            return "معرّض لهجمات التصيّد الوسيط الحديث (AiTM) لعدم تفعيل مفتاح مرور Passkey (FIDO2)"
        return "كلمة مرور مكررة أو ضعيفة بدون مصادقة ثنائية (2FA)"


@dataclass(frozen=True)
class RecoveryEdge:
    """حافة موجهة (source_id -> target_id): السيطرة على source تتيح استرداد target."""

    source_id: str
    target_id: str


@dataclass(frozen=True)
class CascadeWave:
    """موجة واحدة في محاكاة سقوط الدومينو (BFS Layer)."""

    step: int
    node_ids: tuple[str, ...]
    trigger_edges: tuple[RecoveryEdge, ...]


@dataclass(frozen=True)
class RecoveryCycleWarning:
    """تنبيه دورة استرداد متبادلة (Strongly Connected Component بحجم >= 2)."""

    node_ids: tuple[str, ...]
    node_names: tuple[str, ...]
    has_external_recovery: bool
    security_warning_ar: str
    lockout_warning_ar: str | None


@dataclass(frozen=True)
class GraphRiskMetrics:
    """مقاييس الخطر الموحّدة بين المُحسّن والواجهة."""

    exposed_entry_ids: tuple[str, ...]
    at_risk_ids: tuple[str, ...]
    at_risk_count: int
    blast_counts_by_node: dict[str, int]
    max_single_blast: int
    weakest_link_id: str | None


class AccountGraph:
    """جراف استرداد الحسابات الموجه مع حسابات الوصول السريعة."""

    def __init__(self, nodes: list[AccountNode] | tuple[AccountNode, ...]) -> None:
        seen: set[str] = set()
        ordered_nodes: list[AccountNode] = []
        for node in nodes:
            if not node.node_id or not node.name.strip():
                raise ValueError("كل حساب يجب أن يملك معرّفاً واسماً غير فارغ.")
            if node.node_id in seen:
                raise ValueError(f"معرّف الحساب مكرر: {node.node_id}")
            seen.add(node.node_id)
            ordered_nodes.append(node)

        # تنظيف روابط الاسترداد من التكرار أو الإشارة للنفس أو لحساب غير موجود
        cleaned_nodes: list[AccountNode] = []
        for node in ordered_nodes:
            clean_via: list[str] = []
            for src_id in node.recovered_via:
                if src_id in seen and src_id != node.node_id and src_id not in clean_via:
                    clean_via.append(src_id)
            cleaned_nodes.append(replace(node, recovered_via=tuple(clean_via)))

        self._nodes: tuple[AccountNode, ...] = tuple(cleaned_nodes)
        self._id_to_index: dict[str, int] = {n.node_id: idx for idx, n in enumerate(self._nodes)}
        self._adj_indices: tuple[tuple[int, ...], ...] = self._build_adjacency()
        self._reach_masks: tuple[int, ...] = self._compute_reach_bitmasks()

    def _build_adjacency(self) -> tuple[tuple[int, ...], ...]:
        n = len(self._nodes)
        adj: list[list[int]] = [[] for _ in range(n)]
        for target_idx, node in enumerate(self._nodes):
            for src_id in node.recovered_via:
                src_idx = self._id_to_index[src_id]
                adj[src_idx].append(target_idx)
        return tuple(tuple(targets) for targets in adj)

    def _compute_reach_bitmasks(self) -> tuple[int, ...]:
        """يحسب لكل عقدة u قناع البتات لجميع العقد القابلة للوصول من u (بما فيها u نفسها) عبر BFS."""
        n = len(self._nodes)
        masks: list[int] = [0] * n
        for start in range(n):
            visited = 1 << start
            queue: deque[int] = deque([start])
            while queue:
                curr = queue.popleft()
                for nxt in self._adj_indices[curr]:
                    bit = 1 << nxt
                    if not (visited & bit):
                        visited |= bit
                        queue.append(nxt)
            masks[start] = visited
        return tuple(masks)

    @property
    def nodes(self) -> tuple[AccountNode, ...]:
        return self._nodes

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    def get_node(self, node_id: str) -> AccountNode:
        return self._nodes[self._id_to_index[node_id]]

    def index_of(self, node_id: str) -> int:
        return self._id_to_index[node_id]

    @property
    def edges(self) -> tuple[RecoveryEdge, ...]:
        result: list[RecoveryEdge] = []
        for src_idx, targets in enumerate(self._adj_indices):
            src_id = self._nodes[src_idx].node_id
            for dst_idx in targets:
                result.append(RecoveryEdge(src_id, self._nodes[dst_idx].node_id))
        return tuple(result)

    @property
    def reach_masks(self) -> tuple[int, ...]:
        return self._reach_masks

    def exposed_entry_mask_for(self, threat_mode: ThreatMode = "standard") -> int:
        mask = 0
        for idx, node in enumerate(self._nodes):
            if node.is_exposed_entry(threat_mode):
                mask |= 1 << idx
        return mask

    @property
    def exposed_entry_mask(self) -> int:
        return self.exposed_entry_mask_for("standard")

    def reachable_from(self, node_id: str, include_self: bool = False) -> tuple[str, ...]:
        """يعيد معرفات الحسابات التي تسقط عند اختراق node_id."""
        idx = self._id_to_index[node_id]
        mask = self._reach_masks[idx]
        if not include_self:
            mask &= ~(1 << idx)
        return tuple(
            self._nodes[i].node_id
            for i in range(len(self._nodes))
            if mask & (1 << i)
        )

    def evaluate_risk(self, threat_mode: ThreatMode = "standard") -> GraphRiskMetrics:
        """يحسب المقاييس المعروضة في الواجهة والمطابقة تماماً لدالة هدف المُحسّن."""
        n = len(self._nodes)
        exposed_ids: list[str] = []
        at_risk_mask = 0
        blast_by_node: dict[str, int] = {}
        max_blast = 0

        for idx, node in enumerate(self._nodes):
            other_mask = self._reach_masks[idx] & ~(1 << idx)
            blast = other_mask.bit_count()
            blast_by_node[node.node_id] = blast
            if blast > max_blast:
                max_blast = blast
            if node.is_exposed_entry(threat_mode):
                exposed_ids.append(node.node_id)
                at_risk_mask |= self._reach_masks[idx]

        at_risk_ids = tuple(
            self._nodes[i].node_id for i in range(n) if at_risk_mask & (1 << i)
        )

        # تحديد الحلقة الأضعف للعرض: الأولوية لنقطة دخول معرّضة ذات أكبر انفجار، وإلا أكبر انفجار كلي
        weakest_id: str | None = None
        if n > 0:
            if exposed_ids:
                weakest_id = max(
                    exposed_ids,
                    key=lambda nid: (blast_by_node[nid], -self._id_to_index[nid]),
                )
            else:
                weakest_id = max(
                    (node.node_id for node in self._nodes),
                    key=lambda nid: (blast_by_node[nid], -self._id_to_index[nid]),
                )

        return GraphRiskMetrics(
            exposed_entry_ids=tuple(exposed_ids),
            at_risk_ids=at_risk_ids,
            at_risk_count=at_risk_mask.bit_count(),
            blast_counts_by_node=blast_by_node,
            max_single_blast=max_blast,
            weakest_link_id=weakest_id,
        )

    def cascade_waves(self, start_node_id: str) -> tuple[CascadeWave, ...]:
        """يقسّم انتشار الاختراق من حساب محدد إلى موجات BFS متتابعة لمحاكاة سقوط الدومينو."""
        start_idx = self._id_to_index[start_node_id]
        visited = 1 << start_idx
        current_layer = [start_idx]
        waves: list[CascadeWave] = [
            CascadeWave(
                step=0,
                node_ids=(start_node_id,),
                trigger_edges=(),
            )
        ]

        step = 1
        while current_layer:
            next_layer: list[int] = []
            step_edges: list[RecoveryEdge] = []
            for u_idx in current_layer:
                u_id = self._nodes[u_idx].node_id
                for v_idx in self._adj_indices[u_idx]:
                    bit = 1 << v_idx
                    if not (visited & bit):
                        visited |= bit
                        next_layer.append(v_idx)
                        step_edges.append(RecoveryEdge(u_id, self._nodes[v_idx].node_id))
            if next_layer:
                waves.append(
                    CascadeWave(
                        step=step,
                        node_ids=tuple(self._nodes[i].node_id for i in next_layer),
                        trigger_edges=tuple(step_edges),
                    )
                )
            current_layer = next_layer
            step += 1

        return tuple(waves)

    def find_recovery_cycles(self) -> tuple[RecoveryCycleWarning, ...]:
        """يكتشف دورات الاسترداد المتبادلة عبر خوارزمية Tarjan SCC مع فحص وجود مسترد خارجي."""
        n = len(self._nodes)
        index_counter = 0
        indices = [-1] * n
        lowlink = [0] * n
        on_stack = [False] * n
        stack: list[int] = []
        sccs: list[list[int]] = []

        def strongconnect(v: int) -> None:
            nonlocal index_counter
            indices[v] = index_counter
            lowlink[v] = index_counter
            index_counter += 1
            stack.append(v)
            on_stack[v] = True

            for w in self._adj_indices[v]:
                if indices[w] == -1:
                    strongconnect(w)
                    if lowlink[w] < lowlink[v]:
                        lowlink[v] = lowlink[w]
                elif on_stack[w]:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]

            if lowlink[v] == indices[v]:
                comp: list[int] = []
                while True:
                    w = stack.pop()
                    on_stack[w] = False
                    comp.append(w)
                    if w == v:
                        break
                if len(comp) >= 2:
                    comp.sort()
                    sccs.append(comp)

        for i in range(n):
            if indices[i] == -1:
                strongconnect(i)

        sccs.sort(key=lambda c: c[0])
        warnings: list[RecoveryCycleWarning] = []
        for comp in sccs:
            comp_set = set(comp)
            has_external = False
            for member_idx in comp:
                node = self._nodes[member_idx]
                for src_id in node.recovered_via:
                    if self._id_to_index[src_id] not in comp_set:
                        has_external = True
                        break
                if has_external:
                    break

            ids_tuple = tuple(self._nodes[i].node_id for i in comp)
            names_tuple = tuple(self._nodes[i].name for i in comp)
            joined_names = " ⇄ ".join(names_tuple)
            sec_msg = (
                f"حلقة استرداد متبادلة بين ({joined_names}): "
                "اختراق أي حساب منها يؤدي حتمياً للسيطرة على جميع حسابات الحلقة معاً."
            )
            lockout_msg: str | None = None
            if not has_external:
                lockout_msg = (
                    f"خطر قفل متبادل (Lockout): لا توجد أي وسيلة استرداد خارجية تدخل إلى ({joined_names})؛ "
                    "إذا فقدت الوصول إليها في نفس الوقت فلن تتمكن من استرداد أيٍّ منها بالآخر."
                )

            warnings.append(
                RecoveryCycleWarning(
                    node_ids=ids_tuple,
                    node_names=names_tuple,
                    has_external_recovery=has_external,
                    security_warning_ar=sec_msg,
                    lockout_warning_ar=lockout_msg,
                )
            )
        return tuple(warnings)

    def to_dict(self) -> dict[str, object]:
        """تحويل الخريطة إلى قاموس قابل للتسلسل (خالٍ تماماً من أي أسرار أو كلمات مرور)."""
        return {
            "schema_version": 1,
            "nodes": [
                {
                    "node_id": n.node_id,
                    "name": n.name,
                    "kind": n.kind,
                    "reused_or_weak_password": n.reused_or_weak_password,
                    "two_factor_mode": n.two_factor_mode,
                    "sim_pin_enabled": n.sim_pin_enabled,
                    "lock_screen_protected": n.lock_screen_protected,
                    "recovered_via": list(n.recovered_via),
                }
                for n in self._nodes
            ],
        }

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> AccountGraph:
        raw_nodes = payload.get("nodes")
        if not isinstance(raw_nodes, list):
            raise ValueError("صيغة ملف خريطة الحسابات غير صالحة: حقل nodes مفقود.")
        parsed: list[AccountNode] = []
        for item in raw_nodes:
            if not isinstance(item, dict):
                raise ValueError("عنصر حساب غير صالح داخل الملف.")
            kind = str(item.get("kind", "digital"))
            if kind not in ("digital", "phone"):
                raise ValueError(f"نوع حساب غير مدعوم: {kind}")
            tfa = str(item.get("two_factor_mode", "none"))
            if tfa not in ("none", "sms", "app_or_key", "passkey"):
                raise ValueError(f"نوع مصادقة ثنائية غير مدعوم: {tfa}")
            via_raw = item.get("recovered_via", [])
            if not isinstance(via_raw, list):
                raise ValueError("حقل recovered_via يجب أن يكون قائمة.")
            parsed.append(
                AccountNode(
                    node_id=str(item["node_id"]),
                    name=str(item["name"]),
                    kind=kind,  # type: ignore[arg-type]
                    reused_or_weak_password=bool(item.get("reused_or_weak_password", False)),
                    two_factor_mode=tfa,  # type: ignore[arg-type]
                    sim_pin_enabled=bool(item.get("sim_pin_enabled", False)),
                    lock_screen_protected=bool(item.get("lock_screen_protected", False)),
                    recovered_via=tuple(str(x) for x in via_raw),
                )
            )
        return cls(parsed)
