"""كتالوج إجراءات الحماية الثابت بالأزمنة التقديرية وتطبيق أثرها الحتمي على الجراف.

الأزمنة المحددة هنا أزمنة تقديرية لمتوسط المستخدم العادي لتنفيذ الإجراء في إعدادات حسابه.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Literal

from src.core.graph_model import AccountGraph, AccountNode, ThreatMode

ActionType = Literal[
    "set_sim_pin",
    "fix_password",
    "enable_app_2fa",
    "adopt_passkey",
    "remove_recovery_edge",
]

# الأزمنة التقديرية الافتراضية بالدقائق (قابلة للتعديل في الإعدادات)
DEFAULT_MINUTES_SET_SIM_PIN = 3
DEFAULT_MINUTES_FIX_PASSWORD = 4
DEFAULT_MINUTES_ENABLE_APP_2FA = 5
DEFAULT_MINUTES_ADOPT_PASSKEY = 4
DEFAULT_MINUTES_REMOVE_EDGE = 3


@dataclass(frozen=True)
class DefenseAction:
    """إجراء حماية واحد ذو أثر حتمي معرّف على الجراف وتكلفة زمنية تقديرية بالدقائق."""

    action_id: str
    action_type: ActionType
    target_node_id: str
    source_node_id: str | None  # يُستخدم فقط عند قطع حافة استرداد (source_node_id -> target_node_id)
    minutes: int
    title_ar: str
    detail_ar: str


def generate_candidate_actions(
    graph: AccountGraph,
    threat_mode: ThreatMode = "standard",
) -> tuple[DefenseAction, ...]:
    """يولّد جميع إجراءات الحماية الممكنة آلياً من حالة الحسابات وحواف الاسترداد ونموذج التهديد."""
    actions: list[DefenseAction] = []
    phone_ids = {n.node_id for n in graph.nodes if n.kind == "phone"}

    for node in graph.nodes:
        if node.kind == "phone":
            if not (node.sim_pin_enabled and node.lock_screen_protected):
                actions.append(
                    DefenseAction(
                        action_id=f"sim_pin:{node.node_id}",
                        action_type="set_sim_pin",
                        target_node_id=node.node_id,
                        source_node_id=None,
                        minutes=DEFAULT_MINUTES_SET_SIM_PIN,
                        title_ar=f"تفعيل SIM PIN وإخفاء إشعارات القفل لـ «{node.name}»",
                        detail_ar=(
                            "يحد من استغلال سرقة الهاتف الفعلية أو نقل الشريحة لجهاز آخر "
                            "(ملاحظة: لا يمنع هجوم استبدال الشريحة SIM Swap عبر شركة الاتصالات)."
                        ),
                    )
                )
        else:
            if threat_mode == "aitm_phishing":
                if node.two_factor_mode != "passkey":
                    actions.append(
                        DefenseAction(
                            action_id=f"passkey:{node.node_id}",
                            action_type="adopt_passkey",
                            target_node_id=node.node_id,
                            source_node_id=None,
                            minutes=DEFAULT_MINUTES_ADOPT_PASSKEY,
                            title_ar=f"تفعيل مفتاح مرور بيومتري (Passkey / FIDO2) على «{node.name}»",
                            detail_ar=(
                                "يربط التوقيع التشفيري بنطاق الموقع الأصلي (Origin-Bound) فيمنع هجمات التصيّد الوسيط الحديث "
                                "(AiTM) وتخمين كلمات المرور معاً، ويستبدل الاعتماد على SMS."
                            ),
                        )
                    )
            else:
                if node.reused_or_weak_password:
                    actions.append(
                        DefenseAction(
                            action_id=f"fix_pw:{node.node_id}",
                            action_type="fix_password",
                            target_node_id=node.node_id,
                            source_node_id=None,
                            minutes=DEFAULT_MINUTES_FIX_PASSWORD,
                            title_ar=f"تعيين كلمة مرور قوية وفريدة لحساب «{node.name}»",
                            detail_ar="يزيل انكشاف الحساب كمدخل اختراق أولي مباشر بسبب تكرار أو ضعف كلمة المرور.",
                        )
                    )

                if node.two_factor_mode not in ("app_or_key", "passkey"):
                    has_sms_or_phone = (node.two_factor_mode == "sms") or any(
                        src in phone_ids for src in node.recovered_via
                    )
                    extra_note = (
                        " ويستبدل الاعتماد على رسائل SMS من الهاتف في حال كان يعتمد عليها."
                        if node.two_factor_mode == "sms" and has_sms_or_phone
                        else "."
                    )
                    actions.append(
                        DefenseAction(
                            action_id=f"app_2fa:{node.node_id}",
                            action_type="enable_app_2fa",
                            target_node_id=node.node_id,
                            source_node_id=None,
                            minutes=DEFAULT_MINUTES_ENABLE_APP_2FA,
                            title_ar=f"تفعيل تطبيق مصادقة (Authenticator) على «{node.name}»",
                            detail_ar=f"يحصّن الحساب ضد الدخول المباشر{extra_note}",
                        )
                    )

    for node in graph.nodes:
        for src_id in node.recovered_via:
            src_node = graph.get_node(src_id)
            actions.append(
                DefenseAction(
                    action_id=f"cut_edge:{src_id}->{node.node_id}",
                    action_type="remove_recovery_edge",
                    target_node_id=node.node_id,
                    source_node_id=src_id,
                    minutes=DEFAULT_MINUTES_REMOVE_EDGE,
                    title_ar=f"إلغاء استرداد «{node.name}» عن طريق «{src_node.name}»",
                    detail_ar=(
                        f"يقطع مسار انتقال الاختراق من «{src_node.name}» إلى «{node.name}» "
                        "(تأكد من إبقاء وسيلة استرداد آمنة أو نسخة مطبوعة قبل الإلغاء)."
                    ),
                )
            )

    return tuple(actions)


def apply_actions(
    graph: AccountGraph,
    selected_actions: list[DefenseAction] | tuple[DefenseAction, ...],
) -> AccountGraph:
    """يطبق مجموعة إجراءات مختارة ويعيد جرافاً جديداً دون تعديل الجراف الأصلي."""
    if not selected_actions:
        return graph

    phone_ids = {n.node_id for n in graph.nodes if n.kind == "phone"}
    sim_protected_targets: set[str] = set()
    pw_fixed_targets: set[str] = set()
    app_2fa_targets: set[str] = set()
    passkey_targets: set[str] = set()
    removed_edges: set[tuple[str, str]] = set()

    for act in selected_actions:
        if act.action_type == "set_sim_pin":
            sim_protected_targets.add(act.target_node_id)
        elif act.action_type == "fix_password":
            pw_fixed_targets.add(act.target_node_id)
        elif act.action_type == "enable_app_2fa":
            app_2fa_targets.add(act.target_node_id)
        elif act.action_type == "adopt_passkey":
            passkey_targets.add(act.target_node_id)
        elif act.action_type == "remove_recovery_edge" and act.source_node_id is not None:
            removed_edges.add((act.source_node_id, act.target_node_id))

    updated_nodes: list[AccountNode] = []
    for node in graph.nodes:
        nid = node.node_id
        new_sim_pin = node.sim_pin_enabled or (nid in sim_protected_targets)
        new_lock = node.lock_screen_protected or (nid in sim_protected_targets)
        new_weak_pw = (
            False
            if (nid in pw_fixed_targets or nid in passkey_targets)
            else node.reused_or_weak_password
        )
        was_sms = node.two_factor_mode == "sms"
        if nid in passkey_targets:
            new_2fa = "passkey"
        elif nid in app_2fa_targets and node.two_factor_mode != "passkey":
            new_2fa = "app_or_key"
        else:
            new_2fa = node.two_factor_mode

        new_via: list[str] = []
        for src_id in node.recovered_via:
            if (src_id, nid) in removed_edges:
                continue
            # إذا كان الحساب يعتمد على 2FA عبر SMS وتمت ترقيته إلى تطبيق مصادقة أو Passkey، يُلغى مسار SMS من الهاتف
            if (nid in app_2fa_targets or nid in passkey_targets) and was_sms and (src_id in phone_ids):
                continue
            new_via.append(src_id)

        updated_nodes.append(
            replace(
                node,
                reused_or_weak_password=new_weak_pw,
                two_factor_mode=new_2fa,  # type: ignore[arg-type]
                sim_pin_enabled=new_sim_pin,
                lock_screen_protected=new_lock,
                recovered_via=tuple(new_via),
            )
        )

    return AccountGraph(updated_nodes)
