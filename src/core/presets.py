"""قوالب سيناريوهات واقعية جاهزة للتجربة الفورية وقياس الأداء من اليوم الأول."""

from __future__ import annotations

from src.core.graph_model import AccountGraph, AccountNode


def build_university_student_10_accounts() -> AccountGraph:
    """سيناريو واقعي لطالب جامعي يضم 10 حسابات مترابطة (يولّد 30 إجراء حماية مرشحاً).

    يتضمن السيناريو عمداً الظواهر الواقعية الثلاث:
    1. شريحة هاتف غير محمية بـ SIM PIN تتفرع منها حسابات مالية واجتماعية.
    2. مسارات استرداد متوازية (مثل المحفظة البنكية وفيسبوك المستردين عبر الهاتف أو الجيميل).
    3. حلقة استرداد متبادلة (البريد الجامعي ⇄ البريد الاحتياطي) لاختبار كاشف الدورات.
    """
    nodes = [
        AccountNode(
            node_id="phone_sim",
            name="شريحة الموبايل الشخصي",
            kind="phone",
            sim_pin_enabled=False,
            lock_screen_protected=False,
            recovered_via=(),
        ),
        AccountNode(
            node_id="gmail_main",
            name="جيميل الأساسي",
            kind="digital",
            reused_or_weak_password=True,
            two_factor_mode="sms",
            recovered_via=("phone_sim",),
        ),
        AccountNode(
            node_id="uni_email",
            name="البريد الجامعي",
            kind="digital",
            reused_or_weak_password=True,
            two_factor_mode="none",
            recovered_via=("gmail_main", "backup_email"),
        ),
        AccountNode(
            node_id="backup_email",
            name="البريد الاحتياطي",
            kind="digital",
            reused_or_weak_password=False,
            two_factor_mode="none",
            recovered_via=("uni_email",),
        ),
        AccountNode(
            node_id="wallet_bank",
            name="المحفظة البنكية / إنستاباي",
            kind="digital",
            reused_or_weak_password=False,
            two_factor_mode="sms",
            recovered_via=("phone_sim", "gmail_main"),
        ),
        AccountNode(
            node_id="whatsapp",
            name="واتساب",
            kind="digital",
            reused_or_weak_password=False,
            two_factor_mode="none",
            recovered_via=("phone_sim",),
        ),
        AccountNode(
            node_id="facebook",
            name="فيسبوك",
            kind="digital",
            reused_or_weak_password=True,
            two_factor_mode="none",
            recovered_via=("phone_sim", "gmail_main"),
        ),
        AccountNode(
            node_id="instagram",
            name="إنستجرام",
            kind="digital",
            reused_or_weak_password=True,
            two_factor_mode="none",
            recovered_via=("facebook", "gmail_main"),
        ),
        AccountNode(
            node_id="github",
            name="حساب GitHub",
            kind="digital",
            reused_or_weak_password=False,
            two_factor_mode="sms",
            recovered_via=("gmail_main", "phone_sim"),
        ),
        AccountNode(
            node_id="linkedin",
            name="لينكدإن",
            kind="digital",
            reused_or_weak_password=True,
            two_factor_mode="none",
            recovered_via=("gmail_main", "uni_email"),
        ),
    ]
    return AccountGraph(nodes)


def build_compact_demo_6_accounts() -> AccountGraph:
    """سيناريو مبسّط من 6 حسابات للشرح السريع في أول 30 ثانية أمام لجنة التحكيم."""
    nodes = [
        AccountNode(
            node_id="phone",
            name="رقم الموبايل",
            kind="phone",
            sim_pin_enabled=False,
            lock_screen_protected=True,
            recovered_via=(),
        ),
        AccountNode(
            node_id="gmail",
            name="بريد جيميل",
            kind="digital",
            reused_or_weak_password=True,
            two_factor_mode="none",
            recovered_via=("phone",),
        ),
        AccountNode(
            node_id="facebook",
            name="فيسبوك",
            kind="digital",
            reused_or_weak_password=False,
            two_factor_mode="none",
            recovered_via=("phone", "gmail"),
        ),
        AccountNode(
            node_id="wallet",
            name="المحفظة الإلكترونية",
            kind="digital",
            reused_or_weak_password=False,
            two_factor_mode="sms",
            recovered_via=("phone", "gmail"),
        ),
        AccountNode(
            node_id="uni",
            name="الإيميل الجامعي",
            kind="digital",
            reused_or_weak_password=True,
            two_factor_mode="none",
            recovered_via=("gmail",),
        ),
        AccountNode(
            node_id="cloud",
            name="التخزين السحابي (Drive)",
            kind="digital",
            reused_or_weak_password=False,
            two_factor_mode="none",
            recovered_via=("gmail",),
        ),
    ]
    return AccountGraph(nodes)
