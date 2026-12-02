"""تصدير «بطاقة خطوات التنفيذ» القابلة للطباعة أو الفتح على الهاتف (HTML و TXT بدون أي أسرار)."""

from __future__ import annotations

import html

from src.core.graph_model import AccountGraph
from src.core.optimizer_bnb import OptimizationResult


def export_action_checklist_txt(graph: AccountGraph, result: OptimizationResult) -> str:
    """يولّد نصاً مرتباً بقائمة مراجعة للخطوات المقترحة دون أي بيانات سرية."""
    lines: list[str] = [
        "============================================================",
        "          بطاقة خطوات تأمين الحسابات — الحلقة الأضعف",
        "============================================================",
        "تنبيه: هذه الورقة لا تحتوي على أي كلمات مرور أو أكواد سرية.",
        "الأزمنة المذكورة تقديرية لمتوسط المستخدم العادي.",
        "",
        f"- إجمالي الحسابات في الخريطة: {graph.node_count}",
        f"- الوقت المتاح المحدد: {result.budget_minutes} دقيقة (المستخدم بالخطة: {result.total_minutes_used} دقيقة)",
        f"- الحسابات المعرّضة للسقوط: من {result.before_metrics.at_risk_count} إلى {result.after_metrics.at_risk_count}",
        f"- أقصى انفجار لحساب واحد: من {result.before_metrics.max_single_blast} إلى {result.after_metrics.max_single_blast}",
    ]
    if not result.is_optimal:
        lines.append("- ملاحظة: انتهت المهلة الزمنية للبحث؛ هذه أفضل خطة عُثر عليها خلال المهلة.")

    cycles = graph.find_recovery_cycles()
    if cycles:
        lines.append("")
        lines.append("تحذيرات دورات الاسترداد المتبادلة قبل التنفيذ:")
        for cyc in cycles:
            lines.append(f"  * {cyc.security_warning_ar}")
            if cyc.lockout_warning_ar:
                lines.append(f"  * {cyc.lockout_warning_ar}")

    lines.append("")
    lines.append("الخطوات المطلوبة بالترتيب:")
    lines.append("------------------------------------------------------------")
    if not result.annotated_actions:
        lines.append("لا توجد إجراءات إضافية مطلوبة ضمن الوقت المحدد حالياً.")
    else:
        for idx, item in enumerate(result.annotated_actions, start=1):
            act = item.action
            lines.append(f"[ ] {idx}. {act.title_ar}  (~{act.minutes} دقائق)")
            lines.append(f"    السبب: {item.reason_ar}")
            lines.append(f"    تفصيل: {act.detail_ar}")
            lines.append("")

    return "\n".join(lines)


def export_action_checklist_html(graph: AccountGraph, result: OptimizationResult) -> str:
    """يولّد صفحة HTML عربية نظيفة وجاهزة للطباعة (A4 RTL) لبطاقة خطوات التنفيذ."""
    cycles = graph.find_recovery_cycles()
    opt_badge = (
        "أفضل خطة ممكنة ضمن وقتك المتاح"
        if result.is_optimal
        else "أفضل خطة عُثر عليها خلال المهلة الزمنية (غير مضمونة الأمثلية المطلقة)"
    )

    items_html: list[str] = []
    if not result.annotated_actions:
        items_html.append("<p class='empty'>لا توجد إجراءات مطلوبة ضمن الوقت المحدد حالياً.</p>")
    else:
        for idx, item in enumerate(result.annotated_actions, start=1):
            act = item.action
            badge_cls = "tag-primary" if item.reason_kind == "reduces_current_at_risk" else "tag-preventive"
            items_html.append(
                f"""
                <div class="step-card">
                  <div class="step-head">
                    <span class="checkbox">☐</span>
                    <strong>{idx}. {html.escape(act.title_ar)}</strong>
                    <span class="minutes">~{act.minutes} دقائق تقديرية</span>
                  </div>
                  <div class="reason {badge_cls}">{html.escape(item.reason_ar)}</div>
                  <div class="detail">{html.escape(act.detail_ar)}</div>
                </div>
                """
            )

    cycle_html = ""
    if cycles:
        c_rows = []
        for cyc in cycles:
            c_rows.append(f"<li>{html.escape(cyc.security_warning_ar)}</li>")
            if cyc.lockout_warning_ar:
                c_rows.append(f"<li>{html.escape(cyc.lockout_warning_ar)}</li>")
        cycle_html = f"""
        <div class="cycle-box">
          <strong>تنبيه دورات الاسترداد المتبادلة:</strong>
          <ul>{''.join(c_rows)}</ul>
        </div>
        """

    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<title>بطاقة خطوات التأمين — الحلقة الأضعف</title>
<style>
  body {{ font-family: 'Segoe UI', Tahoma, Arial, sans-serif; max-width: 820px; margin: 24px auto; padding: 0 16px; color: #0f172a; line-height: 1.65; }}
  h1 {{ margin-bottom: 4px; color: #0f172a; font-size: 24px; }}
  .sub {{ color: #475569; font-size: 13px; margin-bottom: 18px; }}
  .summary {{ display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 20px; }}
  .kpi {{ flex: 1; min-width: 170px; border: 1px solid #cbd5e1; border-radius: 10px; padding: 12px; background: #f8fafc; }}
  .kpi .lbl {{ font-size: 12px; color: #475569; }}
  .kpi .val {{ font-size: 20px; font-weight: 700; margin-top: 4px; }}
  .cycle-box {{ background: #fff7ed; border: 1px solid #fdba74; border-radius: 10px; padding: 12px 16px; margin-bottom: 18px; font-size: 14px; }}
  .step-card {{ border: 1px solid #cbd5e1; border-radius: 10px; padding: 12px 16px; margin-bottom: 12px; page-break-inside: avoid; }}
  .step-head {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  .checkbox {{ font-size: 20px; }}
  .minutes {{ margin-right: auto; background: #e2e8f0; padding: 2px 10px; border-radius: 999px; font-size: 12px; }}
  .reason {{ margin-top: 6px; font-size: 13px; font-weight: 600; }}
  .tag-primary {{ color: #047857; }}
  .tag-preventive {{ color: #1d4ed8; }}
  .detail {{ margin-top: 4px; font-size: 13px; color: #475569; }}
  .footer {{ margin-top: 24px; font-size: 12px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 10px; }}
  @media print {{ .no-print {{ display: none; }} body {{ margin: 0; }} }}
</style>
</head>
<body>
  <button class="no-print" onclick="window.print()" style="padding:8px 16px;margin-bottom:14px;cursor:pointer;">طباعة البطاقة</button>
  <h1>بطاقة خطوات تأمين الحسابات — أداة «الحلقة الأضعف»</h1>
  <div class="sub">حالة الخطة: {html.escape(opt_badge)} | لا تحتوي هذه البطاقة على أي كلمات مرور أو أكواد سرية.</div>
  <div class="summary">
    <div class="kpi"><div class="lbl">الحسابات المعرّضة للسقوط</div><div class="val">من {result.before_metrics.at_risk_count} إلى {result.after_metrics.at_risk_count}</div></div>
    <div class="kpi"><div class="lbl">أقصى انفجار لحساب منفرد</div><div class="val">من {result.before_metrics.max_single_blast} إلى {result.after_metrics.max_single_blast}</div></div>
    <div class="kpi"><div class="lbl">الوقت التقديري للخطة</div><div class="val">{result.total_minutes_used} / {result.budget_minutes} دقيقة</div></div>
  </div>
  {cycle_html}
  <h2>قائمة الخطوات العملية بالترتيب</h2>
  {''.join(items_html)}
  <div class="footer">الأزمنة المذكورة تقديرية لمتوسط المستخدم العادي. تقيس الأداة مخاطر بنية استرداد الحسابات المعلنة ولا تتصل بأي حساب عبر الإنترنت.</div>
</body>
</html>
"""
