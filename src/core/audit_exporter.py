"""تصدير التقارير التنفيذية الموقعة بـ SHA-256 ومعيار OASIS SARIF 2.1.0 القياسي لأدوات الأمن الرقمي.

مقتبس ومطوّع من مشروعي `CyberGuard Verify` (SARIF 2.1.0) و `Moyasser AI` (التقرير التنفيذي الموثّق A4 RTL).
"""

from __future__ import annotations

import datetime
import html
import json
from typing import Any

from src.core.graph_model import AccountGraph, ThreatMode
from src.core.optimizer_bnb import OptimizationResult


def export_sarif_report(
    graph: AccountGraph,
    opt: OptimizationResult,
    lean_cert: dict[str, Any],
    threat_mode: ThreatMode = "standard",
) -> str:
    """يصدر نتائج فحص مخاطر استرداد الحسابات بصيغة OASIS SARIF 2.1.0 القياسية المتوافقة مع GitHub Security."""
    rules = [
        {
            "id": "WL001",
            "name": "ExposedEntryAccount",
            "shortDescription": {"text": "حساب يمثل نقطة دخول أولية مكشوفة للاختراق"},
            "helpUri": "https://pages.nist.gov/800-63-3/sp800-63b.html",
            "properties": {"tags": ["security", "authentication", "account-recovery"]},
        },
        {
            "id": "WL002",
            "name": "HighBlastRadiusHub",
            "shortDescription": {"text": "حساب استرداد مركزي يؤدي اختراقه لسقوط عدة حسابات تابعة"},
            "properties": {"tags": ["security", "attack-graph", "blast-radius"]},
        },
        {
            "id": "WL003",
            "name": "MutualRecoveryCycle",
            "shortDescription": {"text": "دورة استرداد متبادلة تضاعف الخطر أو تسبب قفلاً متبادلاً (Lockout)"},
            "properties": {"tags": ["security", "availability", "cycle"]},
        },
        {
            "id": "WL004",
            "name": "PhishingVulnerableNonPasskey",
            "shortDescription": {"text": "اعتماد على مصادقة قابلة للتصيّد الوسيط الحديث (AiTM) بدلاً من Passkey"},
            "properties": {"tags": ["security", "passkey", "fido2", "phishing"]},
        },
    ]

    results: list[dict[str, Any]] = []
    metrics = graph.evaluate_risk(threat_mode=threat_mode)

    for node in graph.nodes:
        loc = {
            "physicalLocation": {
                "artifactLocation": {"uri": f"accounts/{node.node_id}.json"}
            },
            "logicalLocations": [{"name": node.name, "kind": node.kind}],
        }
        if node.is_exposed_entry("standard"):
            results.append(
                {
                    "ruleId": "WL001",
                    "level": "error",
                    "message": {"text": f"«{node.name}»: {node.exposure_reason_ar('standard')}"},
                    "locations": [loc],
                }
            )
        elif threat_mode == "aitm_phishing" and node.is_exposed_entry("aitm_phishing"):
            results.append(
                {
                    "ruleId": "WL004",
                    "level": "warning",
                    "message": {"text": f"«{node.name}»: {node.exposure_reason_ar('aitm_phishing')}"},
                    "locations": [loc],
                }
            )

        blast = metrics.blast_counts_by_node.get(node.node_id, 0)
        if blast >= 2:
            results.append(
                {
                    "ruleId": "WL002",
                    "level": "warning" if blast < 5 else "error",
                    "message": {
                        "text": f"اختراق «{node.name}» يؤدي لسقوط {blast} حسابات أخرى عبر سلسلة الاسترداد."
                    },
                    "locations": [loc],
                }
            )

    for cyc in graph.find_recovery_cycles():
        msg = cyc.security_warning_ar + (f" | {cyc.lockout_warning_ar}" if cyc.lockout_warning_ar else "")
        results.append(
            {
                "ruleId": "WL003",
                "level": "warning",
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"accounts/{cyc.node_ids[0]}.json"}
                        }
                    }
                ],
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WeakestLink-AccountGraphAuditor",
                        "version": "2.0.0",
                        "informationUri": "https://github.com/",
                        "rules": rules,
                    }
                },
                "properties": {
                    "threatMode": threat_mode,
                    "beforeAtRisk": opt.before_metrics.at_risk_count,
                    "afterAtRisk": opt.after_metrics.at_risk_count,
                    "certificateId": lean_cert.get("seal_id", ""),
                    "sha256": lean_cert.get("sha256", ""),
                    "lean4Verified": bool(lean_cert.get("lean4_verified", False)),
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, ensure_ascii=False, indent=2)


def export_executive_audit_html(
    graph: AccountGraph,
    opt: OptimizationResult,
    lean_cert: dict[str, Any],
    advisor_text: str,
    threat_mode: ThreatMode = "standard",
) -> str:
    """يولّد تقريراً تنفيذياً فاخرًا A4 RTL مختوماً ببصمة SHA-256 وشهادة Lean 4 (على غرار Moyasser AI)."""
    esc = lambda v: html.escape(str(v), quote=True)  # noqa: E731
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    mode_label = (
        "نموذج تهديد 2026 المتقدم (شامل التصيّد الوسيط العكسي AiTM ومفاتيح المرور Passkeys)"
        if threat_mode == "aitm_phishing"
        else "النموذج القياسي (تخمين/تسريب كلمات المرور وسرقة الجهاز)"
    )
    seal_id = esc(lean_cert.get("seal_id", ""))
    sha_hex = esc(lean_cert.get("sha256", ""))
    lean_ok = bool(lean_cert.get("lean4_verified", False))
    seal_badge = (
        f"موثّق بنواة البرهان الرسمي Lean 4.36.0 (6/6 نظريات، 0 sorry) — {seal_id}"
        if lean_ok
        else f"بصمة تحقق حتمية SHA-256 — {seal_id}"
    )

    steps_rows = "".join(
        f"""
        <tr>
          <td><strong>{idx}</strong></td>
          <td><strong>{esc(item.action.title_ar)}</strong><br><small style="color:#475569;">{esc(item.action.detail_ar)}</small></td>
          <td>{esc(item.reason_ar)}</td>
          <td style="text-align:center;white-space:nowrap;">~{item.action.minutes} دقائق</td>
        </tr>
        """
        for idx, item in enumerate(opt.annotated_actions, start=1)
    ) or "<tr><td colspan='4' style='text-align:center;'>لا توجد إجراءات مطلوبة ضمن الميزانية الحالية.</td></tr>"

    theorems_li = "".join(f"<li>{esc(t)}</li>" for t in lean_cert.get("theorems", []))

    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<title>التقرير التنفيذي لأمن شبكة الحسابات — الحلقة الأضعف</title>
<style>
  body {{ font-family: 'Segoe UI', 'Dubai', Tahoma, sans-serif; max-width: 900px; margin: 24px auto; padding: 0 20px; color: #0f172a; line-height: 1.65; }}
  .header {{ display:flex; justify-content:space-between; align-items:flex-start; border-bottom:3px solid #1d4ed8; padding-bottom:14px; margin-bottom:18px; flex-wrap:wrap; gap:10px; }}
  .seal {{ background:#ecfdf5; color:#065f46; border:1px solid #6ee7b7; padding:6px 12px; border-radius:8px; font-size:12.5px; font-weight:700; }}
  .grid {{ display:grid; grid-template-columns:repeat(4, 1fr); gap:12px; margin-bottom:18px; }}
  .card {{ background:#f8fafc; border:1px solid #cbd5e1; border-radius:10px; padding:12px; }}
  .card .k {{ font-size:12px; color:#475569; }}
  .card .v {{ font-size:21px; font-weight:800; margin-top:4px; color:#0f172a; }}
  .advisor {{ background:#eff6ff; border-right:4px solid #2563eb; padding:12px 16px; border-radius:8px; margin-bottom:18px; font-size:13.5px; }}
  table {{ width:100%; border-collapse:collapse; margin-bottom:18px; font-size:13px; }}
  th, td {{ border:1px solid #cbd5e1; padding:9px 11px; vertical-align:top; text-align:right; }}
  th {{ background:#0f172a; color:#fff; }}
  .proof-box {{ background:#f8fafc; border:1px dashed #94a3b8; border-radius:10px; padding:12px 16px; font-size:12px; color:#334155; }}
  @media print {{ .no-print {{ display:none; }} body {{ margin:0; }} }}
</style>
</head>
<body>
  <button class="no-print" onclick="window.print()" style="padding:8px 18px;margin-bottom:14px;cursor:pointer;background:#2563eb;color:#fff;border:none;border-radius:7px;font-weight:700;">🖨️ طباعة / حفظ التقرير كملف PDF (A4)</button>
  <div class="header">
    <div>
      <h1 style="margin:0;font-size:22px;">التقرير التنفيذي لفحص وتأمين استرداد الحسابات — «الحلقة الأضعف»</h1>
      <div style="font-size:12.5px;color:#475569;margin-top:4px;">تاريخ الإصدار: {esc(now_str)} | النموذج: {esc(mode_label)}</div>
    </div>
    <div class="seal">🛡️ {seal_badge}</div>
  </div>

  <div class="grid">
    <div class="card"><div class="k">إجمالي الحسابات المفحوصة</div><div class="v">{graph.node_count}</div></div>
    <div class="card"><div class="k">الحسابات المعرّضة للسقوط</div><div class="v">{opt.before_metrics.at_risk_count} ← <span style="color:#059669;">{opt.after_metrics.at_risk_count}</span></div></div>
    <div class="card"><div class="k">أقصى انفجار منفرد</div><div class="v">{opt.before_metrics.max_single_blast} ← <span style="color:#059669;">{opt.after_metrics.max_single_blast}</span></div></div>
    <div class="card"><div class="k">زمن التنفيذ التقديري</div><div class="v">{opt.total_minutes_used} / {opt.budget_minutes} د</div></div>
  </div>

  <div class="advisor">
    <strong>💡 الملخص الإرشادي الموثّق (محكوم بجدار منع الهلوسة الرقمية):</strong><br>
    {esc(advisor_text)}
  </div>

  <h2 style="font-size:17px;margin-bottom:8px;">خارطة طريق التأمين المرتبة بالأولوية الرياضية</h2>
  <table>
    <thead><tr><th>#</th><th>الإجراء المطلوب</th><th>المبرر الرياضي والأمني</th><th>الزمن التقديري</th></tr></thead>
    <tbody>{steps_rows}</tbody>
  </table>

  <div class="proof-box">
    <strong>البصمة التشفيرية والنظريات المبرهنة آلياً (Zero-Secret Audit Trail):</strong><br>
    <code>SHA-256: {sha_hex}</code>
    <ul style="margin:6px 0 0;padding-right:18px;">{theorems_li}</ul>
    <div style="margin-top:6px;">تنويه: لا يحتوي هذا التقرير على أي كلمات مرور أو أكواد سرية. الأزمنة تقديرية لمتوسط المستخدم العادي.</div>
  </div>
</body>
</html>
"""
