"""المستشار الأمني السيادي المحلي (100% On-Premise Sovereign Advisor + Numeric Hallucination Firewall).

مقتبس ومطوّع من `sovereign_llm.py` في مشروع `Moyasser AI` باستخدام مكتبة بايثون القياسية فقط:
- يتصل حصرياً بـ `http://127.0.0.1:11434` (Ollama محلي إن وُجد، بصفر اتصال بالإنترنت وصفر خطر SSRF).
- يطبق جدار حماية صارم ضد الهلوسة الرقمية (Numeric Hallucination Firewall): يرفض أي رقم غير موجود في حزمة المقاييس الحتمية.
- يتراجع فورياً (< 1 ms) إلى الملخص الرمزي الحتمي العربي في حال عدم تشغيل Ollama أو عند العمل بدون نماذج لغوية.
"""

from __future__ import annotations

import json
import re
from urllib.request import ProxyHandler, Request, build_opener

from src.core.graph_model import AccountGraph, ThreatMode
from src.core.optimizer_bnb import OptimizationResult

_LOOPBACK_OPENER = build_opener(ProxyHandler({}))

_OLLAMA_LOOPBACK_URL = "http://127.0.0.1:11434"
_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9._:-]{2,64}$")
_PREFERRED_MODELS: tuple[str, ...] = (
    "qwen2.5:3b",
    "AI-COS-Qwen-2.5:latest",
    "qwen3.5:4b",
    "llama3.2:3b",
)


def build_deterministic_briefing_ar(
    graph: AccountGraph,
    opt: OptimizationResult,
    threat_mode: ThreatMode = "standard",
) -> str:
    """يبني ملخصاً استشارياً عربياً حتمياً 100% ومطابقاً للأرقام الرياضية دون أي نموذج لغوي."""
    n = graph.node_count
    b_ar = opt.before_metrics.at_risk_count
    a_ar = opt.after_metrics.at_risk_count
    b_mb = opt.before_metrics.max_single_blast
    a_mb = opt.after_metrics.max_single_blast
    w_id = opt.before_metrics.weakest_link_id
    w_name = graph.get_node(w_id).name if w_id else "غير محدد"

    mode_note = (
        "تحت نموذج التصيّد الوسيط الحديث (AiTM 2026)، يُوصى بالترقية إلى مفاتيح المرور (Passkeys / FIDO2) لإغلاق ثغرة سرقة الرموز الحية."
        if threat_mode == "aitm_phishing"
        else "تحت النموذج القياسي، يتركز الخطر الأكبر في نقاط الدخول المكشوفة وحواف الاسترداد المتسلسلة."
    )

    if b_ar == 0 and b_mb == 0:
        return f"جميع حساباتك الـ {n} معزولة ومحصّنة حالياً؛ لا توجد مسارات اختراق نشطة."

    return (
        f"من بين {n} حسابات في خريطتك، يوجد حالياً {b_ar} حسابات معرّضة للسقوط، "
        f"وتمثل عقدة «{w_name}» الحلقة الأخطر بأقصى انفجار قدره {b_mb} حسابات. "
        f"بتطبيق خطة الـ {opt.total_minutes_used} دقائق المقترحة ({len(opt.selected_actions)} خطوات)، "
        f"ينخفض عدد الحسابات المعرّضة إلى {a_ar} وأقصى انفجار منفرد إلى {a_mb}. {mode_note}"
    )


def verify_no_hallucinated_numbers(text: str, allowed_numbers: set[int]) -> bool:
    """جدار منع الهلوسة الرقمية: يتأكد من أن كل عدد صحيح يرد في النص ينتمي لمجموعة الأرقام المعتمدة."""
    found = [int(tok) for tok in re.findall(r"\b\d+\b", text)]
    return all(num in allowed_numbers for num in found)


def generate_sovereign_advice(
    graph: AccountGraph,
    opt: OptimizationResult,
    threat_mode: ThreatMode = "standard",
    try_local_ollama: bool = False,
) -> dict[str, object]:
    """يولّد النصيحة الإرشادية عبر Ollama المحلي (إن طُلب وتوفر واجتاز جدار الأرقام) أو المحرك الرمزي الحتمي."""
    deterministic_text = build_deterministic_briefing_ar(graph, opt, threat_mode=threat_mode)
    if not try_local_ollama:
        return {
            "source": "DETERMINISTIC_SYMBOLIC_ENGINE",
            "hallucination_guard_passed": True,
            "advice_ar": deterministic_text,
        }

    allowed_nums: set[int] = {
        0, 1, 2, 2026,
        graph.node_count,
        opt.before_metrics.at_risk_count,
        opt.after_metrics.at_risk_count,
        opt.before_metrics.max_single_blast,
        opt.after_metrics.max_single_blast,
        opt.budget_minutes,
        opt.total_minutes_used,
        len(opt.selected_actions),
        *(a.minutes for a in opt.selected_actions),
    }

    try:
        with _LOOPBACK_OPENER.open(f"{_OLLAMA_LOOPBACK_URL}/api/tags", timeout=0.8) as resp:
            tags_data = json.loads(resp.read().decode("utf-8"))
        installed = [
            str(m.get("name", ""))
            for m in tags_data.get("models", [])
            if _SAFE_MODEL_RE.match(str(m.get("name", "")))
        ]
        chosen_model = next((m for m in _PREFERRED_MODELS if m in installed), installed[0] if installed else "")
        if not chosen_model:
            raise RuntimeError("No local Ollama model")

        prompt = (
            "أنت مستشار أمن رقمي عربي دقيق. أعد صياغة الحقائق التالية فقط في فقرة موجزة (جملتين فقط) "
            "دون اختراع أي رقم غير مذكور حرفياً:\n"
            f"{deterministic_text}"
        )
        payload = json.dumps(
            {
                "model": chosen_model,
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0.1, "num_predict": 140},
            }
        ).encode("utf-8")
        req = Request(
            f"{_OLLAMA_LOOPBACK_URL}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with _LOOPBACK_OPENER.open(req, timeout=4.0) as gen_resp:
            llm_out = str(json.loads(gen_resp.read().decode("utf-8")).get("response", "")).strip()

        if llm_out and verify_no_hallucinated_numbers(llm_out, allowed_nums):
            return {
                "source": f"LOCAL_OLLAMA ({chosen_model})",
                "hallucination_guard_passed": True,
                "advice_ar": llm_out,
            }
        return {
            "source": "DETERMINISTIC_FALLBACK (HALLUCINATION_BLOCKED)",
            "hallucination_guard_passed": False,
            "advice_ar": deterministic_text,
        }
    except Exception:
        return {
            "source": "DETERMINISTIC_SYMBOLIC_ENGINE",
            "hallucination_guard_passed": True,
            "advice_ar": deterministic_text,
        }
