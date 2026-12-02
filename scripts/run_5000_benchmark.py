"""سكريبت القياس الفعلي لسيناريو الـ 10 حسابات واختبار الـ 5,000 حالة مقابل الحل المرجعي المستقل.

يحفظ الأرقام المقاسة فعلياً في `reports/benchmark_results.json` دون أي تقديرات نظرية مسبقة.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import time

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.core.action_catalog import generate_candidate_actions
from src.core.independent_verifier import run_differential_verification
from src.core.optimizer_bnb import optimize_defense_plan
from src.core.presets import build_university_student_10_accounts


def main() -> None:
    print("=== 1. قياس سيناريو الطالب الجامعي الواقعي (10 حسابات) ===")
    student_graph = build_university_student_10_accounts()
    actions = generate_candidate_actions(student_graph)
    base_risk = student_graph.evaluate_risk()
    cycles = student_graph.find_recovery_cycles()
    print(f"عدد الحسابات: {student_graph.node_count} | عدد الإجراءات المولدة: {len(actions)}")
    print(
        f"قبل الخطة -> الحسابات المعرضة: {base_risk.at_risk_count}/{student_graph.node_count} | "
        f"أقصى انفجار منفرد: {base_risk.max_single_blast} | دورات مكتشفة: {len(cycles)}"
    )

    scenario_runs: list[dict[str, object]] = []
    for budget in (5, 10, 15, 20, 25, 30, 40):
        res = optimize_defense_plan(
            student_graph,
            budget_minutes=budget,
            candidates=actions,
            timeout_sec=1.5,
        )
        run_info = {
            "budget_minutes": budget,
            "at_risk_after": res.after_metrics.at_risk_count,
            "max_blast_after": res.after_metrics.max_single_blast,
            "minutes_used": res.total_minutes_used,
            "selected_count": len(res.selected_actions),
            "is_optimal": res.is_optimal,
            "timed_out": res.timed_out,
            "nodes_explored": res.nodes_explored,
            "elapsed_ms": round(res.elapsed_ms, 2),
        }
        scenario_runs.append(run_info)
        print(
            f"  ميزانية {budget:2d} د -> الهدف={res.objective_tuple} | "
            f"مضمون الأمثلية={res.is_optimal} | عقد البحث={res.nodes_explored:6d} | "
            f"الزمن={res.elapsed_ms:7.2f} ms"
        )

    print("\n=== 2. تشغيل اختبار الـ 5,000 حالة عشوائية (Warshall Oracle vs B&B vs Knapsack) ===")
    t0 = time.perf_counter()
    report = run_differential_verification(num_cases=5000, seed=20261209, max_actions=11)
    wall_s = time.perf_counter() - t0
    print(f"إجمالي الحالات المكتملة: {report.completed_cases}/{report.total_cases}")
    print(f"تطابق B&B مع الحل المرجعي المستقل: {report.bnb_exact_matches}/{report.completed_cases} (اختلافات={report.bnb_mismatches}, انتهاء مهلة={report.bnb_timeouts})")
    print(
        f"قصور 0-1 Knapsack الجمعي: {report.knapsack_suboptimal_cases}/{report.completed_cases} حالة "
        f"({report.knapsack_suboptimal_pct}%) — منها {report.knapsack_worse_at_risk_cases} حالة تركت حسابات معرّضة أكثر!"
    )
    print(f"زمن تشغيل الـ 5,000 حالة الكلي: {wall_s:.2f} ثانية")

    reports_dir = ROOT_DIR / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    out_path = reports_dir / "benchmark_results.json"
    output_payload = {
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "student_10_accounts_scenario": {
            "node_count": student_graph.node_count,
            "candidate_action_count": len(actions),
            "before_at_risk": base_risk.at_risk_count,
            "before_max_blast": base_risk.max_single_blast,
            "cycles_detected": len(cycles),
            "budget_runs": scenario_runs,
        },
        "differential_5000_benchmark": {
            "total_cases": report.total_cases,
            "completed_cases": report.completed_cases,
            "bnb_exact_matches": report.bnb_exact_matches,
            "bnb_mismatches": report.bnb_mismatches,
            "bnb_timeouts": report.bnb_timeouts,
            "knapsack_suboptimal_cases": report.knapsack_suboptimal_cases,
            "knapsack_worse_at_risk_cases": report.knapsack_worse_at_risk_cases,
            "knapsack_suboptimal_pct": report.knapsack_suboptimal_pct,
            "elapsed_ms": report.elapsed_ms,
        },
    }
    out_path.write_text(json.dumps(output_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nتم حفظ التقرير المقاس في: {out_path}")

    if report.bnb_mismatches > 0:
        sys.exit(2)


if __name__ == "__main__":
    main()
