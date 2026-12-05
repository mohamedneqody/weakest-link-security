"""خادم محلي خفيف مبني بالكامل على مكتبة بايثون القياسية (http.server) لخدمة الواجهة التفاعلية.

يعمل محلياً 100% على 127.0.0.1 فقط (Offline Zero-Upload)، ويدعم التشغيل من المصدر أو من حزمة PyInstaller --onedir.
"""

from __future__ import annotations

from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
from typing import Any
from urllib.parse import urlparse
import webbrowser

from src.core.action_catalog import generate_candidate_actions
from src.core.ai_hybrid_detector import analyze_phishing_url_ml, score_password_markov_ml
from src.core.audit_exporter import export_executive_audit_html, export_sarif_report
from src.core.checklist_exporter import export_action_checklist_html, export_action_checklist_txt
from src.core.crypto_box import (
    CryptoBoxError,
    decrypt_graph_map,
    decrypt_text,
    encrypt_graph_map,
    encrypt_text,
)
from src.core.graph_model import AccountGraph, ThreatMode
from src.core.independent_verifier import DifferentialVerificationReport, run_differential_verification
from src.core.lean_bridge import certify_password_upgrade_with_lean4, certify_plan_with_lean4
from src.core.optimizer_bnb import OptimizationResult, optimize_defense_plan
from src.core.password_tools import (
    assess_password_strength,
    generate_memorable_passphrase,
    generate_secure_password,
    transform_weak_password,
)
from src.core.presets import build_compact_demo_6_accounts, build_university_student_10_accounts
from src.core.shamir_sss import ShamirError, recover_secret_shamir, split_secret_shamir
from src.core.sovereign_advisor import generate_sovereign_advice
from src.core.target_shield import analyze_target_shield


def resolve_static_dir() -> Path:
    """يحدد مسار ملفات الواجهة الثابتة سواء عند التشغيل من المصدر أو داخل PyInstaller."""
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
        candidate = base / "src" / "ui" / "static"
        if candidate.exists():
            return candidate
    return Path(__file__).resolve().parent / "static"


class VerificationJobState:
    """يدير تشغيل فحص الـ 300 حالة في خيط خلفي مستقل دون تجميد الواجهة."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.running: bool = False
        self.cancel_requested: bool = False
        self.completed: int = 0
        self.total: int = 300
        self.report: dict[str, Any] | None = None
        self.error: str | None = None

    def start(self, num_cases: int = 300) -> bool:
        with self._lock:
            if self.running:
                return False
            self.running = True
            self.cancel_requested = False
            self.completed = 0
            self.total = max(10, min(num_cases, 1000))
            self.report = None
            self.error = None

        thread = threading.Thread(target=self._worker, args=(self.total,), daemon=True)
        thread.start()
        return True

    def request_cancel(self) -> None:
        with self._lock:
            if self.running:
                self.cancel_requested = True

    def _on_progress(self, done: int, total: int) -> None:
        with self._lock:
            self.completed = done
            self.total = total

    def _is_cancelled(self) -> bool:
        with self._lock:
            return self.cancel_requested

    def _worker(self, num_cases: int) -> None:
        try:
            rep: DifferentialVerificationReport = run_differential_verification(
                num_cases=num_cases,
                seed=20261209,
                max_actions=10,
                progress_callback=self._on_progress,
                cancel_check=self._is_cancelled,
            )
            with self._lock:
                self.completed = rep.completed_cases
                self.report = asdict(rep)
                self.running = False
        except Exception as exc:  # pragma: no cover
            with self._lock:
                self.error = str(exc)
                self.running = False

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "completed": self.completed,
                "total": self.total,
                "report": self.report,
                "error": self.error,
            }


def build_analysis_response(
    graph: AccountGraph,
    budget_minutes: int,
    threat_mode: ThreatMode = "standard",
    use_ollama: bool = False,
) -> dict[str, Any]:
    """يجمع كل بيانات التحليل والجراف والشهادة الرسمية والتقارير في استجابة JSON موحدة."""
    candidates = generate_candidate_actions(graph, threat_mode=threat_mode)
    opt: OptimizationResult = optimize_defense_plan(
        graph,
        budget_minutes=budget_minutes,
        candidates=candidates,
        timeout_sec=1.5,
        threat_mode=threat_mode,
    )
    cycles_before = graph.find_recovery_cycles()
    cycles_after = opt.after_graph.find_recovery_cycles()

    waves_before = {
        n.node_id: [asdict(w) for w in graph.cascade_waves(n.node_id)]
        for n in graph.nodes
    }
    waves_after = {
        n.node_id: [asdict(w) for w in opt.after_graph.cascade_waves(n.node_id)]
        for n in opt.after_graph.nodes
    }

    before_edges_set = {(e.source_id, e.target_id) for e in graph.edges}
    after_edges_set = {(e.source_id, e.target_id) for e in opt.after_graph.edges}
    severed_edges = [
        {"source_id": s, "target_id": t}
        for (s, t) in sorted(before_edges_set - after_edges_set)
    ]

    target_shields = {
        n.node_id: asdict(analyze_target_shield(graph, n.node_id, threat_mode=threat_mode))
        for n in graph.nodes
    }
    lean_cert = certify_plan_with_lean4(opt, threat_mode=threat_mode)
    advisor = generate_sovereign_advice(
        graph,
        opt,
        threat_mode=threat_mode,
        try_local_ollama=use_ollama,
    )
    exec_html = export_executive_audit_html(
        graph,
        opt,
        lean_cert,
        str(advisor["advice_ar"]),
        threat_mode=threat_mode,
    )
    sarif_json = export_sarif_report(graph, opt, lean_cert, threat_mode=threat_mode)

    return {
        "threat_mode": threat_mode,
        "lean_certification": lean_cert,
        "sovereign_advisor": advisor,
        "executive_report_html": exec_html,
        "sarif_json": sarif_json,
        "target_shields": target_shields,
        "before_graph": {
            "nodes": [
                {
                    **asdict(n),
                    "is_exposed_entry": n.is_exposed_entry(threat_mode),
                    "exposure_reason_ar": n.exposure_reason_ar(threat_mode),
                }
                for n in graph.nodes
            ],
            "edges": [asdict(e) for e in graph.edges],
            "metrics": asdict(opt.before_metrics),
            "cycles": [asdict(c) for c in cycles_before],
            "waves": waves_before,
        },
        "after_graph": {
            "nodes": [
                {
                    **asdict(n),
                    "is_exposed_entry": n.is_exposed_entry(threat_mode),
                    "exposure_reason_ar": n.exposure_reason_ar(threat_mode),
                }
                for n in opt.after_graph.nodes
            ],
            "edges": [asdict(e) for e in opt.after_graph.edges],
            "severed_edges": severed_edges,
            "metrics": asdict(opt.after_metrics),
            "cycles": [asdict(c) for c in cycles_after],
            "waves": waves_after,
        },
        "plan": {
            "budget_minutes": opt.budget_minutes,
            "total_minutes_used": opt.total_minutes_used,
            "candidate_count": len(candidates),
            "is_optimal": opt.is_optimal,
            "timed_out": opt.timed_out,
            "nodes_explored": opt.nodes_explored,
            "elapsed_ms": round(opt.elapsed_ms, 2),
            "annotated_actions": [
                {
                    "action": asdict(item.action),
                    "reason_kind": item.reason_kind,
                    "reason_ar": item.reason_ar,
                }
                for item in opt.annotated_actions
            ],
        },
        "checklist_html": export_action_checklist_html(graph, opt),
        "checklist_txt": export_action_checklist_txt(graph, opt),
    }


class WeakestLinkAppContext:
    """الحالة المشتركة للخادم المحلي."""

    def __init__(self) -> None:
        self.static_dir = resolve_static_dir()
        self.verifier_job = VerificationJobState()


def make_handler(ctx: WeakestLinkAppContext) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # كتم السجلات الروتينية للحفاظ على نظافة الطرفية
            return

        def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 2_000_000:
                raise ValueError("حجم الطلب غير صالح.")
            body = self.rfile.read(length).decode("utf-8")
            parsed = json.loads(body)
            if not isinstance(parsed, dict):
                raise ValueError("يجب أن يكون جسم الطلب كائن JSON.")
            return parsed

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            route = parsed.path

            if route == "/api/presets":
                student_10 = build_university_student_10_accounts()
                compact_6 = build_compact_demo_6_accounts()
                self._send_json(
                    {
                        "presets": {
                            "student_10": {
                                "label": "سيناريو طالب جامعي واقعي (10 حسابات — شامل دورة ومسارات متوازية)",
                                "graph": student_10.to_dict(),
                                "default_budget": 12,
                            },
                            "compact_6": {
                                "label": "سيناريو العرض السريع (6 حسابات مبسّطة)",
                                "graph": compact_6.to_dict(),
                                "default_budget": 10,
                            },
                        }
                    }
                )
                return

            if route == "/api/verify/status":
                self._send_json(ctx.verifier_job.snapshot())
                return

            # خدمة الملفات الثابتة
            rel = "index.html" if route in ("/", "/index.html") else route.lstrip("/")
            target = (ctx.static_dir / rel).resolve()
            if not str(target).startswith(str(ctx.static_dir.resolve())) or not target.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "File not found")
                return

            mime, _ = mimetypes.guess_type(str(target))
            ctype = mime or "application/octet-stream"
            if ctype.startswith(("text/", "application/javascript", "application/json", "image/svg")):
                ctype += "; charset=utf-8"
            content = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def do_POST(self) -> None:  # noqa: N802
            route = urlparse(self.path).path
            try:
                if route == "/api/analyze":
                    body = self._read_json_body()
                    graph_dict = body.get("graph")
                    if not isinstance(graph_dict, dict):
                        raise ValueError("حقل graph مفقود.")
                    budget = max(0, min(int(body.get("budget_minutes", 10)), 180))
                    raw_tm = str(body.get("threat_mode", "standard"))
                    threat_mode: ThreatMode = (
                        "aitm_phishing" if raw_tm == "aitm_phishing" else "standard"
                    )
                    use_ollama = bool(body.get("use_ollama", False))
                    graph = AccountGraph.from_dict(graph_dict)
                    self._send_json(
                        build_analysis_response(
                            graph,
                            budget,
                            threat_mode=threat_mode,
                            use_ollama=use_ollama,
                        )
                    )
                    return

                if route == "/api/password/assess":
                    body = self._read_json_body()
                    sample = str(body.get("sample", ""))
                    res = assess_password_strength(sample)
                    self._send_json({"assessment": asdict(res)})
                    return

                if route == "/api/password/generate":
                    body = self._read_json_body()
                    mode = str(body.get("mode", "random"))
                    if mode == "passphrase":
                        words = max(3, min(int(body.get("words", 4)), 7))
                        generated = generate_memorable_passphrase(num_words=words)
                    else:
                        length = max(8, min(int(body.get("length", 16)), 64))
                        generated = generate_secure_password(
                            length=length,
                            use_upper=bool(body.get("use_upper", True)),
                            use_digits=bool(body.get("use_digits", True)),
                            use_symbols=bool(body.get("use_symbols", True)),
                        )
                    assessment = assess_password_strength(generated)
                    self._send_json({"generated": generated, "assessment": asdict(assessment)})
                    return

                if route == "/api/password/transform":
                    body = self._read_json_body()
                    sample = str(body.get("sample", ""))
                    mode = str(body.get("mode", "smart_anchor"))
                    res = transform_weak_password(sample, mode=mode)
                    before_obj = res["before"]
                    after_obj = res["after"]
                    lean_pw = certify_password_upgrade_with_lean4(
                        before_obj.estimated_log2_guesses,  # type: ignore[attr-defined]
                        after_obj.estimated_log2_guesses,  # type: ignore[attr-defined]
                    )
                    self._send_json(
                        {
                            "before": asdict(before_obj),
                            "upgraded_password": res["upgraded_password"],
                            "after": asdict(after_obj),
                            "anchor_kept": res["anchor_kept"],
                            "csprng_added": res["csprng_added"],
                            "steps_ar": res["steps_ar"],
                            "lean4_proof": lean_pw,
                            "ai_markov": score_password_markov_ml(sample),
                        }
                    )
                    return

                if route == "/api/crypto/map-encrypt":
                    body = self._read_json_body()
                    graph_dict = body.get("graph")
                    if not isinstance(graph_dict, dict):
                        raise ValueError("بيانات الخريطة غير صالحة.")
                    passphrase = str(body.get("passphrase", ""))
                    graph = AccountGraph.from_dict(graph_dict)
                    encrypted = encrypt_graph_map(graph, passphrase)
                    self._send_json({"encrypted": encrypted})
                    return

                if route == "/api/crypto/map-decrypt":
                    body = self._read_json_body()
                    encrypted = str(body.get("encrypted", ""))
                    passphrase = str(body.get("passphrase", ""))
                    graph = decrypt_graph_map(encrypted, passphrase)
                    self._send_json({"graph": graph.to_dict()})
                    return

                if route == "/api/crypto/text-encrypt":
                    body = self._read_json_body()
                    plaintext = str(body.get("plaintext", ""))
                    passphrase = str(body.get("passphrase", ""))
                    pqc_hybrid = bool(body.get("pqc_hybrid", False))
                    self._send_json({"encrypted": encrypt_text(plaintext, passphrase, pqc_hybrid=pqc_hybrid)})
                    return

                if route == "/api/crypto/text-decrypt":
                    body = self._read_json_body()
                    encrypted = str(body.get("encrypted", ""))
                    passphrase = str(body.get("passphrase", ""))
                    self._send_json({"plaintext": decrypt_text(encrypted, passphrase)})
                    return

                if route == "/api/crypto/shamir-split":
                    body = self._read_json_body()
                    secret_txt = str(body.get("secret", ""))
                    k = int(body.get("k", 2))
                    n = int(body.get("n", 3))
                    self._send_json(split_secret_shamir(secret_txt, threshold_k=k, total_n=n))
                    return

                if route == "/api/crypto/shamir-recover":
                    body = self._read_json_body()
                    shares = body.get("shares")
                    if not isinstance(shares, list):
                        raise ValueError("يجب إرسال قائمة حصص صالحة.")
                    self._send_json(recover_secret_shamir([str(s) for s in shares]))
                    return

                if route == "/api/ai/analyze-url":
                    body = self._read_json_body()
                    text = str(body.get("text", ""))
                    self._send_json(analyze_phishing_url_ml(text))
                    return

                if route == "/api/verify/start":
                    body = self._read_json_body() if int(self.headers.get("Content-Length", "0")) > 0 else {}
                    cases = int(body.get("num_cases", 300))
                    started = ctx.verifier_job.start(num_cases=cases)
                    self._send_json({"started": started, "status": ctx.verifier_job.snapshot()})
                    return

                if route == "/api/verify/cancel":
                    ctx.verifier_job.request_cancel()
                    self._send_json({"status": ctx.verifier_job.snapshot()})
                    return

                self._send_json({"error": "مسار غير موجود."}, status=HTTPStatus.NOT_FOUND)
            except (CryptoBoxError, ShamirError) as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)

    return Handler


def find_free_port(preferred: int = 8765) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", preferred)) != 0:
            return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def open_app_window(url: str) -> None:
    """يفتح نافذة تطبيق مستقلة أنيقة عبر Microsoft Edge (--app) إن وجد، وإلا يفتح المتصفح الافتراضي."""
    edge_candidates = [
        shutil.which("msedge"),
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    edge_bin = next((p for p in edge_candidates if p and Path(p).exists()), None)
    if edge_bin:
        try:
            subprocess.Popen(
                [edge_bin, f"--app={url}", "--window-size=1400,900"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return
        except Exception:
            pass
    webbrowser.open(url)


def _safe_print(msg: str) -> None:
    if sys.stdout is None:
        return
    try:
        print(msg, flush=True)
    except UnicodeEncodeError:
        sys.stdout.buffer.write((msg + "\n").encode("utf-8", errors="replace"))
        sys.stdout.flush()


def run_server(port: int | None = None, launch_browser: bool = True) -> None:
    chosen_port = port if port is not None else find_free_port(8765)
    ctx = WeakestLinkAppContext()
    server = ThreadingHTTPServer(("127.0.0.1", chosen_port), make_handler(ctx))
    url = f"http://127.0.0.1:{chosen_port}"
    _safe_print("=" * 64)
    _safe_print("Weakest Link | أداة «الحلقة الأضعف» لتأمين شبكة استرداد الحسابات")
    _safe_print(f"Offline Local URL: {url}")
    _safe_print("Press Ctrl+C to stop the application.")
    _safe_print("=" * 64)
    if launch_browser:
        threading.Timer(0.35, open_app_window, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        _safe_print("\nStopped local server.")
    finally:
        server.server_close()
