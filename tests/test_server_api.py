"""اختبارات تكامل الخادم المحلي (http.server) وجميع مسارات الـ API والخيط الخلفي."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import json
import threading
import time
from urllib.request import ProxyHandler, Request, build_opener

from src.ui.local_server import WeakestLinkAppContext, make_handler

_NO_PROXY_OPENER = build_opener(ProxyHandler({}))


def _request_json(base_url: str, path: str, method: str = "GET", body: dict | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    with _NO_PROXY_OPENER.open(req, timeout=10) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def test_local_server_end_to_end() -> None:
    ctx = WeakestLinkAppContext()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(ctx))
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1. الصفحة الرئيسية
        with _NO_PROXY_OPENER.open(f"{base_url}/", timeout=5) as resp:
            html_text = resp.read().decode("utf-8")
            assert "الحلقة الأضعف" in html_text

        # 2. جلب السيناريوهات وتحليل سيناريو الطالب ذي الـ 10 حسابات
        presets = _request_json(base_url, "/api/presets")
        student_graph = presets["presets"]["student_10"]["graph"]
        analysis = _request_json(
            base_url,
            "/api/analyze",
            method="POST",
            body={"graph": student_graph, "budget_minutes": 12},
        )
        assert analysis["before_graph"]["metrics"]["at_risk_count"] == 10
        assert analysis["after_graph"]["metrics"]["at_risk_count"] < 10
        assert len(analysis["before_graph"]["cycles"]) == 1

        # 3. توليد وفحص وتحويل كلمة مرور + تحقق Lean 4
        gen = _request_json(base_url, "/api/password/generate", method="POST", body={"mode": "random", "length": 18})
        assert len(gen["generated"]) == 18
        assert gen["assessment"]["estimated_log2_guesses"] >= 70.0

        tr = _request_json(
            base_url,
            "/api/password/transform",
            method="POST",
            body={"sample": "Ahmed2004!", "mode": "smart_anchor"},
        )
        assert tr["before"]["estimated_log2_guesses"] < 30.0
        assert tr["after"]["estimated_log2_guesses"] >= 87.0
        assert tr["lean4_proof"]["lean4_verified"] is True
        assert tr["lean4_proof"]["theorems_proven"] == 12
        assert "ai_markov" in tr
        assert tr["ai_markov"]["human_likeness_pct"] > 50.0

        # 4. تشفير وفك تشفير الخريطة والنصوص
        enc_map = _request_json(
            base_url,
            "/api/crypto/map-encrypt",
            method="POST",
            body={"graph": student_graph, "passphrase": "TestKey#2026"},
        )
        dec_map = _request_json(
            base_url,
            "/api/crypto/map-decrypt",
            method="POST",
            body={"encrypted": enc_map["encrypted"], "passphrase": "TestKey#2026"},
        )
        assert len(dec_map["graph"]["nodes"]) == 10

        enc_txt = _request_json(
            base_url,
            "/api/crypto/text-encrypt",
            method="POST",
            body={"plaintext": "ملاحظة مشفرة", "passphrase": "Key123!"},
        )
        dec_txt = _request_json(
            base_url,
            "/api/crypto/text-decrypt",
            method="POST",
            body={"encrypted": enc_txt["encrypted"], "passphrase": "Key123!"},
        )
        assert dec_txt["plaintext"] == "ملاحظة مشفرة"

        # 4b. تجزئة شامير + محلل التصيّد AI
        split_res = _request_json(
            base_url,
            "/api/crypto/shamir-split",
            method="POST",
            body={"secret": "مفتاح-جامعة-بورسعيد-2026", "k": 2, "n": 3},
        )
        assert len(split_res["shares"]) == 3
        rec_res = _request_json(
            base_url,
            "/api/crypto/shamir-recover",
            method="POST",
            body={"shares": [split_res["shares"][0]["token"], split_res["shares"][2]["token"]]},
        )
        assert rec_res["secret"] == "مفتاح-جامعة-بورسعيد-2026"
        assert rec_res["lean4_proof"]["theorems_proven"] == 12

        ai_url = _request_json(
            base_url,
            "/api/ai/analyze-url",
            method="POST",
            body={"text": "https://paypa1-security-verify.xyz/login?urgent=otp"},
        )
        assert ai_url["risk_level"] == "danger"
        assert ai_url["risk_score_pct"] >= 65.0

        # 5. فحص الخيط الخلفي دون تجميد
        _request_json(base_url, "/api/verify/start", method="POST", body={"num_cases": 40})
        deadline = time.time() + 10.0
        final_snap = None
        while time.time() < deadline:
            snap = _request_json(base_url, "/api/verify/status")
            if not snap["running"] and snap["report"] is not None:
                final_snap = snap
                break
            time.sleep(0.05)

        assert final_snap is not None
        assert final_snap["report"]["completed_cases"] == 40
        assert final_snap["report"]["bnb_mismatches"] == 0
    finally:
        server.shutdown()
        server.server_close()
