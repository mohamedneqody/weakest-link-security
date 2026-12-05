"""اختبارات شاملة لمخرجات الصفحات الأربع وسلامة عناصر DOM وملفات الدليل والأصول."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from src.core.ai_hybrid_detector import analyze_phishing_url_ml
from src.core.audit_exporter import export_executive_audit_html, export_sarif_report
from src.core.crypto_box import CryptoBoxError, _assert_no_secrets_in_dict, encrypt_graph_map
from src.core.graph_model import AccountGraph, AccountNode
from src.core.lean_bridge import certify_plan_with_lean4
from src.core.optimizer_bnb import optimize_defense_plan
from src.core.presets import build_university_student_10_accounts
from src.core.shamir_sss import recover_secret_shamir, split_secret_shamir
from src.core.sovereign_advisor import generate_sovereign_advice

_ROOT = Path(__file__).resolve().parent.parent
_STATIC_DIR = _ROOT / "src" / "ui" / "static"
_DOCS_DIR = _ROOT / "docs"


def _run_node(script_src: str) -> dict:
    if shutil.which("node") is None:
        pytest.skip("Node.js غير متوفر.")
    proc = subprocess.run(
        ["node", "-e", script_src],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def test_all_four_pages_outputs_and_arabic_phishing_parity() -> None:
    # الصفحة 2: شامير 4of6 وحراسة منع الأسرار في خزنة الخريطة
    split_46 = split_secret_shamir("PSU-Master-4of6", threshold_k=4, total_n=6)
    assert len(split_46["shares"]) == 6
    assert recover_secret_shamir([split_46["shares"][i]["token"] for i in (0, 2, 3, 5)])["secret"] == "PSU-Master-4of6"

    g = build_university_student_10_accounts()
    raw_dict = g.to_dict()
    raw_dict["password"] = "secret123"
    with pytest.raises(CryptoBoxError):
        _assert_no_secrets_in_dict(raw_dict)
    assert "password" not in AccountGraph.from_dict(raw_dict).to_dict()
    _ = encrypt_graph_map(g, "MapKey#2026")

    # الصفحة 4: تصيّد عربي مع رابط مختصر + تقارير التصدير
    ar_phish = "تحويل فوري على انستاباي عبر https://bit.ly/urgent-confirm لتحديث بياناتك ومنع إيقاف البطاقة"
    py_ar = analyze_phishing_url_ml(ar_phish)
    assert py_ar["risk_level"] in ("warning", "danger")
    assert py_ar["risk_score_pct"] >= 50.0

    opt = optimize_defense_plan(g, budget_minutes=12, threat_mode="aitm_phishing")
    cert = certify_plan_with_lean4(opt, threat_mode="aitm_phishing")
    adv = generate_sovereign_advice(g, opt, threat_mode="aitm_phishing", try_local_ollama=False)
    sarif = json.loads(export_sarif_report(g, opt, cert, threat_mode="aitm_phishing"))
    assert sarif["version"] == "2.1.0"
    exec_html = export_executive_audit_html(g, opt, cert, str(adv["advice_ar"]), threat_mode="aitm_phishing")
    assert "LEAN4" in exec_html or "SHA256" in exec_html

    # اختبار مخرجات client_engine.js للصفحة 3 (CSV + سباق 60 حالة) والصفحة 4 (AI العربي + تصدير)
    js_out = _run_node(
        f"""
        const fs = require('fs');
        globalThis.window = globalThis;
        eval(fs.readFileSync({json.dumps(str(_STATIC_DIR / 'client_engine.js'))}, 'utf8'));
        (async () => {{
          const csvRes = await ClientEngine.scanBrowserPasswordsCsv(ClientEngine.getSampleChromeCsv(), false);
          const aiAr = await ClientEngine.handlePost('/api/ai/analyze-url', {{ text: {json.dumps(ar_phish)} }});
          const presets = ClientEngine.handleGet('/api/presets').presets;
          const analysis = await ClientEngine.handlePost('/api/analyze', {{
            graph: presets.student_10.graph,
            budget_minutes: 12,
            threat_mode: 'aitm_phishing'
          }});
          await ClientEngine.handlePost('/api/verify/start', {{ num_cases: 60 }});
          let snap = ClientEngine.handleGet('/api/verify/status');
          for (let i = 0; i < 60 && snap.running; i++) {{
            await new Promise(r => setTimeout(r, 40));
            snap = ClientEngine.handleGet('/api/verify/status');
          }}
          console.log(JSON.stringify({{
            csv_total: csvRes.summary.total_scanned,
            csv_reused: csvRes.summary.reused_accounts,
            csv_nodes: csvRes.generated_graph.nodes.length,
            ai_ar_pct: aiAr.risk_score_pct,
            ai_ar_lvl: aiAr.risk_level,
            sarif_ver: JSON.parse(analysis.sarif_json).version,
            race_running: snap.running,
            race_done: snap.report?.completed_cases,
            race_mismatches: snap.report?.bnb_mismatches
          }}));
        }})();
        """
    )
    assert js_out["csv_total"] == 8
    assert js_out["csv_reused"] >= 3
    assert js_out["csv_nodes"] == 9
    assert abs(js_out["ai_ar_pct"] - py_ar["risk_score_pct"]) <= 0.2
    assert js_out["ai_ar_lvl"] == py_ar["risk_level"]
    assert js_out["sarif_ver"] == "2.1.0"
    assert js_out["race_running"] is False
    assert js_out["race_done"] == 60
    assert js_out["race_mismatches"] == 0


def test_page3_svg_dynamic_layout_prevents_card_overlap() -> None:
    """يتحقق رياضياً من دالة computeLayeredPositions على شبكة مزدحمة بـ 10 عقد في طبقة واحدة."""
    app_src = (_STATIC_DIR / "app.js").read_text(encoding="utf-8")
    m = re.search(r"function computeLayeredPositions\(nodes, edges\) \{[\s\S]*?\n\}", app_src)
    assert m is not None
    fn_code = m.group(0)

    nodes = [{"node_id": "root"}] + [{"node_id": f"acc_{i}"} for i in range(10)]
    edges = [{"source_id": "root", "target_id": f"acc_{i}"} for i in range(10)]

    res = _run_node(
        f"""
        {fn_code}
        const layout = computeLayeredPositions({json.dumps(nodes)}, {json.dumps(edges)});
        const accYs = [];
        for (let i = 0; i < 10; i++) accYs.push(layout.pos.get('acc_' + i).y);
        accYs.sort((a, b) => a - b);
        let minGap = 9999;
        for (let i = 1; i < accYs.length; i++) minGap = Math.min(minGap, accYs[i] - accYs[i - 1]);
        console.log(JSON.stringify({{ height: layout.height, minGap }}));
        """
    )
    assert res["height"] > 480
    assert res["minGap"] > 70  # ارتفاع البطاقة cardH = 70px -> لا يمكن حدوث تراكب


def test_static_dom_ids_and_guide_assets_integrity() -> None:
    index_html = (_STATIC_DIR / "index.html").read_text(encoding="utf-8")
    app_js = (_STATIC_DIR / "app.js").read_text(encoding="utf-8")
    css_src = (_STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    guide_html = (_STATIC_DIR / "guide.html").read_text(encoding="utf-8")

    # التحقق أن كل ID ثابت يستهدفه app.js موجود فعلاً داخل index.html
    referenced_ids = set(re.findall(r'document\.getElementById\("([A-Za-z0-9_-]+)"\)', app_js))
    html_ids = set(re.findall(r'\bid="([A-Za-z0-9_-]+)"', index_html))
    missing = sorted(i for i in referenced_ids if i not in html_ids)
    assert not missing, f"معرّفات مفقودة في index.html: {missing}"

    # التحقق من أصول ML + PQC + QR في static وdocs وتوليد QR فعلي لحصة شامير
    for asset in (
        "trained_ml_weights.json",
        "vendor/mlkem768.min.js",
        "vendor/qrcode.min.js",
        "Weakest_Link_Project_Guide_PSU.docx",
    ):
        assert (_STATIC_DIR / asset).is_file(), f"ملف مفقود في static: {asset}"
        assert (_DOCS_DIR / asset).is_file(), f"ملف مفقود في docs: {asset}"

    qr_check = _run_node(
        f"""
        const fs = require('fs');
        eval(fs.readFileSync({json.dumps(str(_STATIC_DIR / 'vendor' / 'qrcode.min.js'))}, 'utf8'));
        const makeQR = QRCodeGen.default || QRCodeGen;
        const qr = makeQR(0, 'M');
        qr.addData('WL-SHAMIR-v1-2of3-1-deadbeef');
        qr.make();
        const svg = qr.createSvgTag(3, 1);
        console.log(JSON.stringify({{ hasSvg: svg.includes('<svg') && svg.includes('</svg>'), len: svg.length }}));
        """
    )
    assert qr_check["hasSvg"] is True and qr_check["len"] > 500
    assert "edgePulseFlow" in css_src
    assert "white-space: nowrap" in css_src

    # التحقق من وجود كافة صور وأصول guide.html في كلٍ من static وdocs
    for img_src in re.findall(r'<img\s+src="\.\/([^"]+)"', guide_html):
        assert (_STATIC_DIR / img_src).is_file(), f"صورة مفقودة في static: {img_src}"
        assert (_DOCS_DIR / img_src).is_file(), f"صورة مفقودة في docs: {img_src}"

    assert "6 نظريات" not in guide_html
    assert "النظريات العشر" not in guide_html
    assert "openInAppPrintPreview" in app_js
    assert 'id="printPreviewModal"' in index_html


def test_print_modal_map_import_and_cancel_verify() -> None:
    """يتحقق من استيراد الخريطة المشفرة (.wlmap.enc) وإلغاء سباق التحقق في ClientEngine."""
    g = build_university_student_10_accounts()
    js_out = _run_node(
        f"""
        const fs = require('fs');
        const {{ webcrypto }} = require('crypto');
        globalThis.window = globalThis;
        globalThis.crypto = webcrypto;
        eval(fs.readFileSync({json.dumps(str(_STATIC_DIR / 'client_engine.js'))}, 'utf8'));
        (async () => {{
          const enc = await ClientEngine.handlePost('/api/crypto/map-encrypt', {{
            graph: {json.dumps(g.to_dict())},
            passphrase: 'MapImport#2026'
          }});
          const dec = await ClientEngine.handlePost('/api/crypto/map-decrypt', {{
            encrypted: enc.encrypted,
            passphrase: 'MapImport#2026'
          }});
          await ClientEngine.handlePost('/api/verify/start', {{ num_cases: 300 }});
          const cancelRes = await ClientEngine.handlePost('/api/verify/cancel', {{}});
          await new Promise(r => setTimeout(r, 80));
          const finalSnap = ClientEngine.handleGet('/api/verify/status');
          console.log(JSON.stringify({{
            importedNodes: dec.graph.nodes.length,
            cancelSignal: Boolean(cancelRes.status?.cancel),
            runningAfterCancel: Boolean(finalSnap.running),
            cancelledReport: Boolean(finalSnap.report?.cancelled)
          }}));
        }})();
        """
    )
    assert js_out["importedNodes"] == len(g.nodes)
    assert js_out["cancelSignal"] is True
    assert js_out["runningAfterCancel"] is False
    assert js_out["cancelledReport"] is True
