"""اختبارات التوافق التام (1:1 Parity) بين محرك المتصفح client_engine.js ونواة Python الخلفية."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest

from src.core.ai_hybrid_detector import analyze_phishing_url_ml, score_password_markov_ml
from src.core.crypto_box import decrypt_text, encrypt_text
from src.core.optimizer_bnb import optimize_defense_plan
from src.core.password_tools import assess_password_strength
from src.core.presets import build_university_student_10_accounts
from src.core.shamir_sss import recover_secret_shamir, split_secret_shamir

_CLIENT_ENGINE_PATH = Path(__file__).resolve().parent.parent / "src" / "ui" / "static" / "client_engine.js"


def _run_client_engine_script(js_body: str) -> dict:
    if shutil.which("node") is None:
        pytest.skip("Node.js غير متوفر لتشغيل اختبار توافق المتصفح.")
    runner = f"""
const fs = require('fs');
globalThis.window = globalThis;
const code = fs.readFileSync({json.dumps(str(_CLIENT_ENGINE_PATH))}, 'utf8');
eval(code);
(async () => {{
  {js_body}
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"""
    proc = subprocess.run(
        ["node", "-e", runner],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def test_js_python_graph_and_ai_parity() -> None:
    g = build_university_student_10_accounts()
    py_std = optimize_defense_plan(g, budget_minutes=12, threat_mode="standard")
    py_aitm = optimize_defense_plan(g, budget_minutes=12, threat_mode="aitm_phishing")
    py_pw = assess_password_strength("Mohamed8686@")
    py_mk = score_password_markov_ml("Ahmed2004!")
    py_url = analyze_phishing_url_ml("https://paypa1-security-verify.xyz/login?urgent=otp")

    js_res = _run_client_engine_script(
        """
        const presets = ClientEngine.handleGet('/api/presets').presets;
        const std = await ClientEngine.handlePost('/api/analyze', {
          graph: presets.student_10.graph,
          budget_minutes: 12,
          threat_mode: 'standard'
        });
        const aitm = await ClientEngine.handlePost('/api/analyze', {
          graph: presets.student_10.graph,
          budget_minutes: 12,
          threat_mode: 'aitm_phishing'
        });
        const pw = await ClientEngine.handlePost('/api/password/assess', { sample: 'Mohamed8686@' });
        const tr = await ClientEngine.handlePost('/api/password/transform', { sample: 'Ahmed2004!', mode: 'smart_anchor' });
        const urlRes = await ClientEngine.handlePost('/api/ai/analyze-url', { text: 'https://paypa1-security-verify.xyz/login?urgent=otp' });
        console.log(JSON.stringify({
          std_before: std.before_graph.metrics.at_risk_count,
          std_after: std.after_graph.metrics.at_risk_count,
          std_min: std.plan.total_minutes_used,
          aitm_after: aitm.after_graph.metrics.at_risk_count,
          pw_bits: pw.assessment.estimated_log2_guesses,
          mk_pct: tr.ai_markov.human_likeness_pct,
          url_pct: urlRes.risk_score_pct,
          url_lvl: urlRes.risk_level
        }));
        """
    )

    assert js_res["std_before"] == py_std.before_metrics.at_risk_count
    assert js_res["std_after"] == py_std.after_metrics.at_risk_count
    assert js_res["std_min"] == py_std.total_minutes_used
    assert js_res["aitm_after"] == py_aitm.after_metrics.at_risk_count
    assert abs(js_res["pw_bits"] - py_pw.estimated_log2_guesses) <= 0.2
    assert abs(js_res["mk_pct"] - py_mk["human_likeness_pct"]) <= 0.2
    assert abs(js_res["url_pct"] - py_url["risk_score_pct"]) <= 0.2
    assert js_res["url_lvl"] == py_url["risk_level"]


def test_js_python_crypto_and_shamir_interoperability() -> None:
    secret_msg = "توافق-تشفير-شامير-جامعة-بورسعيد-2026"
    passphrase = "PSU#ParityKey!2026"

    py_enc = encrypt_text(secret_msg, passphrase)
    py_shamir = split_secret_shamir(secret_msg, threshold_k=2, total_n=3)
    py_shares_subset = [py_shamir["shares"][0]["token"], py_shamir["shares"][2]["token"]]

    js_res = _run_client_engine_script(
        f"""
        const decFromPy = await ClientEngine.handlePost('/api/crypto/text-decrypt', {{
          encrypted: {json.dumps(py_enc)},
          passphrase: {json.dumps(passphrase)}
        }});
        const encInJs = await ClientEngine.handlePost('/api/crypto/text-encrypt', {{
          plaintext: {json.dumps(secret_msg)},
          passphrase: {json.dumps(passphrase)}
        }});
        const shamirRecFromPy = await ClientEngine.handlePost('/api/crypto/shamir-recover', {{
          shares: {json.dumps(py_shares_subset)}
        }});
        const shamirSplitInJs = await ClientEngine.handlePost('/api/crypto/shamir-split', {{
          secret: {json.dumps(secret_msg)},
          k: 2,
          n: 3
        }});
        console.log(JSON.stringify({{
          dec_from_py: decFromPy.plaintext,
          enc_in_js: encInJs.encrypted,
          shamir_rec_from_py: shamirRecFromPy.secret,
          js_shares: shamirSplitInJs.shares.map(s => s.token)
        }}));
        """
    )

    assert js_res["dec_from_py"] == secret_msg
    assert decrypt_text(js_res["enc_in_js"], passphrase) == secret_msg
    assert js_res["shamir_rec_from_py"] == secret_msg
    rec_py = recover_secret_shamir([js_res["js_shares"][1], js_res["js_shares"][2]])
    assert rec_py["secret"] == secret_msg
