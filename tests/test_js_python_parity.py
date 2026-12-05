"""اختبارات التوافق التام (1:1 Parity) بين محرك المتصفح client_engine.js ونواة Python الخلفية."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest

from src.core.ai_hybrid_detector import analyze_phishing_url_ml, score_password_markov_ml
from src.core.crypto_box import CryptoBoxError, decrypt_text, encrypt_text
from src.core.optimizer_bnb import optimize_defense_plan
from src.core.password_tools import assess_password_strength
from src.core.pqc_mlkem768 import mlkem768_decapsulate, mlkem768_encapsulate, mlkem768_keygen
from src.core.presets import build_university_student_10_accounts
from src.core.shamir_sss import recover_secret_shamir, split_secret_shamir

_STATIC_DIR = Path(__file__).resolve().parent.parent / "src" / "ui" / "static"
_CLIENT_ENGINE_PATH = _STATIC_DIR / "client_engine.js"
_MLKEM_VENDOR_PATH = _STATIC_DIR / "vendor" / "mlkem768.min.js"


def _run_client_engine_script(js_body: str) -> dict:
    if shutil.which("node") is None:
        pytest.skip("Node.js غير متوفر لتشغيل اختبار توافق المتصفح.")
    runner = f"""
const fs = require('fs');
const {{ webcrypto }} = require('crypto');
globalThis.window = globalThis;
globalThis.crypto = webcrypto;
eval(fs.readFileSync({json.dumps(str(_MLKEM_VENDOR_PATH))}, 'utf8'));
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


def test_mlkem768_and_hybrid_pqc_parity() -> None:
    seed = bytes(range(64))
    msg = bytes(range(32))
    ek, dk = mlkem768_keygen(seed)
    ss_py, ct_py = mlkem768_encapsulate(ek, msg)
    assert mlkem768_decapsulate(dk, ct_py) == ss_py

    secret_msg = "ما-بعد-الكم-FIPS203-جامعة-بورسعيد-2026"
    passphrase = "HybridQuantum#Key!2026"
    py_hybrid_env = encrypt_text(secret_msg, passphrase, pqc_hybrid=True)
    py_env_obj = json.loads(py_hybrid_env)
    assert py_env_obj["alg"] == "ML-KEM-768+AES-256-GCM"
    assert py_env_obj["v"] == 2

    js_res = _run_client_engine_script(
        f"""
        const seed = Uint8Array.from(Buffer.from({json.dumps(seed.hex())}, 'hex'));
        const msg = Uint8Array.from(Buffer.from({json.dumps(msg.hex())}, 'hex'));
        const kp = NobleMLKEM.ml_kem768.keygen(seed);
        const enc = NobleMLKEM.ml_kem768.encapsulate(kp.publicKey, msg);
        const ssDec = NobleMLKEM.ml_kem768.decapsulate(enc.cipherText, kp.secretKey);

        const decPyHybrid = await ClientEngine.handlePost('/api/crypto/text-decrypt', {{
          encrypted: {json.dumps(py_hybrid_env)},
          passphrase: {json.dumps(passphrase)}
        }});
        const encJsHybrid = await ClientEngine.handlePost('/api/crypto/text-encrypt', {{
          plaintext: {json.dumps(secret_msg)},
          passphrase: {json.dumps(passphrase)},
          pqc_hybrid: true
        }});
        console.log(JSON.stringify({{
          ek_hex: Buffer.from(kp.publicKey).toString('hex'),
          dk_hex: Buffer.from(kp.secretKey).toString('hex'),
          ct_hex: Buffer.from(enc.cipherText).toString('hex'),
          ss_hex: Buffer.from(ssDec).toString('hex'),
          dec_py_hybrid: decPyHybrid.plaintext,
          enc_js_hybrid: encJsHybrid.encrypted
        }}));
        """
    )
    assert js_res["ek_hex"] == ek.hex()
    assert js_res["dk_hex"] == dk.hex()
    assert js_res["ct_hex"] == ct_py.hex()
    assert js_res["ss_hex"] == ss_py.hex()
    assert js_res["dec_py_hybrid"] == secret_msg
    assert decrypt_text(js_res["enc_js_hybrid"], passphrase) == secret_msg

    # التلاعب ببت واحد داخل الحزمة الهجينة يُرفض تشفيرياً
    tampered_obj = json.loads(py_hybrid_env)
    tampered_obj["ct"] = ("B" if tampered_obj["ct"][0] == "A" else "A") + tampered_obj["ct"][1:]
    with pytest.raises(CryptoBoxError):
        decrypt_text(json.dumps(tampered_obj), passphrase)


def test_trained_ml_metrics_and_feature_parity() -> None:
    pw_cases = ["Ahmed2004!", "X9$qK2!vP7#mL9@rZ4&w"]
    url_cases = [
        "https://student.psu.edu.eg/portal",
        "https://pаypal.com/login?verify=urgent",
        "https://xn--gogle-1ua.click/confirm",
        "تأكيد عاجل انستاباي عبر http://192.168.1.50/verify",
    ]
    for pw in pw_cases:
        py_mk = score_password_markov_ml(pw)
        js_mk = _run_client_engine_script(
            f"console.log(JSON.stringify(ClientEngine.scorePasswordMarkovML({json.dumps(pw)})));"
        )
        assert py_mk["model_metrics"] == js_mk["model_metrics"]
        assert abs(py_mk["human_likeness_pct"] - js_mk["human_likeness_pct"]) <= 0.2

    for u in url_cases:
        py_u = analyze_phishing_url_ml(u)
        js_u = _run_client_engine_script(
            f"console.log(JSON.stringify(ClientEngine.analyzePhishingUrlML({json.dumps(u)})));"
        )
        assert py_u["model_metrics"] == js_u["model_metrics"]
        assert abs(py_u["risk_score_pct"] - js_u["risk_score_pct"]) <= 0.2
        assert py_u["risk_level"] == js_u["risk_level"]
