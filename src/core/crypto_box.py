"""تشفير وفك تشفير خريطة الحسابات والنصوص بمعيار AES-256-GCM مع اشتقاق مفاتيح PBKDF2-HMAC-SHA256.

ضمانة عدم لمس الأسرار (Zero-Secret Policy):
- لا تخزّن خريطة الحسابات أي كلمات مرور حقيقية أو أكواد استرداد مصادقة ثنائية (2FA).
- يُستخدم التشفير لحماية خصوصية هيكل حسابات المستخدم على القرص أو لتشفير النصوص الشخصية العامة.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os

from src.core.graph_model import AccountGraph
from src.core.pqc_mlkem768 import mlkem768_decapsulate, mlkem768_encapsulate, mlkem768_keygen

PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32  # 256-bit AES key
PQC_DK_AAD = b"weakest-link-v2-pqc-dk"
PQC_MSG_AAD = b"weakest-link-v2-mlkem768-aes256gcm"
PQC_KDF_DOMAIN = b"WL-PQC-v1"

FORBIDDEN_SECRET_KEYS = frozenset(
    {"password", "raw_password", "secret", "totp_secret", "backup_codes", "recovery_codes", "2fa_codes"}
)


class CryptoBoxError(Exception):
    """خطأ واضح ومفهوم أثناء التشفير أو فك التشفير."""


def _load_aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return AESGCM
    except ImportError as exc:
        raise CryptoBoxError(
            "مكتبة cryptography غير مثبتة في هذه البيئة. شغّل النسخة التنفيذية المجمعة أو ثبّت المتطلبات."
        ) from exc


def _derive_key(passphrase: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    if not passphrase:
        raise CryptoBoxError("يرجى إدخال عبارة سرية غير فارغة للتشفير أو فك التشفير.")
    return hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        iterations,
        dklen=KEY_BYTES,
    )


def encrypt_text(plaintext: str, passphrase: str, pqc_hybrid: bool = False) -> str:
    """يشفّر نصاً باستخدام AES-256-GCM (أو هجين ML-KEM-768 + AES-256-GCM) ويعيد حزمة JSON/Base64."""
    if not plaintext:
        raise CryptoBoxError("النص المراد تشفيره فارغ.")
    AESGCM = _load_aesgcm()
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    k_pw = _derive_key(passphrase, salt, PBKDF2_ITERATIONS)

    if pqc_hybrid:
        ek, dk = mlkem768_keygen()
        k_pqc, kem_ct = mlkem768_encapsulate(ek)
        dk_nonce = os.urandom(NONCE_BYTES)
        dk_enc = AESGCM(k_pw).encrypt(dk_nonce, dk, PQC_DK_AAD)
        k_hybrid = hashlib.sha256(PQC_KDF_DOMAIN + k_pw + k_pqc).digest()
        ciphertext = AESGCM(k_hybrid).encrypt(nonce, plaintext.encode("utf-8"), PQC_MSG_AAD)
        envelope = {
            "v": 2,
            "alg": "ML-KEM-768+AES-256-GCM",
            "kdf": "PBKDF2-HMAC-SHA256+ML-KEM-768",
            "iter": PBKDF2_ITERATIONS,
            "salt": base64.b64encode(salt).decode("ascii"),
            "kem_pk": base64.b64encode(ek).decode("ascii"),
            "kem_ct": base64.b64encode(kem_ct).decode("ascii"),
            "dk_nonce": base64.b64encode(dk_nonce).decode("ascii"),
            "dk_enc": base64.b64encode(dk_enc).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ct": base64.b64encode(ciphertext).decode("ascii"),
        }
        return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))

    aad = b"weakest-link-v1-aes256gcm"
    ciphertext = AESGCM(k_pw).encrypt(nonce, plaintext.encode("utf-8"), aad)

    envelope = {
        "v": 1,
        "alg": "AES-256-GCM",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iter": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ciphertext).decode("ascii"),
    }
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))


def decrypt_text(encrypted_envelope: str, passphrase: str) -> str:
    """يفك تشفير حزمة AES-256-GCM أو ML-KEM-768+AES-256-GCM ويتحقق من عدم التلاعب وصحة العبارة السرية."""
    AESGCM = _load_aesgcm()
    try:
        envelope = json.loads(encrypted_envelope.strip())
        if not isinstance(envelope, dict):
            raise ValueError("Invalid envelope")
        alg = envelope.get("alg")
        if alg not in ("AES-256-GCM", "ML-KEM-768+AES-256-GCM"):
            raise ValueError("Unsupported alg")
        iterations = int(envelope["iter"])
        if iterations < 10_000 or iterations > 5_000_000:
            raise ValueError("Invalid iteration count")
        salt = base64.b64decode(envelope["salt"])
        nonce = base64.b64decode(envelope["nonce"])
        ciphertext = base64.b64decode(envelope["ct"])
        if alg == "ML-KEM-768+AES-256-GCM":
            kem_ct = base64.b64decode(envelope["kem_ct"])
            dk_nonce = base64.b64decode(envelope["dk_nonce"])
            dk_enc = base64.b64decode(envelope["dk_enc"])
    except Exception as exc:
        raise CryptoBoxError("صيغة النص المشفر تالفة أو غير مدعومة.") from exc

    k_pw = _derive_key(passphrase, salt, iterations)
    try:
        if alg == "ML-KEM-768+AES-256-GCM":
            dk = AESGCM(k_pw).decrypt(dk_nonce, dk_enc, PQC_DK_AAD)
            k_pqc = mlkem768_decapsulate(dk, kem_ct)
            k_hybrid = hashlib.sha256(PQC_KDF_DOMAIN + k_pw + k_pqc).digest()
            plain_bytes = AESGCM(k_hybrid).decrypt(nonce, ciphertext, PQC_MSG_AAD)
        else:
            aad = b"weakest-link-v1-aes256gcm"
            plain_bytes = AESGCM(k_pw).decrypt(nonce, ciphertext, aad)
    except Exception as exc:
        raise CryptoBoxError(
            "فشل فك التشفير: العبارة السرية غير صحيحة أو تم العبث بمحتوى البيانات المشفرة."
        ) from exc

    return plain_bytes.decode("utf-8")


def _assert_no_secrets_in_dict(obj: object) -> None:
    """يتحقق برمجياً من عدم تسرّب أي حقل يحمل اسم كلمة مرور أو كود 2FA داخل الخريطة."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_SECRET_KEYS:
                raise CryptoBoxError(f"رفض أمني: يُحظر تخزين الحقل الحساس ({k}) داخل ملف الخريطة.")
            _assert_no_secrets_in_dict(v)
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_secrets_in_dict(item)


def encrypt_graph_map(graph: AccountGraph, passphrase: str) -> str:
    """يشفّر خريطة الحسابات فقط (بدون أي كلمات مرور أو أكواد استرداد) بمعيار AES-256-GCM."""
    data = graph.to_dict()
    _assert_no_secrets_in_dict(data)
    raw_json = json.dumps(data, ensure_ascii=False)
    return encrypt_text(raw_json, passphrase)


def decrypt_graph_map(encrypted_content: str, passphrase: str) -> AccountGraph:
    """يفك تشفير ملف خريطة الحسابات ويعيد بناء كائن AccountGraph بأمان."""
    raw_json = decrypt_text(encrypted_content, passphrase)
    try:
        data = json.loads(raw_json)
    except Exception as exc:
        raise CryptoBoxError("محتوى ملف الخريطة بعد فك التشفير ليس بصيغة JSON صالحة.") from exc
    if not isinstance(data, dict):
        raise CryptoBoxError("بنية ملف الخريطة غير صالحة.")
    _assert_no_secrets_in_dict(data)
    try:
        return AccountGraph.from_dict(data)
    except Exception as exc:
        raise CryptoBoxError(f"تعذر قراءة بيانات الحسابات من الملف: {exc}") from exc
