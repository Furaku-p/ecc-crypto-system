"""
bank_service.py
Lapisan Layanan Bank Nusantara Berbasis Kriptografi Kurva Eliptik (ECC):
- Autentikasi & manajemen kunci pengguna (PBKDF2-HMAC-SHA256 + pasangan kunci ECC)
- Brankas sengketa ATM zero-plaintext (ECC ElGamal untuk kode pendek + enkripsi terautentikasi)
- Berbagi kasus lintas pengguna (ECDH shared session key + approve/unlock/revoke)
- Penandatanganan & verifikasi PDF (ECDSA SHA-256 + deteksi manipulasi konten)
"""

import base64
import hashlib
import hmac
import io
import json
import secrets
import time
from datetime import datetime, timezone

from pypdf import PdfReader, PdfWriter
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

import ecc_core
import ecc_elgamal
import ecdh
import ecdsa

# ----------------------------------------------------------------------------
# Konstanta Domain ECC Bank Nusantara & Parameter Keamanan
# ----------------------------------------------------------------------------
BANK_ECC_DOMAIN = dict(ecc_core.STANDARD_CURVES["E_10007"])
NIST_P256_DOMAIN = dict(ecc_core.STANDARD_CURVES["NIST_P256"])

# Rekomendasi OWASP Password Storage Cheat Sheet: minimal 600.000 iterasi PBKDF2-HMAC-SHA256
PBKDF2_ITERATIONS = 600000
PDF_SIGNATURE_META_KEY = "/ECC_Signature"
PDF_SIGN_DOMAIN_TAG = "BANK-NUSANTARA-PDF-ECDSA-v1"
VAULT_KEY_DOMAIN_TAG = b"BANK-NUSANTARA-VAULT-KEY-v1"
MIN_DISPUTED_AMOUNT_IDR = 50000


# ----------------------------------------------------------------------------
# Utilitas Waktu, Sidik Jari Kunci & Autentikasi Pengguna
# ----------------------------------------------------------------------------
def utc_now_iso() -> str:
    """Mengembalikan stempel waktu UTC format ISO-8601 yang ringkas."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def compute_public_key_fingerprint(Q: tuple[int, int]) -> str:
    """
    Menghitung sidik jari SHA-256 ringkas (16 karakter heksadesimal berkelompok)
    dari koordinat kunci publik ECC Q = (x, y).
    """
    if Q is None or len(Q) != 2:
        raise ValueError("Kunci publik Q tidak valid untuk perhitungan sidik jari.")
    raw = f"ECC-Q:{Q[0]}:{Q[1]}".encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest().upper()[:16]
    return " ".join(digest[i : i + 4] for i in range(0, 16, 4))


def hash_password(password: str, salt_hex: str = None) -> tuple[str, str]:
    """Menurunkan hash kata sandi menggunakan PBKDF2-HMAC-SHA256 dengan salt acak 16-byte."""
    if not isinstance(password, str) or len(password) < 4:
        raise ValueError("Kata sandi minimal terdiri dari 4 karakter.")
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return derived.hex(), salt.hex()


def verify_password(password: str, password_hash: str, salt_hex: str) -> bool:
    """Memverifikasi kecocokan kata sandi secara constant-time terhadap hash PBKDF2 tersimpan."""
    if not isinstance(password, str) or not password:
        return False
    salt = bytes.fromhex(salt_hex)
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    ).hex()
    return hmac.compare_digest(candidate, password_hash)


def derive_user_vault_key(d: int, salt_hex: str) -> str:
    """
    Menurunkan kunci simetris brankas 32-byte (heksadesimal) khusus pengguna
    dari kunci privat ECC awal d dan salt akun melalui SHA-256.
    """
    material = VAULT_KEY_DOMAIN_TAG + f"|d={d}|salt={salt_hex}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def create_user_record(
    username: str,
    full_name: str,
    password: str,
    role: str = "Nasabah",
    domain: dict = None,
    preferred_d: int = None,
) -> dict:
    """
    Mendaftarkan akun pengguna Bank Nusantara baru beserta pasangan kunci ECC (d, Q),
    sidik jari publik, hash kata sandi PBKDF2, dan kunci brankas terderivasi.
    Jika preferred_d diisi, harus memenuhi 1 <= preferred_d <= n - 1.
    """
    dom = domain or BANK_ECC_DOMAIN
    clean_user = username.strip().lower()
    clean_name = full_name.strip()

    if len(clean_user) < 3 or not all(c.isalnum() or c == "_" for c in clean_user):
        raise ValueError("Username minimal 3 karakter alfanumerik atau garis bawah (_).")
    if not clean_name:
        raise ValueError("Nama lengkap tidak boleh kosong.")

    pw_hash, salt_hex = hash_password(password)
    keypair = ecdh.generate_keypair(
        dom["p"], dom["a"], dom["b"], dom["G"], dom["n"], preferred_d=preferred_d
    )
    fingerprint = compute_public_key_fingerprint(keypair["Q"])
    vault_key = derive_user_vault_key(keypair["d"], salt_hex)

    return {
        "username": clean_user,
        "full_name": clean_name,
        "role": role,
        "password_hash": pw_hash,
        "salt_hex": salt_hex,
        "d": keypair["d"],
        "Q": keypair["Q"],
        "fingerprint": fingerprint,
        "vault_key": vault_key,
        "created_at": utc_now_iso(),
    }


def register_user(
    store: dict,
    username: str,
    full_name: str,
    password: str,
    role: str = "Nasabah",
    preferred_d: int = None,
) -> dict:
    """Menambahkan pengguna baru ke store Bank Nusantara dengan pemeriksaan duplikasi username."""
    clean_user = username.strip().lower()
    if clean_user in store["users"]:
        raise ValueError(f"Username '{clean_user}' sudah terdaftar di Bank Nusantara.")
    record = create_user_record(
        clean_user,
        full_name,
        password,
        role=role,
        domain=store["domain"],
        preferred_d=preferred_d,
    )
    store["users"][clean_user] = record
    return record


def authenticate_user(store: dict, username: str, password: str) -> dict:
    """Memvalidasi kredensial login pengguna dan mengembalikan profil sesi aktif."""
    clean_user = username.strip().lower()
    user = store["users"].get(clean_user)
    if not user or not verify_password(password, user["password_hash"], user["salt_hex"]):
        raise ValueError("Username atau kata sandi tidak valid.")
    return user


def rotate_user_ecc_keypair(
    store: dict,
    username: str,
    preferred_d: int = None,
) -> dict:
    """
    Memperbarui pasangan kunci ECC (d, Q) pengguna (acak atau nilai manual preferred_d).
    Otomatis menurunkan ulang vault_key baru serta mengenkripsi ulang seluruh ciphertext
    brankas milik pengguna (encrypted_fields, encrypted_pdf, dan pasangan titik ECC ElGamal
    STAN) agar kunci lama tidak lagi dapat membuka brankas, sementara tanda tangan PDF lama
    tetap terikat pada kunci publik lama untuk demonstrasi rotasi kunci.
    """
    user = store["users"].get(username)
    if not user:
        raise ValueError(f"Pengguna '{username}' tidak ditemukan.")

    dom = store["domain"]
    old_d = user["d"]
    old_vault_key = user["vault_key"]
    kp = ecdh.generate_keypair(
        dom["p"], dom["a"], dom["b"], dom["G"], dom["n"], preferred_d=preferred_d
    )
    new_vault_key = derive_user_vault_key(kp["d"], user["salt_hex"])

    # Enkripsi ulang seluruh aset brankas milik pengguna ke kunci baru (vault_key & Q baru)
    for vault_rec in store["cases"].values():
        if vault_rec["owner_username"] == username:
            dec_fields = ecdh.decrypt_message(vault_rec["encrypted_fields"], old_vault_key)
            if not dec_fields["is_valid"]:
                raise ValueError(f"Gagal memigrasi field kasus {vault_rec['case_id']}: {dec_fields['message']}")
            dec_pdf = ecdh.decrypt_message(vault_rec["encrypted_pdf"], old_vault_key)
            if not dec_pdf["is_valid"]:
                raise ValueError(f"Gagal memigrasi PDF kasus {vault_rec['case_id']}: {dec_pdf['message']}")
            stan_plain = ecc_elgamal.decrypt_text(
                vault_rec["stan_elgamal_pairs"],
                old_d,
                dom["p"],
                dom["a"],
                dom["b"],
                dom["n"],
            )["plaintext"]
            re_enc = ecc_elgamal.encrypt_text(
                stan_plain,
                kp["Q"],
                dom["p"],
                dom["a"],
                dom["b"],
                dom["G"],
                dom["n"],
            )
            vault_rec["encrypted_fields"] = ecdh.encrypt_message(dec_fields["plaintext"], new_vault_key)
            vault_rec["encrypted_pdf"] = ecdh.encrypt_message(dec_pdf["plaintext"], new_vault_key)
            vault_rec["stan_elgamal_pairs"] = re_enc["cipher_pairs"]
            vault_rec["stan_elgamal_records"] = re_enc["records"]

    user["d"] = kp["d"]
    user["Q"] = kp["Q"]
    user["vault_key"] = new_vault_key
    user["fingerprint"] = compute_public_key_fingerprint(kp["Q"])
    return user


# ----------------------------------------------------------------------------
# Pembuatan, Penandatanganan & Verifikasi PDF (ECDSA SHA-256)
# ----------------------------------------------------------------------------
def generate_dispute_pdf(case_summary: dict) -> bytes:
    """
    Membuat dokumen PDF 1 halaman resmi Bank Nusantara (Surat Pernyataan Sengketa ATM)
    menggunakan ReportLab agar siap ditandatangani dan diverifikasi dengan ECDSA.
    """
    buffer = io.BytesIO()
    c = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4

    # Header dokumen
    c.setFillColorRGB(0.11, 0.23, 0.54)
    c.rect(0, height - 90, width, 90, fill=1, stroke=0)
    c.setFillColorRGB(1, 1, 1)
    c.setFont("Helvetica-Bold", 18)
    c.drawString(48, height - 45, "BANK NUSANTARA — SURAT PERNYATAAN SENGKETA ATM")
    c.setFont("Helvetica", 10)
    c.drawString(
        48,
        height - 68,
        "Dokumen Bukti e-KYC & Sengketa Transaksi | Perlindungan Data UU PDP No. 27/2022",
    )

    # Isi dokumen
    c.setFillColorRGB(0.1, 0.1, 0.1)
    y = height - 130
    lines = [
        ("ID Kasus", str(case_summary.get("case_id", "CASE-DEMO"))),
        ("Terminal ATM", str(case_summary.get("atm_terminal", "ATM-JKT-SUDIRMAN-04"))),
        ("Tanggal Pengajuan", str(case_summary.get("created_at", utc_now_iso()))),
        ("Nama Nasabah", str(case_summary.get("full_name", "-"))),
        ("NIK (16 Digit)", str(case_summary.get("nik", "-"))),
        ("Nomor Telepon", str(case_summary.get("phone", "-"))),
        ("Nomor Kartu (PAN)", str(case_summary.get("card_pan", "-"))),
        ("Nomor Rekening", str(case_summary.get("account_number", "-"))),
        ("Kode STAN ISO-8583", str(case_summary.get("atm_stan", "-"))),
        (
            "Nominal Sengketa",
            f"Rp {int(case_summary.get('disputed_amount', 0)):,}".replace(",", "."),
        ),
    ]

    for label, value in lines:
        c.setFont("Helvetica-Bold", 10)
        c.drawString(48, y, f"{label}")
        c.setFont("Helvetica", 10)
        c.drawString(195, y, f": {value}")
        y -= 24

    y -= 10
    c.setFont("Helvetica-Bold", 10)
    c.drawString(48, y, "Kronologi Kejadian:")
    y -= 18
    c.setFont("Helvetica", 10)
    narrative = str(case_summary.get("incident_narrative", "-"))
    for idx in range(0, len(narrative), 85):
        c.drawString(48, y, narrative[idx : idx + 85])
        y -= 16

    y -= 24
    c.setFont("Helvetica-Oblique", 9)
    c.setFillColorRGB(0.35, 0.35, 0.35)
    c.drawString(
        48,
        y,
        "Dokumen ini diterbitkan oleh Portal Bank Nusantara ECC dan dilindungi tanda tangan digital ECDSA.",
    )
    c.showPage()
    c.save()
    return buffer.getvalue()


def compute_pdf_content_hash(pdf_bytes: bytes) -> str:
    """
    Menghitung ringkasan SHA-256 deterministik dari konten halaman PDF
    (aliran konten dan teks tiap halaman, tanpa memasukkan metadata tanda tangan)
    agar penambahan segel metadata tidak mengubah hash konten dokumen.
    """
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
    except Exception as exc:
        raise ValueError("Berkas PDF tidak valid atau tidak dapat dibaca.") from exc

    if len(reader.pages) == 0:
        raise ValueError("Dokumen PDF tidak memiliki halaman.")

    hasher = hashlib.sha256()
    hasher.update(b"BN-PDF-CONTENT-v1\0")
    for idx, page in enumerate(reader.pages):
        box = page.mediabox
        header = f"page:{idx};box:{float(box.left):.2f},{float(box.bottom):.2f},{float(box.right):.2f},{float(box.top):.2f}\0"
        hasher.update(header.encode("utf-8"))

        contents = page.get_contents()
        if contents is not None:
            if isinstance(contents, list):
                for stream in contents:
                    hasher.update(stream.get_data())
            else:
                hasher.update(contents.get_data())

        extracted = page.extract_text() or ""
        hasher.update(extracted.encode("utf-8"))
        hasher.update(b"\0END-PAGE\0")

    return hasher.hexdigest()


def _build_pdf_signing_payload(doc_hash: str, signer_username: str, signed_at: str) -> str:
    """Menyusun string payload kanonis untuk penandatanganan & verifikasi ECDSA PDF."""
    return f"{PDF_SIGN_DOMAIN_TAG}|{doc_hash}|{signer_username}|{signed_at}"


def sign_pdf_ecdsa(
    pdf_bytes: bytes,
    signer_user: dict,
    domain: dict = None,
    custom_k: int = None,
    deterministic: bool = False,
) -> tuple[bytes, dict]:
    """
    Menandatangani berkas PDF menggunakan kunci privat ECDSA milik penandatangan
    (nonce acak CSPRNG, RFC 6979 deterministik, atau custom_k manual) dan menyematkan
    segel tanda tangan ke metadata PDF (/ECC_Signature).
    """
    dom = domain or BANK_ECC_DOMAIN
    doc_hash = compute_pdf_content_hash(pdf_bytes)
    signed_at = utc_now_iso()
    sign_payload = _build_pdf_signing_payload(doc_hash, signer_user["username"], signed_at)

    sig = ecdsa.sign_message(
        sign_payload,
        signer_user["d"],
        dom["p"],
        dom["a"],
        dom["b"],
        dom["G"],
        dom["n"],
        custom_k=custom_k,
        deterministic=deterministic,
    )

    sig_meta = {
        "algorithm": "ECDSA-SHA256",
        "curve": dom["name"],
        "signer_username": signer_user["username"],
        "signer_name": signer_user["full_name"],
        "signer_Q": [signer_user["Q"][0], signer_user["Q"][1]],
        "signer_fingerprint": signer_user["fingerprint"],
        "doc_hash": doc_hash,
        "signed_at": signed_at,
        "r": sig["r"],
        "s": sig["s"],
    }

    reader = PdfReader(io.BytesIO(pdf_bytes))
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.add_metadata({PDF_SIGNATURE_META_KEY: json.dumps(sig_meta)})

    out_buf = io.BytesIO()
    writer.write(out_buf)
    signed_bytes = out_buf.getvalue()

    record = dict(sig_meta)
    record["z"] = sig["z"]
    record["k"] = sig["k"]
    record["R"] = sig["R"]
    record["trace"] = sig["trace"]
    return signed_bytes, record


def verify_pdf_ecdsa(
    pdf_bytes: bytes,
    domain: dict = None,
    expected_Q: tuple[int, int] = None,
    users: dict = None,
) -> dict:
    """
    Memverifikasi tanda tangan ECDSA yang disematkan pada metadata PDF:
    - UNSIGNED jika metadata /ECC_Signature tidak ditemukan
    - INVALID_SIGNATURE jika struktur PDF/metadata/komponen (r, s) atau Q tidak valid
    - TAMPERED jika isi halaman berubah atau kunci publik tidak cocok
    - VERIFIED jika hash konten dan persamaan verifikasi ECDSA sah.
    """
    dom = domain or BANK_ECC_DOMAIN
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
    except Exception:
        return {
            "status": "INVALID_SIGNATURE",
            "is_valid": False,
            "message": "Berkas bukan dokumen PDF yang valid.",
            "z": None,
            "w": None,
            "u1": None,
            "u2": None,
            "R": None,
        }

    metadata = reader.metadata or {}
    raw_sig = metadata.get(PDF_SIGNATURE_META_KEY)
    if not raw_sig:
        return {
            "status": "UNSIGNED",
            "is_valid": False,
            "message": "Dokumen PDF tidak memiliki segel tanda tangan digital ECDSA (/ECC_Signature).",
            "z": None,
            "w": None,
            "u1": None,
            "u2": None,
            "R": None,
        }

    try:
        sig_meta = json.loads(str(raw_sig))
        r_val = sig_meta["r"]
        s_val = sig_meta["s"]
        signer_username = str(sig_meta["signer_username"])
        signer_name = str(sig_meta.get("signer_name", signer_username))
        signed_at = str(sig_meta["signed_at"])
        original_hash = str(sig_meta["doc_hash"])
        embedded_q_list = sig_meta["signer_Q"]
        embedded_Q = (int(embedded_q_list[0]), int(embedded_q_list[1]))
        embedded_fp = str(
            sig_meta.get("signer_fingerprint", compute_public_key_fingerprint(embedded_Q))
        )
    except Exception:
        return {
            "status": "INVALID_SIGNATURE",
            "is_valid": False,
            "message": "Struktur JSON metadata tanda tangan /ECC_Signature rusak atau tidak lengkap.",
            "z": None,
            "w": None,
            "u1": None,
            "u2": None,
            "R": None,
        }

    try:
        current_hash = compute_pdf_content_hash(pdf_bytes)
    except ValueError as exc:
        return {
            "status": "INVALID_SIGNATURE",
            "is_valid": False,
            "message": str(exc),
            "z": None,
            "w": None,
            "u1": None,
            "u2": None,
            "R": None,
        }

    # Cek pendaftaran penandatangan pada direktori kunci publik Bank Nusantara
    registered_user = None
    key_registry_match = None
    if users is not None:
        reg = users.get(signer_username)
        if reg is not None:
            registered_user = {
                "username": reg["username"],
                "full_name": reg["full_name"],
                "role": reg["role"],
                "fingerprint": reg["fingerprint"],
                "Q": reg["Q"],
            }
            key_registry_match = reg["Q"] == embedded_Q

    verify_Q = expected_Q if expected_Q is not None else embedded_Q
    payload_for_current = _build_pdf_signing_payload(current_hash, signer_username, signed_at)

    ecdsa_res = ecdsa.verify_signature(
        payload_for_current,
        {"r": r_val, "s": s_val},
        verify_Q,
        dom["p"],
        dom["a"],
        dom["b"],
        dom["G"],
        dom["n"],
    )

    hash_matches = hmac.compare_digest(original_hash, current_hash)
    if ecdsa_res["status"] == "INVALID_SIGNATURE":
        final_status = "INVALID_SIGNATURE"
        final_valid = False
        final_msg = ecdsa_res["message"]
    elif not hash_matches:
        final_status = "TAMPERED"
        final_valid = False
        final_msg = "Konten halaman PDF telah dimodifikasi setelah ditandatangani (hash SHA-256 berbeda)."
    elif not ecdsa_res["is_valid"]:
        final_status = "TAMPERED"
        final_valid = False
        final_msg = "Tanda tangan ECDSA tidak cocok dengan kunci publik yang diverifikasi."
    elif expected_Q is None and key_registry_match is False:
        final_status = "KEY_MISMATCH"
        final_valid = False
        final_msg = (
            f"Tanda tangan cocok terhadap kunci tertanam, tetapi kunci publik tertanam berbeda "
            f"dari direktori aktif '{signer_username}' (indikasi rotasi kunci atau public-key spoofing)."
        )
    else:
        final_status = "VERIFIED"
        final_valid = True
        final_msg = f"Tanda tangan ECDSA sah atas nama {signer_name} ({signer_username}) dan konten PDF utuh."

    return {
        "status": final_status,
        "is_valid": final_valid,
        "message": final_msg,
        "signer_username": signer_username,
        "signer_name": signer_name,
        "signer_Q": embedded_Q,
        "verified_with_Q": verify_Q,
        "signer_fingerprint": embedded_fp,
        "signed_at": signed_at,
        "original_hash": original_hash,
        "current_hash": current_hash,
        "hash_matches": hash_matches,
        "registered_user": registered_user,
        "key_registry_match": key_registry_match,
        "r": r_val,
        "s": s_val,
        "z": ecdsa_res["z"],
        "w": ecdsa_res["w"],
        "u1": ecdsa_res["u1"],
        "u2": ecdsa_res["u2"],
        "R": ecdsa_res["R"],
    }


def tamper_pdf_bytes(pdf_bytes: bytes) -> bytes:
    """
    Membuat salinan PDF yang telah dimodifikasi (menambah halaman berisi teks ilegal)
    sambil mempertahankan metadata /ECC_Signature lama untuk simulasi uji manipulasi.
    """
    reader = PdfReader(io.BytesIO(pdf_bytes))
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)

    extra_buf = io.BytesIO()
    c = canvas.Canvas(extra_buf, pagesize=A4)
    c.setFont("Helvetica-Bold", 14)
    c.drawString(48, 760, "[MODIFIKASI ILEGAL] Nominal sengketa diubah menjadi Rp 99.000.000")
    c.showPage()
    c.save()
    extra_reader = PdfReader(io.BytesIO(extra_buf.getvalue()))
    writer.add_page(extra_reader.pages[0])

    old_meta = reader.metadata or {}
    if PDF_SIGNATURE_META_KEY in old_meta:
        writer.add_metadata({PDF_SIGNATURE_META_KEY: str(old_meta[PDF_SIGNATURE_META_KEY])})

    out_buf = io.BytesIO()
    writer.write(out_buf)
    return out_buf.getvalue()


# ----------------------------------------------------------------------------
# Brankas Kasus Sengketa ATM (Zero-Plaintext + ECC ElGamal + Tamper Test)
# ----------------------------------------------------------------------------
def generate_demo_case_input() -> dict:
    """Menyediakan isian sengketa ATM realistis untuk demo cepat 1-klik."""
    return {
        "atm_terminal": "ATM-JKT-SUDIRMAN-04",
        "full_name": "Budi Santoso",
        "nik": "3171041508920003",
        "phone": "+62 812-3456-7890",
        "mothers_maiden_name": "Siti Aminah",
        "card_pan": "4532019283746510",
        "account_number": "1230098765432",
        "atm_stan": "STAN8841",
        "disputed_amount": 2500000,
        "incident_narrative": (
            "Saldo terdebit Rp 2.500.000 di ATM Bank Nusantara Sudirman Booth 04, "
            "namun mesin mengalami shutter jam sehingga uang tunai tidak keluar."
        ),
    }


def _validate_case_input(case_input: dict) -> dict:
    """Memvalidasi seluruh field wajib formulir sengketa ATM."""
    full_name = str(case_input.get("full_name", "")).strip()
    nik = str(case_input.get("nik", "")).strip()
    phone = str(case_input.get("phone", "")).strip()
    mother = str(case_input.get("mothers_maiden_name", "")).strip()
    card_pan = str(case_input.get("card_pan", "")).strip()
    account_number = str(case_input.get("account_number", "")).strip()
    atm_stan = str(case_input.get("atm_stan", "")).strip()
    atm_terminal = (
        str(case_input.get("atm_terminal", "ATM-JKT-SUDIRMAN-04")).strip()
        or "ATM-JKT-SUDIRMAN-04"
    )
    narrative = str(case_input.get("incident_narrative", "")).strip()

    try:
        disputed_amount = int(case_input.get("disputed_amount", 0))
    except (TypeError, ValueError) as exc:
        raise ValueError("Nominal sengketa harus berupa bilangan bulat (IDR).") from exc

    if not full_name:
        raise ValueError("Nama lengkap nasabah wajib diisi.")
    if not (len(nik) == 16 and nik.isdigit()):
        raise ValueError("NIK harus terdiri dari tepat 16 digit angka.")
    if not phone:
        raise ValueError("Nomor telepon wajib diisi.")
    if not mother:
        raise ValueError("Nama gadis ibu kandung wajib diisi.")
    if not (len(card_pan) == 16 and card_pan.isdigit()):
        raise ValueError("Nomor kartu ATM (PAN) harus terdiri dari tepat 16 digit angka.")
    if not (10 <= len(account_number) <= 15 and account_number.isdigit()):
        raise ValueError("Nomor rekening harus terdiri dari 10 hingga 15 digit angka.")
    if not (1 <= len(atm_stan) <= 8):
        raise ValueError("Kode ATM STAN wajib diisi (maksimal 8 karakter).")
    if disputed_amount < MIN_DISPUTED_AMOUNT_IDR:
        raise ValueError(
            f"Nominal sengketa minimal Rp {MIN_DISPUTED_AMOUNT_IDR:,}.".replace(",", ".")
        )
    if not narrative:
        raise ValueError("Kronologi kejadian tidak boleh kosong.")

    return {
        "atm_terminal": atm_terminal,
        "full_name": full_name,
        "nik": nik,
        "phone": phone,
        "mothers_maiden_name": mother,
        "card_pan": card_pan,
        "account_number": account_number,
        "atm_stan": atm_stan,
        "disputed_amount": disputed_amount,
        "incident_narrative": narrative,
    }


def create_dispute_case(
    store: dict,
    owner_username: str,
    case_input: dict,
    pdf_bytes: bytes = None,
    pdf_name: str = None,
    custom_k_list: list[int] = None,
) -> dict:
    """
    Menyimpan kasus sengketa ATM baru ke brankas zero-plaintext:
    - Tier 0 (routing non-sensitif): case_id, owner_username, atm_terminal, created_at
    - Kode ATM STAN dienkripsi per karakter ke pasangan titik (C1, C2) via ECC ElGamal
    - Field Tier 1 & Tier 2 serta lampiran PDF dienkripsi terautentikasi (SHA-256 CTR + HMAC-SHA256).
    """
    owner = store["users"].get(owner_username)
    if not owner:
        raise ValueError(f"Pemilik kasus '{owner_username}' tidak ditemukan.")

    dom = store["domain"]
    clean = _validate_case_input(case_input)
    case_id = f"CASE-{secrets.token_hex(4).upper()}"
    created_at = utc_now_iso()

    # 1. Enkripsi kode pendek ATM STAN menggunakan ECC ElGamal (C1 = k*G, C2 = M + k*Q)
    stan_elgamal = ecc_elgamal.encrypt_text(
        clean["atm_stan"],
        owner["Q"],
        dom["p"],
        dom["a"],
        dom["b"],
        dom["G"],
        dom["n"],
        custom_k_list=custom_k_list,
    )

    # 2. Enkripsi payload terstruktur Tier 1 & Tier 2 (zero plaintext at rest)
    structured_payload = {
        "tier1": {
            "full_name": clean["full_name"],
            "nik": clean["nik"],
            "phone": clean["phone"],
            "mothers_maiden_name": clean["mothers_maiden_name"],
        },
        "tier2": {
            "card_pan": clean["card_pan"],
            "account_number": clean["account_number"],
            "disputed_amount": clean["disputed_amount"],
            "incident_narrative": clean["incident_narrative"],
        },
    }
    encrypted_fields = ecdh.encrypt_message(
        json.dumps(structured_payload, ensure_ascii=False),
        owner["vault_key"],
    )

    # 3. Siapkan & enkripsi dokumen PDF bukti sengketa
    pdf_raw = pdf_bytes
    if not pdf_raw:
        pdf_summary = dict(clean, case_id=case_id, created_at=created_at)
        pdf_raw = generate_dispute_pdf(pdf_summary)
    file_name = pdf_name or f"{case_id.lower()}_affidavit.pdf"
    pdf_b64 = base64.b64encode(pdf_raw).decode("ascii")
    encrypted_pdf = ecdh.encrypt_message(pdf_b64, owner["vault_key"])
    pdf_sha256 = hashlib.sha256(pdf_raw).hexdigest()

    vault_record = {
        "case_id": case_id,
        "owner_username": owner_username,
        "atm_terminal": clean["atm_terminal"],
        "created_at": created_at,
        "encrypted_fields": encrypted_fields,
        "stan_elgamal_pairs": stan_elgamal["cipher_pairs"],
        "stan_elgamal_records": stan_elgamal["records"],
        "pdf_filename": file_name,
        "pdf_size_bytes": len(pdf_raw),
        "pdf_sha256": pdf_sha256,
        "encrypted_pdf": encrypted_pdf,
        "pdf_signature_info": None,
    }
    store["cases"][case_id] = vault_record
    return vault_record


def decrypt_dispute_case(store: dict, case_id: str, user_record: dict) -> dict:
    """
    Mendekripsi kasus sengketa milik pengguna dari brankas:
    - Memverifikasi HMAC dan mendekripsi payload Tier 1 & Tier 2
    - Mendekripsi pasangan titik ECC ElGamal (C1, C2) menjadi kode STAN asli
    - Mendekripsi dokumen PDF dan memverifikasi integritas SHA-256.
    """
    vault_record = store["cases"].get(case_id)
    if not vault_record:
        raise ValueError(f"Kasus '{case_id}' tidak ditemukan.")
    if vault_record["owner_username"] != user_record["username"]:
        raise ValueError("Akses ditolak: Anda bukan pemilik kasus ini.")

    dom = store["domain"]
    t0 = time.perf_counter()

    dec_fields = ecdh.decrypt_message(vault_record["encrypted_fields"], user_record["vault_key"])
    if not dec_fields["is_valid"]:
        raise ValueError(f"Integritas brankas gagal: {dec_fields['message']}")
    fields_data = json.loads(dec_fields["plaintext"])

    stan_dec = ecc_elgamal.decrypt_text(
        vault_record["stan_elgamal_pairs"],
        user_record["d"],
        dom["p"],
        dom["a"],
        dom["b"],
        dom["n"],
    )

    dec_pdf = ecdh.decrypt_message(vault_record["encrypted_pdf"], user_record["vault_key"])
    if not dec_pdf["is_valid"]:
        raise ValueError(f"Integritas lampiran PDF gagal: {dec_pdf['message']}")
    pdf_bytes = base64.b64decode(dec_pdf["plaintext"].encode("ascii"))

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "case_id": vault_record["case_id"],
        "owner_username": vault_record["owner_username"],
        "atm_terminal": vault_record["atm_terminal"],
        "created_at": vault_record["created_at"],
        "tier1": fields_data["tier1"],
        "tier2": dict(fields_data["tier2"], atm_stan=stan_dec["plaintext"]),
        "stan_dec_records": stan_dec["records"],
        "pdf_filename": vault_record["pdf_filename"],
        "pdf_bytes": pdf_bytes,
        "pdf_sha256_ok": hashlib.sha256(pdf_bytes).hexdigest() == vault_record["pdf_sha256"],
        "pdf_signature_info": vault_record["pdf_signature_info"],
        "decrypt_ms": elapsed_ms,
    }


def sign_case_pdf_in_vault(
    store: dict,
    case_id: str,
    owner_user: dict,
    custom_k: int = None,
    deterministic: bool = False,
) -> dict:
    """Menandatangani PDF sengketa di dalam brankas menggunakan ECDSA lalu menyimpannya kembali terenkripsi."""
    decrypted = decrypt_dispute_case(store, case_id, owner_user)
    signed_pdf, sig_record = sign_pdf_ecdsa(
        decrypted["pdf_bytes"],
        owner_user,
        domain=store["domain"],
        custom_k=custom_k,
        deterministic=deterministic,
    )

    vault_record = store["cases"][case_id]
    pdf_b64 = base64.b64encode(signed_pdf).decode("ascii")
    vault_record["encrypted_pdf"] = ecdh.encrypt_message(pdf_b64, owner_user["vault_key"])
    vault_record["pdf_size_bytes"] = len(signed_pdf)
    vault_record["pdf_sha256"] = hashlib.sha256(signed_pdf).hexdigest()
    vault_record["pdf_signature_info"] = sig_record
    return sig_record


def run_vault_tamper_test(
    store: dict,
    case_id: str,
    user_record: dict,
    target: str = "pdf",
) -> dict:
    """
    Simulasi serangan bit-flip 1 bit di memori pada ciphertext brankas (tanpa merusak
    data asli di store) untuk membuktikan penolakan dekripsi oleh HMAC-SHA256.
    """
    vault_record = store["cases"].get(case_id)
    if not vault_record:
        raise ValueError(f"Kasus '{case_id}' tidak ditemukan.")
    if vault_record["owner_username"] != user_record["username"]:
        raise ValueError("Akses ditolak: Anda bukan pemilik kasus ini.")

    packet = vault_record["encrypted_pdf"] if target == "pdf" else vault_record["encrypted_fields"]
    ct_bytes = bytearray.fromhex(packet["ciphertext"])
    if not ct_bytes:
        raise ValueError("Ciphertext kosong tidak dapat diuji bit-flip.")

    offset = min(16, len(ct_bytes) - 1)
    ct_bytes[offset] ^= 0x01
    tampered_packet = dict(packet, ciphertext=ct_bytes.hex())
    ver = ecdh.decrypt_message(tampered_packet, user_record["vault_key"])

    return {
        "target": target,
        "bit_flip_offset": offset,
        "original_tag": packet["tag"],
        "tampered_ciphertext_preview": tampered_packet["ciphertext"][:48] + "...",
        "decrypt_result": ver,
    }


# ----------------------------------------------------------------------------
# Berbagi Kasus Lintas Pengguna (ECDH Shared Session Key + Approve/Unlock/Revoke)
# ----------------------------------------------------------------------------
def create_share_request(
    store: dict,
    case_id: str,
    requester_username: str,
    reason: str,
) -> dict:
    """Membuat permintaan akses kasus (status PENDING) dari pemohon ke pemilik kasus."""
    vault_record = store["cases"].get(case_id)
    if not vault_record:
        raise ValueError(f"Kasus '{case_id}' tidak ditemukan.")
    if requester_username not in store["users"]:
        raise ValueError(f"Pemohon '{requester_username}' tidak terdaftar.")
    if vault_record["owner_username"] == requester_username:
        raise ValueError("Pemilik kasus tidak perlu meminta akses ke kasus miliknya sendiri.")
    clean_reason = reason.strip()
    if len(clean_reason) < 4:
        raise ValueError("Alasan audit / permintaan akses minimal 4 karakter.")

    share_id = f"SHR-{secrets.token_hex(4).upper()}"
    share_record = {
        "share_id": share_id,
        "case_id": case_id,
        "owner_username": vault_record["owner_username"],
        "requester_username": requester_username,
        "reason": clean_reason,
        "status": "PENDING",
        "created_at": utc_now_iso(),
        "approved_at": None,
        "revoked_at": None,
        "ecdh_owner_S": None,
        "ecdh_owner_trace": None,
        "encrypted_snapshot": None,
        "elgamal_code_pairs": None,
        "elgamal_code_records": None,
    }
    store["shares"][share_id] = share_record
    return share_record


def approve_share_request(
    store: dict,
    share_id: str,
    owner_user: dict,
    custom_k_list: list[int] = None,
    custom_approval_code: str = None,
) -> dict:
    """
    Menyetujui permintaan berbagi kasus:
    1. Menurunkan kunci sesi bersama via ECDH: S = d_owner * Q_requester -> SHA-256 session_key.
    2. Mengenkripsi snapshot kasus menggunakan kunci sesi ECDH (SHA-256 CTR + HMAC-SHA256).
    3. Mengenkripsi kode otorisasi pendek menggunakan ECC ElGamal di bawah Q_requester
       (mendukung custom_k_list untuk pengujian deterministik).
    """
    share = store["shares"].get(share_id)
    if not share:
        raise ValueError(f"Permintaan berbagi '{share_id}' tidak ditemukan.")
    if share["owner_username"] != owner_user["username"]:
        raise ValueError("Hanya pemilik kasus yang berhak menyetujui permintaan ini.")
    if share["status"] == "REVOKED":
        raise ValueError("Permintaan yang sudah dicabut (REVOKED) tidak dapat disetujui ulang.")

    requester = store["users"][share["requester_username"]]
    dom = store["domain"]
    decrypted_case = decrypt_dispute_case(store, share["case_id"], owner_user)

    # 1. ECDH shared secret & session key
    ecdh_res = ecdh.compute_shared_secret(
        owner_user["d"],
        requester["Q"],
        dom["p"],
        dom["a"],
        dom["b"],
        dom["n"],
    )

    # 2. Enkripsi snapshot kasus dengan kunci sesi ECDH
    snapshot_payload = {
        "case_id": decrypted_case["case_id"],
        "atm_terminal": decrypted_case["atm_terminal"],
        "created_at": decrypted_case["created_at"],
        "tier1": decrypted_case["tier1"],
        "tier2": decrypted_case["tier2"],
        "pdf_filename": decrypted_case["pdf_filename"],
        "pdf_b64": base64.b64encode(decrypted_case["pdf_bytes"]).decode("ascii"),
    }
    encrypted_snapshot = ecdh.encrypt_message(
        json.dumps(snapshot_payload, ensure_ascii=False),
        ecdh_res["session_key"],
    )

    # 3. Enkripsi kode otorisasi pendek (mis. BN-482) dengan ECC ElGamal
    if custom_approval_code is not None and custom_approval_code.strip():
        approval_code = custom_approval_code.strip()[:12]
    else:
        approval_code = f"BN-{secrets.randbelow(900) + 100}"

    code_elgamal = ecc_elgamal.encrypt_text(
        approval_code,
        requester["Q"],
        dom["p"],
        dom["a"],
        dom["b"],
        dom["G"],
        dom["n"],
        custom_k_list=custom_k_list,
    )

    share["status"] = "APPROVED"
    share["approved_at"] = utc_now_iso()
    share["ecdh_owner_S"] = ecdh_res["S"]
    share["ecdh_owner_trace"] = ecdh_res["trace"]
    share["encrypted_snapshot"] = encrypted_snapshot
    share["elgamal_code_pairs"] = code_elgamal["cipher_pairs"]
    share["elgamal_code_records"] = code_elgamal["records"]

    return {
        "share": share,
        "shared_point": ecdh_res["S"],
        "session_key": ecdh_res["session_key"],
        "approval_code": approval_code,
        "ecdh_trace": ecdh_res["trace"],
        "elgamal_code_records": code_elgamal["records"],
    }


def unlock_shared_case(store: dict, share_id: str, requester_user: dict) -> dict:
    """
    Membuka snapshot kasus yang telah disetujui menggunakan kunci privat pemohon:
    1. Menurunkan kunci sesi bersama via ECDH: S = d_requester * Q_owner -> session_key.
    2. Mendekripsi snapshot kasus dan memverifikasi HMAC-SHA256.
    3. Mendekripsi kode otorisasi ECC ElGamal (M = C2 + (-d_requester * C1)).
    """
    share = store["shares"].get(share_id)
    if not share:
        raise ValueError(f"Permintaan berbagi '{share_id}' tidak ditemukan.")
    if share["requester_username"] != requester_user["username"]:
        raise ValueError("Akses ditolak: permintaan ini bukan milik akun Anda.")
    if share["status"] == "PENDING":
        raise ValueError("Permintaan masih berstatus PENDING dan belum disetujui pemilik kasus.")
    if share["status"] == "REVOKED" or not share["encrypted_snapshot"]:
        raise ValueError("Akses berbagi telah dicabut (REVOKED) oleh pemilik kasus.")

    owner = store["users"][share["owner_username"]]
    dom = store["domain"]

    ecdh_res = ecdh.compute_shared_secret(
        requester_user["d"],
        owner["Q"],
        dom["p"],
        dom["a"],
        dom["b"],
        dom["n"],
    )
    dec_snap = ecdh.decrypt_message(share["encrypted_snapshot"], ecdh_res["session_key"])
    if not dec_snap["is_valid"]:
        raise ValueError(f"Gagal membuka snapshot ECDH: {dec_snap['message']}")

    snapshot = json.loads(dec_snap["plaintext"])
    pdf_bytes = base64.b64decode(snapshot["pdf_b64"].encode("ascii"))

    code_dec = ecc_elgamal.decrypt_text(
        share["elgamal_code_pairs"],
        requester_user["d"],
        dom["p"],
        dom["a"],
        dom["b"],
        dom["n"],
    )

    return {
        "share_id": share_id,
        "shared_point": ecdh_res["S"],
        "session_key": ecdh_res["session_key"],
        "ecdh_trace": ecdh_res["trace"],
        "approval_code": code_dec["plaintext"],
        "code_dec_records": code_dec["records"],
        "case_id": snapshot["case_id"],
        "atm_terminal": snapshot["atm_terminal"],
        "created_at": snapshot["created_at"],
        "tier1": snapshot["tier1"],
        "tier2": snapshot["tier2"],
        "pdf_filename": snapshot["pdf_filename"],
        "pdf_bytes": pdf_bytes,
    }


def revoke_share_request(store: dict, share_id: str, owner_user: dict) -> dict:
    """Mencabut akses berbagi kasus dan menghapus snapshot terenkripsi dari store."""
    share = store["shares"].get(share_id)
    if not share:
        raise ValueError(f"Permintaan berbagi '{share_id}' tidak ditemukan.")
    if share["owner_username"] != owner_user["username"]:
        raise ValueError("Hanya pemilik kasus yang berhak mencabut akses berbagi.")

    share["status"] = "REVOKED"
    share["revoked_at"] = utc_now_iso()
    share["encrypted_snapshot"] = None
    share["elgamal_code_pairs"] = None
    share["elgamal_code_records"] = None
    return share


def run_manual_ecdh_test(
    d_a: int,
    d_b: int,
    domain: dict = None,
) -> dict:
    """
    Menjalankan uji pertukaran kunci ECDH secara langsung dengan nilai skalar privat
    manual d_A dan d_B (1 <= d <= n - 1) untuk verifikasi demo dan pengujian deterministik.
    """
    dom = domain or BANK_ECC_DOMAIN
    p, a, b, G, n = dom["p"], dom["a"], dom["b"], dom["G"], dom["n"]

    kp_a = ecdh.generate_keypair(p, a, b, G, n, preferred_d=d_a)
    kp_b = ecdh.generate_keypair(p, a, b, G, n, preferred_d=d_b)
    sec_a = ecdh.compute_shared_secret(kp_a["d"], kp_b["Q"], p, a, b, n)
    sec_b = ecdh.compute_shared_secret(kp_b["d"], kp_a["Q"], p, a, b, n)

    return {
        "d_a": kp_a["d"],
        "Q_a": kp_a["Q"],
        "d_b": kp_b["d"],
        "Q_b": kp_b["Q"],
        "S_a": sec_a["S"],
        "S_b": sec_b["S"],
        "session_key_a": sec_a["session_key"],
        "session_key_b": sec_b["session_key"],
        "is_match": sec_a["S"] == sec_b["S"] and sec_a["session_key"] == sec_b["session_key"],
        "trace_a": sec_a["trace"],
        "trace_b": sec_b["trace"],
    }


# ----------------------------------------------------------------------------
# Inisialisasi Store Demo Awal Bank Nusantara
# ----------------------------------------------------------------------------
def create_initial_bank_store(domain: dict = None) -> dict:
    """
    Membangun store awal Bank Nusantara di memori dengan 2 akun demo siap pakai:
    - demo_customer (Budi Santoso / Nasabah, sandi: Demo1234!) beserta 1 kasus demo
    - auditor_bank (Siti Rahmawati / Auditor Bank, sandi: Audit1234!)
    sehingga alur brankas, berbagi ECDH, dan tanda tangan PDF dapat didemokan < 5 menit.
    """
    dom = dict(domain or BANK_ECC_DOMAIN)
    store = {
        "domain": dom,
        "users": {},
        "cases": {},
        "shares": {},
    }

    register_user(
        store,
        username="demo_customer",
        full_name="Budi Santoso",
        password="Demo1234!",
        role="Nasabah",
        preferred_d=1237,
    )
    register_user(
        store,
        username="auditor_bank",
        full_name="Siti Rahmawati",
        password="Audit1234!",
        role="Auditor Investigasi",
        preferred_d=4813,
    )

    create_dispute_case(
        store,
        owner_username="demo_customer",
        case_input=generate_demo_case_input(),
    )
    return store
