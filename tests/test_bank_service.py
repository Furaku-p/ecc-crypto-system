"""
test_bank_service.py
Pengujian unit test layanan Bank Nusantara berbasis ECC
(autentikasi & parameter manual d/k, brankas sengketa & tamper test, berbagi ECDH, PDF ECDSA)
"""

import json
import pytest

import bank_service


# ----------------------------------------------------------------------------
# Pengujian Autentikasi, Sesi & Input Manual Kunci Privat d
# ----------------------------------------------------------------------------
def test_auth_register_login_manual_d_and_key_rotation():
    store = bank_service.create_initial_bank_store()
    n = store["domain"]["n"]

    # Akun demo awal dapat login
    budi = bank_service.authenticate_user(store, "demo_customer", "Demo1234!")
    assert budi["full_name"] == "Budi Santoso"
    assert len(budi["fingerprint"].replace(" ", "")) == 16

    # Registrasi nasabah baru dengan preferred_d deterministik
    andi = bank_service.register_user(
        store, "andi_01", "Andi Wijaya", "SandiAman1!", role="Nasabah", preferred_d=2026
    )
    assert andi["d"] == 2026
    assert bank_service.authenticate_user(store, "andi_01", "SandiAman1!")["username"] == "andi_01"

    # preferred_d di luar rentang [1, n - 1] ditolak
    with pytest.raises(ValueError):
        bank_service.register_user(store, "bad_d_low", "Uji Rendah", "Sandi1!", preferred_d=0)
    with pytest.raises(ValueError):
        bank_service.register_user(store, "bad_d_high", "Uji Tinggi", "Sandi1!", preferred_d=n)

    # Username duplikat dan kata sandi salah ditolak
    with pytest.raises(ValueError):
        bank_service.register_user(store, "andi_01", "Andi Lain", "SandiAman2!")
    with pytest.raises(ValueError):
        bank_service.authenticate_user(store, "andi_01", "SalahPassword")

    # Rotasi kunci ECC Budi dengan d manual tetap menjaga brankas eksisting dapat didekripsi
    existing_case_id = next(iter(store["cases"].keys()))
    old_Q = budi["Q"]
    bank_service.rotate_user_ecc_keypair(store, "demo_customer", preferred_d=3331)
    assert store["users"]["demo_customer"]["d"] == 3331
    assert store["users"]["demo_customer"]["Q"] != old_Q
    dec_after_rot = bank_service.decrypt_dispute_case(
        store, existing_case_id, store["users"]["demo_customer"]
    )
    assert dec_after_rot["tier2"]["atm_stan"] == "STAN8841"

    # Rotasi dengan d di luar rentang ditolak
    with pytest.raises(ValueError):
        bank_service.rotate_user_ecc_keypair(store, "demo_customer", preferred_d=n)


# ----------------------------------------------------------------------------
# Pengujian Brankas Sengketa (Zero-Plaintext, ECC ElGamal Manual k & Tamper Test)
# ----------------------------------------------------------------------------
def test_dispute_vault_zero_plaintext_elgamal_manual_k_and_tamper():
    store = bank_service.create_initial_bank_store()
    budi = store["users"]["demo_customer"]
    siti = store["users"]["auditor_bank"]
    n = store["domain"]["n"]

    case_input = bank_service.generate_demo_case_input()
    case_input["atm_stan"] = "STAN9921"
    custom_k = [11, 29, 43, 67, 89, 101, 151, 211]
    vault_rec = bank_service.create_dispute_case(
        store, budi["username"], case_input, custom_k_list=custom_k
    )

    # Verifikasi setiap karakter STAN memakai nonce k manual yang ditentukan
    assert [r["k"] for r in vault_rec["stan_elgamal_records"]] == custom_k

    # Nonce k di luar rentang ditolak
    with pytest.raises(ValueError):
        bank_service.create_dispute_case(store, budi["username"], case_input, custom_k_list=[0, 5])
    with pytest.raises(ValueError):
        bank_service.create_dispute_case(store, budi["username"], case_input, custom_k_list=[n])

    # Pastikan zero plaintext at rest untuk data sensitif
    raw_blob = json.dumps(vault_rec["encrypted_fields"])
    assert case_input["nik"] not in raw_blob
    assert case_input["card_pan"] not in raw_blob
    assert case_input["mothers_maiden_name"] not in raw_blob
    assert case_input["atm_stan"] not in raw_blob

    # Dekripsi oleh pemilik memulihkan seluruh field, STAN (ECC ElGamal), dan PDF utuh
    dec = bank_service.decrypt_dispute_case(store, vault_rec["case_id"], budi)
    assert dec["tier1"]["nik"] == case_input["nik"]
    assert dec["tier2"]["card_pan"] == case_input["card_pan"]
    assert dec["tier2"]["atm_stan"] == "STAN9921"
    assert dec["pdf_sha256_ok"] is True
    assert dec["pdf_bytes"].startswith(b"%PDF")

    # Pengguna lain tidak dapat mendekripsi kasus milik Budi
    with pytest.raises(ValueError):
        bank_service.decrypt_dispute_case(store, vault_rec["case_id"], siti)

    # Uji Tamper 1-Bit ditolak HMAC-SHA256 tanpa merusak data asli di brankas
    tamper_pdf = bank_service.run_vault_tamper_test(store, vault_rec["case_id"], budi, target="pdf")
    assert tamper_pdf["decrypt_result"]["is_valid"] is False
    assert tamper_pdf["decrypt_result"]["status"] == "TAMPERED"

    tamper_fields = bank_service.run_vault_tamper_test(store, vault_rec["case_id"], budi, target="fields")
    assert tamper_fields["decrypt_result"]["is_valid"] is False
    assert tamper_fields["decrypt_result"]["status"] == "TAMPERED"

    # Data asli di brankas tetap bisa didekripsi utuh setelah uji tamper
    assert bank_service.decrypt_dispute_case(store, vault_rec["case_id"], budi)["tier2"]["atm_stan"] == "STAN9921"


# ----------------------------------------------------------------------------
# Pengujian Berbagi Kasus (ECDH Approve/Unlock/Revoke & Uji Manual ECDH)
# ----------------------------------------------------------------------------
def test_case_sharing_ecdh_approve_unlock_and_revoke():
    store = bank_service.create_initial_bank_store()
    budi = store["users"]["demo_customer"]
    siti = store["users"]["auditor_bank"]
    case_id = next(iter(store["cases"].keys()))

    # Pemilik tidak boleh meminta akses ke kasus miliknya sendiri
    with pytest.raises(ValueError):
        bank_service.create_share_request(store, case_id, budi["username"], "Uji sendiri")

    # 1. Siti meminta akses kasus Budi -> status PENDING
    req = bank_service.create_share_request(store, case_id, siti["username"], "Audit investigasi ATM")
    assert req["status"] == "PENDING"

    # Unlock ditolak sebelum disetujui; bukan pemilik ditolak saat approve
    with pytest.raises(ValueError):
        bank_service.unlock_shared_case(store, req["share_id"], siti)
    with pytest.raises(ValueError):
        bank_service.approve_share_request(store, req["share_id"], siti)

    # 2. Budi menyetujui via ECDH + kode & nonce k manual ECC ElGamal
    share_k = [31, 47, 59, 73, 89, 103]
    approved = bank_service.approve_share_request(
        store,
        req["share_id"],
        budi,
        custom_k_list=share_k,
        custom_approval_code="BN-777",
    )
    assert approved["share"]["status"] == "APPROVED"
    assert approved["approval_code"] == "BN-777"
    assert [r["k"] for r in approved["elgamal_code_records"]] == share_k
    assert len(approved["session_key"]) == 64

    # 3. Siti membuka kasus via ECDH -> titik bersama S, kunci sesi, dan kode ElGamal cocok
    unlocked = bank_service.unlock_shared_case(store, req["share_id"], siti)
    assert unlocked["shared_point"] == approved["shared_point"]
    assert unlocked["session_key"] == approved["session_key"]
    assert unlocked["approval_code"] == "BN-777"
    assert unlocked["tier1"]["full_name"] == "Budi Santoso"
    assert unlocked["tier2"]["atm_stan"] == "STAN8841"
    assert unlocked["pdf_bytes"].startswith(b"%PDF")

    # 4. Budi mencabut akses (REVOKE) -> snapshot terhapus dan unlock ditolak
    revoked = bank_service.revoke_share_request(store, req["share_id"], budi)
    assert revoked["status"] == "REVOKED"
    assert revoked["encrypted_snapshot"] is None
    with pytest.raises(ValueError):
        bank_service.unlock_shared_case(store, req["share_id"], siti)


def test_manual_ecdh_test_and_bounds():
    dom = bank_service.BANK_ECC_DOMAIN
    res = bank_service.run_manual_ecdh_test(1237, 4813, domain=dom)
    assert res["is_match"] is True
    assert res["S_a"] == res["S_b"]
    assert res["session_key_a"] == res["session_key_b"]
    assert len(res["session_key_a"]) == 64

    with pytest.raises(ValueError):
        bank_service.run_manual_ecdh_test(0, 4813, domain=dom)
    with pytest.raises(ValueError):
        bank_service.run_manual_ecdh_test(1237, dom["n"], domain=dom)


# ----------------------------------------------------------------------------
# Pengujian Penandatanganan & Verifikasi PDF (ECDSA + Nonce k Manual)
# ----------------------------------------------------------------------------
def test_pdf_ecdsa_sign_verify_tamper_and_wrong_key():
    store = bank_service.create_initial_bank_store()
    budi = store["users"]["demo_customer"]
    siti = store["users"]["auditor_bank"]
    dom = store["domain"]

    raw_pdf = bank_service.generate_dispute_pdf(bank_service.generate_demo_case_input())

    # PDF belum ditandatangani -> UNSIGNED
    ver_unsigned = bank_service.verify_pdf_ecdsa(raw_pdf, domain=dom, users=store["users"])
    assert ver_unsigned["status"] == "UNSIGNED"
    assert ver_unsigned["is_valid"] is False

    # Tandatangani PDF oleh Budi dengan custom_k deterministik -> VERIFIED
    signed_pdf, sig_rec = bank_service.sign_pdf_ecdsa(raw_pdf, budi, domain=dom, custom_k=2903)
    assert sig_rec["k"] == 2903
    ver_ok = bank_service.verify_pdf_ecdsa(signed_pdf, domain=dom, expected_Q=budi["Q"], users=store["users"])
    assert ver_ok["status"] == "VERIFIED"
    assert ver_ok["is_valid"] is True
    assert ver_ok["hash_matches"] is True
    assert ver_ok["key_registry_match"] is True
    assert ver_ok["R"][0] % dom["n"] == sig_rec["r"]

    # custom_k di luar rentang ditolak
    with pytest.raises(ValueError):
        bank_service.sign_pdf_ecdsa(raw_pdf, budi, domain=dom, custom_k=0)
    with pytest.raises(ValueError):
        bank_service.sign_pdf_ecdsa(raw_pdf, budi, domain=dom, custom_k=dom["n"])

    # Modifikasi konten halaman PDF -> TAMPERED
    tampered_pdf = bank_service.tamper_pdf_bytes(signed_pdf)
    ver_tampered = bank_service.verify_pdf_ecdsa(tampered_pdf, domain=dom, expected_Q=budi["Q"], users=store["users"])
    assert ver_tampered["status"] == "TAMPERED"
    assert ver_tampered["is_valid"] is False
    assert ver_tampered["hash_matches"] is False

    # Verifikasi menggunakan kunci publik milik Siti (bukan penandatangan) -> TAMPERED
    ver_wrong_key = bank_service.verify_pdf_ecdsa(signed_pdf, domain=dom, expected_Q=siti["Q"], users=store["users"])
    assert ver_wrong_key["status"] == "TAMPERED"
    assert ver_wrong_key["is_valid"] is False

    # Data bukan PDF -> INVALID_SIGNATURE
    ver_garbage = bank_service.verify_pdf_ecdsa(b"bukan berkas pdf", domain=dom)
    assert ver_garbage["status"] == "INVALID_SIGNATURE"
    assert ver_garbage["is_valid"] is False

    # Penandatanganan PDF langsung di dalam brankas kasus dengan custom_k manual
    case_id = next(iter(store["cases"].keys()))
    vault_sig = bank_service.sign_case_pdf_in_vault(store, case_id, budi, custom_k=2903)
    assert vault_sig["k"] == 2903
    dec_case = bank_service.decrypt_dispute_case(store, case_id, budi)
    ver_vault_pdf = bank_service.verify_pdf_ecdsa(
        dec_case["pdf_bytes"], domain=dom, expected_Q=budi["Q"], users=store["users"]
    )
    assert ver_vault_pdf["status"] == "VERIFIED"
    assert ver_vault_pdf["is_valid"] is True
