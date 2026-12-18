"""
test_security_and_standards.py
Pengujian kepatuhan standar kriptografi (NIST P-256, RFC 6979, RFC 5869 HKDF)
serta verifikasi empiris serangan & mitigasi keamanan ECC.
"""

import math
import pytest

import bank_service
import ecc_core
import ecc_elgamal
import ecdh
import ecdsa


# ----------------------------------------------------------------------------
# 1. Kepatuhan Standar: NIST P-256 (FIPS 186-5 / SEC 2) & RFC 6979
# ----------------------------------------------------------------------------
def test_nist_p256_domain_and_ecdh_interoperability():
    dom = ecc_core.STANDARD_CURVES["NIST_P256"]
    p, a, b, G, n = dom["p"], dom["a"], dom["b"], dom["G"], dom["n"]

    ok, msg = ecdh.validate_dh_domain(p, a, b, G, n)
    assert ok is True, msg

    alice = ecdh.generate_keypair(p, a, b, G, n)
    bob = ecdh.generate_keypair(p, a, b, G, n)

    sec_a = ecdh.compute_shared_secret(alice["d"], bob["Q"], p, a, b, n)
    sec_b = ecdh.compute_shared_secret(bob["d"], alice["Q"], p, a, b, n)

    assert sec_a["S"] == sec_b["S"]
    assert sec_a["session_key"] == sec_b["session_key"]
    assert len(sec_a["session_key"]) == 64

    pkt = ecdh.encrypt_message("Transaksi NIST P-256 Bank Nusantara", sec_a["session_key"])
    dec = ecdh.decrypt_message(pkt, sec_b["session_key"])
    assert dec["is_valid"] is True
    assert dec["plaintext"] == "Transaksi NIST P-256 Bank Nusantara"


def test_rfc6979_p256_official_test_vector():
    """
    Verifikasi bit-for-bit terhadap vektor uji resmi IETF RFC 6979 Lampiran A.2.5
    (ECDSA, NIST P-256 / 256-bit prime field, SHA-256, pesan 'sample').
    """
    dom = ecc_core.STANDARD_CURVES["NIST_P256"]
    p, a, b, G, n = dom["p"], dom["a"], dom["b"], dom["G"], dom["n"]

    d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    expected_Ux = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
    expected_Uy = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
    expected_k = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
    expected_r = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
    expected_s = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8

    kp = ecdsa.generate_keypair(p, a, b, G, n, preferred_d=d)
    assert kp["Q"] == (expected_Ux, expected_Uy)

    sig = ecdsa.sign_message("sample", d, p, a, b, G, n, deterministic=True)
    assert sig["nonce_mode"] == "rfc6979"
    assert sig["k"] == expected_k
    assert sig["r"] == expected_r
    assert sig["s"] == expected_s

    ver = ecdsa.verify_signature("sample", sig, kp["Q"], p, a, b, G, n)
    assert ver["is_valid"] is True
    assert ver["status"] == "VERIFIED"


# ----------------------------------------------------------------------------
# 2. Simulasi Serangan & Bukti Mitigasi Keamanan ECC
# ----------------------------------------------------------------------------
def test_ecdsa_nonce_reuse_key_recovery_and_rfc6979_mitigation():
    """
    Membuktikan pemakaian ulang nonce k pada dua pesan berbeda membocorkan kunci privat d,
    serta memverifikasi bahwa mode RFC 6979 menghasilkan k unik untuk tiap pesan berbeda.
    """
    dom = bank_service.BANK_ECC_DOMAIN
    p, a, b, G, n = dom["p"], dom["a"], dom["b"], dom["G"], dom["n"]
    d_secret = 1237
    reused_k = 2903

    m1 = "Persetujuan Pencairan Sengketa #101 Rp 2.500.000"
    m2 = "Persetujuan Pencairan Sengketa #102 Rp 5.000.000"

    sig1 = ecdsa.sign_message(m1, d_secret, p, a, b, G, n, custom_k=reused_k)
    sig2 = ecdsa.sign_message(m2, d_secret, p, a, b, G, n, custom_k=reused_k)
    assert sig1["r"] == sig2["r"]

    # Pemulihan aljabar oleh penyerang hanya dari (z1, s1, z2, s2, r)
    z1, s1, r = sig1["z"], sig1["s"], sig1["r"]
    z2, s2 = sig2["z"], sig2["s"]
    recovered_k = ((z1 - z2) * ecc_core.mod_inverse((s1 - s2) % n, n)) % n
    recovered_d = (((s1 * recovered_k - z1) % n) * ecc_core.mod_inverse(r, n)) % n

    assert recovered_k == reused_k
    assert recovered_d == d_secret

    # Mitigasi RFC 6979: pesan berbeda menghasilkan nonce deterministik berbeda
    det1 = ecdsa.sign_message(m1, d_secret, p, a, b, G, n, deterministic=True)
    det2 = ecdsa.sign_message(m2, d_secret, p, a, b, G, n, deterministic=True)
    assert det1["k"] != det2["k"]
    # Pesan identik dengan kunci identik menghasilkan tanda tangan identik
    det1_again = ecdsa.sign_message(m1, d_secret, p, a, b, G, n, deterministic=True)
    assert det1["r"] == det1_again["r"] and det1["s"] == det1_again["s"]


def test_ecdsa_malleability_and_low_s_normalization():
    """Membuktikan (r, n - s) juga lolos verifikasi baku, sedangkan low_s=True menormalisasi s <= n // 2."""
    dom = bank_service.BANK_ECC_DOMAIN
    p, a, b, G, n = dom["p"], dom["a"], dom["b"], dom["G"], dom["n"]
    kp = ecdsa.generate_keypair(p, a, b, G, n, preferred_d=1237)

    msg = "Uji Malleability ECDSA"
    sig = ecdsa.sign_message(msg, kp["d"], p, a, b, G, n, deterministic=True)
    malleated = {"r": sig["r"], "s": n - sig["s"]}

    assert ecdsa.verify_signature(msg, malleated, kp["Q"], p, a, b, G, n)["is_valid"] is True

    sig_low = ecdsa.sign_message(msg, kp["d"], p, a, b, G, n, deterministic=True, low_s=True)
    assert 1 <= sig_low["s"] <= n // 2
    assert ecdsa.verify_signature(msg, sig_low, kp["Q"], p, a, b, G, n)["is_valid"] is True


def test_ecdlp_bsgs_attack_on_small_demo_curve():
    """
    Baby-Step Giant-Step (BSGS) memecahkan ECDLP pada kurva edukasi E_10007(3,6)
    dalam O(sqrt(n)) (~101 langkah), membuktikan mengapa kurva 14-bit hanya cocok
    untuk transparansi demo dan kurva >=256-bit (NIST P-256) wajib untuk produksi.
    """
    dom = bank_service.BANK_ECC_DOMAIN
    p, a, b, G, n = dom["p"], dom["a"], dom["b"], dom["G"], dom["n"]
    target_d = 1237
    Q = ecc_core.scalar_mult(target_d, G, p, a, b)

    m = math.isqrt(n) + 1
    baby_steps = {}
    cur = None
    for j in range(m):
        baby_steps[cur] = j
        cur = ecc_core.point_add(cur, G, p, a, b)

    neg_mG = ecc_core.point_negate(ecc_core.scalar_mult(m, G, p, a, b), p)
    gamma = Q
    recovered_d = None
    for i in range(m):
        if gamma in baby_steps:
            recovered_d = i * m + baby_steps[gamma]
            break
        gamma = ecc_core.point_add(gamma, neg_mG, p, a, b)

    assert recovered_d == target_d


def test_small_subgroup_confinement_rejected_across_all_schemes():
    """
    Pada kurva E_3001(2,3) dengan generator G=(3,6) berorde n=109, titik P=(1,1473)
    berada pada kurva tetapi berorde 218 (di luar subgrup n=109). Seluruh skema
    (ECDH, ECC-ElGamal encrypt/decrypt, ECDSA verify) wajib menolaknya.
    """
    p, a, b, G, n = 3001, 2, 3, (3, 6), 109
    bad_subgroup_pt = (1, 1473)
    assert ecc_core.is_on_curve(bad_subgroup_pt, p, a, b) is True
    assert ecc_core.scalar_mult(n, bad_subgroup_pt, p, a, b) is not None

    with pytest.raises(ValueError):
        ecdh.compute_shared_secret(17, bad_subgroup_pt, p, a, b, n)

    with pytest.raises(ValueError):
        ecc_elgamal.encrypt_text("A", bad_subgroup_pt, p, a, b, G, n)

    with pytest.raises(ValueError):
        ecc_elgamal.decrypt_text([(bad_subgroup_pt, G)], 17, p, a, b, n)

    kp = ecdsa.generate_keypair(p, a, b, G, n, preferred_d=17)
    sig = ecdsa.sign_message("uji", kp["d"], p, a, b, G, n, deterministic=True)
    ver = ecdsa.verify_signature("uji", sig, bad_subgroup_pt, p, a, b, G, n)
    assert ver["is_valid"] is False
    assert ver["status"] == "INVALID_SIGNATURE"


def test_pdf_public_key_spoofing_rejected_and_full_vault_key_rotation():
    """
    1. Memastikan serangan public-key spoofing pada metadata PDF ditolak sebagai KEY_MISMATCH.
    2. Memastikan rotasi kunci memperbarui vault_key sehingga vault_key lama tidak lagi valid.
    """
    store = bank_service.create_initial_bank_store()
    budi = store["users"]["demo_customer"]
    dom = store["domain"]
    raw_pdf = bank_service.generate_dispute_pdf(bank_service.generate_demo_case_input())

    # Simulasi penyerang menandatangani PDF dengan kunci miliknya sambil menyamar sebagai demo_customer
    attacker_kp = ecdsa.generate_keypair(dom["p"], dom["a"], dom["b"], dom["G"], dom["n"], preferred_d=7777)
    fake_signer = {
        "username": "demo_customer",
        "full_name": "Budi Santoso",
        "d": attacker_kp["d"],
        "Q": attacker_kp["Q"],
        "fingerprint": bank_service.compute_public_key_fingerprint(attacker_kp["Q"]),
    }
    spoofed_pdf, _ = bank_service.sign_pdf_ecdsa(raw_pdf, fake_signer, domain=dom, deterministic=True)

    # Verifikasi tanpa expected_Q namun dengan direktori pengguna wajib menolak (KEY_MISMATCH)
    ver_spoof = bank_service.verify_pdf_ecdsa(spoofed_pdf, domain=dom, users=store["users"])
    assert ver_spoof["is_valid"] is False
    assert ver_spoof["status"] == "KEY_MISMATCH"
    assert ver_spoof["key_registry_match"] is False

    # Uji rotasi kunci penuh: vault_key berubah dan ciphertext lama tidak terbaca oleh vault_key lama
    case_id = next(iter(store["cases"].keys()))
    old_vault_key = budi["vault_key"]
    bank_service.rotate_user_ecc_keypair(store, "demo_customer", preferred_d=4447)
    assert store["users"]["demo_customer"]["vault_key"] != old_vault_key

    # vault_key lama tidak lagi bisa mendekripsi encrypted_fields kasus
    stale_attempt = ecdh.decrypt_message(store["cases"][case_id]["encrypted_fields"], old_vault_key)
    assert stale_attempt["is_valid"] is False
    assert stale_attempt["status"] == "TAMPERED"

    # Kunci baru tetap dapat mendekripsi kasus dengan utuh
    dec = bank_service.decrypt_dispute_case(store, case_id, store["users"]["demo_customer"])
    assert dec["tier2"]["atm_stan"] == "STAN8841"


def test_bank_service_end_to_end_on_nist_p256():
    """Memastikan seluruh layanan Bank Nusantara berjalan penuh pada kurva standar NIST P-256."""
    store = bank_service.create_initial_bank_store(domain=bank_service.NIST_P256_DOMAIN)
    budi = store["users"]["demo_customer"]
    siti = store["users"]["auditor_bank"]
    case_id = next(iter(store["cases"].keys()))

    dec = bank_service.decrypt_dispute_case(store, case_id, budi)
    assert dec["tier2"]["atm_stan"] == "STAN8841"

    sig_rec = bank_service.sign_case_pdf_in_vault(store, case_id, budi, deterministic=True)
    assert sig_rec["curve"] == "NIST P-256 (secp256r1)"

    dec_signed = bank_service.decrypt_dispute_case(store, case_id, budi)
    ver = bank_service.verify_pdf_ecdsa(
        dec_signed["pdf_bytes"],
        domain=store["domain"],
        expected_Q=budi["Q"],
        users=store["users"],
    )
    assert ver["is_valid"] is True
    assert ver["status"] == "VERIFIED"

    req = bank_service.create_share_request(store, case_id, siti["username"], "Audit P-256")
    app = bank_service.approve_share_request(store, req["share_id"], budi)
    unl = bank_service.unlock_shared_case(store, req["share_id"], siti)
    assert unl["session_key"] == app["session_key"]
    assert unl["approval_code"] == app["approval_code"]
