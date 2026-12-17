"""
test_ecdsa.py
Pengujian unit test algoritma tanda tangan digital ECDSA
"""

import hashlib
import pytest
from ecc_core import mod_inverse, scalar_mult
from ecdsa import (
    generate_keypair,
    hash_message_to_int,
    sign_message,
    verify_signature,
)


# ----------------------------------------------------------------------------
# Pengujian Pemetaan Hash Pesan ke Integer (FIPS 186-4)
# ----------------------------------------------------------------------------
def test_hash_message_to_int():
    msg = "Dokumen Resmi ECC 2026"
    n = 1009  # bit_length = 10

    z_str = hash_message_to_int(msg, n)
    z_bytes = hash_message_to_int(msg.encode("utf-8"), n)
    assert z_str == z_bytes

    # Verifikasi pemotongan ke L_n bit paling kiri dari SHA-256
    full_hash = int.from_bytes(hashlib.sha256(msg.encode("utf-8")).digest(), "big")
    expected_z = full_hash >> (256 - n.bit_length())
    assert z_str == expected_z
    assert 0 <= z_str < (1 << n.bit_length())

    with pytest.raises(ValueError):
        hash_message_to_int(msg, 1)
    with pytest.raises(ValueError):
        hash_message_to_int(12345, n)


# ----------------------------------------------------------------------------
# Pengujian Penandatanganan & Verifikasi ECDSA
# ----------------------------------------------------------------------------
def test_ecdsa_deterministic_sign_and_verify():
    p, a, b, G, n = 4099, 2, 3, (5, 954), 1009
    kp = generate_keypair(p, a, b, G, n, preferred_d=257)
    message = "Kontrak Digital Mahasiswa #17"

    sig = sign_message(message, kp["d"], p, a, b, G, n, custom_k=193)

    # Verifikasi rumus penandatanganan manual
    expected_R = scalar_mult(193, G, p, a, b)
    expected_r = expected_R[0] % n
    expected_z = hash_message_to_int(message, n)
    expected_s = (mod_inverse(193, n) * (expected_z + expected_r * kp["d"])) % n

    assert sig["R"] == expected_R
    assert sig["r"] == expected_r
    assert sig["s"] == expected_s
    assert sig["z"] == expected_z
    assert sig["k"] == 193

    # Verifikasi tanda tangan dan nilai perantara (z, w, u1, u2, R)
    ver = verify_signature(message, sig, kp["Q"], p, a, b, G, n)
    assert ver["status"] == "VERIFIED"
    assert ver["is_valid"] is True
    assert ver["z"] == expected_z
    assert ver["w"] == mod_inverse(sig["s"], n)
    assert ver["u1"] == (expected_z * ver["w"]) % n
    assert ver["u2"] == (sig["r"] * ver["w"]) % n
    assert ver["R"] == expected_R
    assert ver["R"][0] % n == sig["r"]


def test_ecdsa_random_sign_str_and_bytes():
    p, a, b, G, n = 3001, 2, 3, (3, 6), 109
    kp = generate_keypair(p, a, b, G, n)

    msg_bytes = b"\x00\x01payload-biner-ecdsa\xff"
    sig = sign_message(msg_bytes, kp["d"], p, a, b, G, n)
    assert 1 <= sig["r"] < n
    assert 1 <= sig["s"] < n

    ver = verify_signature(msg_bytes, sig, kp["Q"], p, a, b, G, n)
    assert ver["status"] == "VERIFIED"
    assert ver["is_valid"] is True


# ----------------------------------------------------------------------------
# Pengujian Deteksi Manipulasi (Tampering) & Kasus Galat
# ----------------------------------------------------------------------------
def test_ecdsa_tampered_message_signature_and_wrong_key():
    p, a, b, G, n = 4099, 2, 3, (5, 954), 1009
    alice = generate_keypair(p, a, b, G, n, preferred_d=311)
    bob = generate_keypair(p, a, b, G, n, preferred_d=617)

    message = "Sertifikat Lulus Cum Laude"
    sig = sign_message(message, alice["d"], p, a, b, G, n, custom_k=419)

    # Pesan diubah 1 karakter
    ver_tampered_msg = verify_signature(message + "!", sig, alice["Q"], p, a, b, G, n)
    assert ver_tampered_msg["is_valid"] is False
    assert ver_tampered_msg["status"] == "TAMPERED"

    # Komponen s diubah tetap di dalam rentang [1, n - 1]
    tampered_s = (sig["s"] % (n - 1)) + 1
    if tampered_s == sig["s"]:
        tampered_s = (tampered_s % (n - 1)) + 1
    ver_tampered_sig = verify_signature(
        message, {"r": sig["r"], "s": tampered_s}, alice["Q"], p, a, b, G, n
    )
    assert ver_tampered_sig["is_valid"] is False
    assert ver_tampered_sig["status"] == "TAMPERED"

    # Verifikasi menggunakan kunci publik milik pihak lain
    ver_wrong_key = verify_signature(message, sig, bob["Q"], p, a, b, G, n)
    assert ver_wrong_key["is_valid"] is False
    assert ver_wrong_key["status"] == "TAMPERED"


def test_ecdsa_invalid_signature_formats_and_public_key():
    p, a, b, G, n = 3001, 2, 3, (3, 6), 109
    kp = generate_keypair(p, a, b, G, n, preferred_d=17)

    # r atau s di luar rentang [1, n - 1]
    for bad_sig in (
        {"r": 0, "s": 5},
        {"r": 5, "s": 0},
        {"r": n, "s": 5},
        {"r": 5, "s": n},
        {"r": -1, "s": 5},
        {"r": "5", "s": 5},
        {"r": True, "s": 5},
        {"r": 5},
    ):
        res = verify_signature("uji", bad_sig, kp["Q"], p, a, b, G, n)
        assert res["is_valid"] is False
        assert res["status"] == "INVALID_SIGNATURE"

    # Kunci publik Q tidak valid (off-curve atau bukan anggota subgrup berorde n)
    sig = sign_message("uji", kp["d"], p, a, b, G, n, custom_k=29)
    res_off = verify_signature("uji", sig, (3, 7), p, a, b, G, n)
    assert res_off["is_valid"] is False
    assert res_off["status"] == "INVALID_SIGNATURE"

    res_subgroup = verify_signature("uji", sig, (1, 1473), p, a, b, G, n)
    assert res_subgroup["is_valid"] is False
    assert res_subgroup["status"] == "INVALID_SIGNATURE"


def test_ecdsa_sign_value_error_cases():
    p, a, b, G, n = 17, 2, 2, (5, 1), 19

    # d di luar rentang atau custom_k di luar rentang
    with pytest.raises(ValueError):
        sign_message("pesan", 0, p, a, b, G, n, custom_k=5)
    with pytest.raises(ValueError):
        sign_message("pesan", 5, p, a, b, G, n, custom_k=0)
    with pytest.raises(ValueError):
        sign_message("pesan", 5, p, a, b, G, n, custom_k=n)

    # Konstruksi kasus s == 0: pilih d sehingga z + r*d = 0 (mod n)
    message = "uji kasus s nol"
    k = 3
    R = scalar_mult(k, G, p, a, b)
    r = R[0] % n
    z = hash_message_to_int(message, n)
    # Pastikan z % n != 0 agar d berada dalam [1, n - 1]
    assert r != 0
    if z % n != 0:
        bad_d = (-z * mod_inverse(r, n)) % n
        assert 1 <= bad_d < n
        with pytest.raises(ValueError):
            sign_message(message, bad_d, p, a, b, G, n, custom_k=k)
