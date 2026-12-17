"""
test_ecdh.py
Pengujian unit test protokol pertukaran kunci ECDH dan enkripsi terautentikasi
"""

import pytest
from ecc_core import is_on_curve, scalar_mult
from ecdh import (
    compute_shared_secret,
    decrypt_message,
    encrypt_message,
    generate_keypair,
    validate_dh_domain,
)

# Domain valid untuk pengujian:
# Kurva 1 (textbook): E_17(2, 2), G = (5, 1), n = 19
# Kurva 2 (p = 1 mod 4): E_3001(2, 3), G = (3, 6), n = 109 (titik (1, 1473) berorde 218)


# ----------------------------------------------------------------------------
# Pengujian Validasi Domain & Pembangkitan Kunci ECDH
# ----------------------------------------------------------------------------
def test_validate_dh_domain():
    ok1, _ = validate_dh_domain(17, 2, 2, (5, 1), 19)
    assert ok1 is True

    ok2, _ = validate_dh_domain(3001, 2, 3, (3, 6), 109)
    assert ok2 is True

    # Kurva singular
    ok_sing, _ = validate_dh_domain(17, 0, 0, (0, 0), 19)
    assert ok_sing is False

    # Generator None atau di luar kurva
    ok_none, _ = validate_dh_domain(17, 2, 2, None, 19)
    assert ok_none is False
    ok_off, _ = validate_dh_domain(17, 2, 2, (5, 2), 19)
    assert ok_off is False

    # Orde n tidak prima atau tidak sesuai dengan orde G
    ok_comp, _ = validate_dh_domain(17, 2, 2, (5, 1), 15)
    assert ok_comp is False
    ok_wrong_n, _ = validate_dh_domain(17, 2, 2, (5, 1), 17)
    assert ok_wrong_n is False


def test_ecdh_generate_keypair_deterministic_and_random():
    p, a, b, G, n = 17, 2, 2, (5, 1), 19

    kp = generate_keypair(p, a, b, G, n, preferred_d=7)
    assert kp["d"] == 7
    assert kp["Q"] == scalar_mult(7, G, p, a, b)
    assert is_on_curve(kp["Q"], p, a, b) is True
    assert kp["trace"][-1]["after"] == kp["Q"]

    kp_rand = generate_keypair(p, a, b, G, n)
    assert 1 <= kp_rand["d"] < n
    assert kp_rand["Q"] == scalar_mult(kp_rand["d"], G, p, a, b)

    # Error validasi kunci privat di luar rentang
    with pytest.raises(ValueError):
        generate_keypair(p, a, b, G, n, preferred_d=0)
    with pytest.raises(ValueError):
        generate_keypair(p, a, b, G, n, preferred_d=n)
    with pytest.raises(ValueError):
        generate_keypair(p, a, b, G, n, preferred_d=True)


# ----------------------------------------------------------------------------
# Pengujian Pertukaran Rahasia Bersama (Shared Secret & Session Key)
# ----------------------------------------------------------------------------
def test_ecdh_shared_secret_deterministic():
    p, a, b, G, n = 3001, 2, 3, (3, 6), 109

    alice = generate_keypair(p, a, b, G, n, preferred_d=23)
    bob = generate_keypair(p, a, b, G, n, preferred_d=71)

    secret_alice = compute_shared_secret(alice["d"], bob["Q"], p, a, b, n)
    secret_bob = compute_shared_secret(bob["d"], alice["Q"], p, a, b, n)

    assert secret_alice["S"] == secret_bob["S"]
    assert secret_alice["shared_point"] == secret_bob["shared_point"]
    assert secret_alice["session_key"] == secret_bob["session_key"]
    assert len(secret_alice["session_key"]) == 64
    assert secret_alice["trace"][-1]["after"] == secret_alice["S"]


def test_ecdh_shared_secret_random_flow():
    p, a, b, G, n = 4099, 2, 3, (5, 954), 1009

    alice = generate_keypair(p, a, b, G, n)
    bob = generate_keypair(p, a, b, G, n)

    secret_alice = compute_shared_secret(alice["d"], bob["Q"], p, a, b, n)
    secret_bob = compute_shared_secret(bob["d"], alice["Q"], p, a, b, n)

    assert secret_alice["S"] == secret_bob["S"]
    assert secret_alice["session_key"] == secret_bob["session_key"]


def test_ecdh_shared_secret_validation_errors():
    p, a, b, n = 3001, 2, 3, 109

    # peer_Q = None
    with pytest.raises(ValueError):
        compute_shared_secret(10, None, p, a, b, n)

    # peer_Q tidak berada pada kurva
    with pytest.raises(ValueError):
        compute_shared_secret(10, (3, 7), p, a, b, n)

    # peer_Q berada pada kurva tetapi bukan anggota subgrup berorde n = 109 (orde = 218)
    wrong_subgroup_point = (1, 1473)
    assert is_on_curve(wrong_subgroup_point, p, a, b) is True
    with pytest.raises(ValueError):
        compute_shared_secret(10, wrong_subgroup_point, p, a, b, n)

    # private_d di luar rentang
    with pytest.raises(ValueError):
        compute_shared_secret(0, (3, 6), p, a, b, n)
    with pytest.raises(ValueError):
        compute_shared_secret(n, (3, 6), p, a, b, n)


# ----------------------------------------------------------------------------
# Pengujian Enkripsi & Dekripsi Simetris Terautentikasi
# ----------------------------------------------------------------------------
def test_ecdh_authenticated_message_roundtrip():
    p, a, b, G, n = 3001, 2, 3, (3, 6), 109
    alice = generate_keypair(p, a, b, G, n, preferred_d=19)
    bob = generate_keypair(p, a, b, G, n, preferred_d=47)

    key_alice = compute_shared_secret(alice["d"], bob["Q"], p, a, b, n)["session_key"]
    key_bob = compute_shared_secret(bob["d"], alice["Q"], p, a, b, n)["session_key"]

    plaintext = "Rahasia ECDH 2026: Halo Bob! Kunci sesi aman."
    packet1 = encrypt_message(plaintext, key_alice)
    packet2 = encrypt_message(plaintext, key_alice)

    # Nonce acak menghasilkan ciphertext berbeda untuk plaintext identik
    assert packet1["nonce"] != packet2["nonce"]
    assert packet1["ciphertext"] != packet2["ciphertext"]

    res1 = decrypt_message(packet1, key_bob)
    assert res1["is_valid"] is True
    assert res1["status"] == "VERIFIED"
    assert res1["plaintext"] == plaintext

    # Uji string kosong
    empty_pkt = encrypt_message("", key_alice)
    empty_res = decrypt_message(empty_pkt, key_bob)
    assert empty_res["is_valid"] is True
    assert empty_res["plaintext"] == ""


def test_ecdh_tamper_detection_and_invalid_key():
    p, a, b, G, n = 3001, 2, 3, (3, 6), 109
    alice = generate_keypair(p, a, b, G, n, preferred_d=11)
    bob = generate_keypair(p, a, b, G, n, preferred_d=29)
    eve = generate_keypair(p, a, b, G, n, preferred_d=53)

    session_key = compute_shared_secret(alice["d"], bob["Q"], p, a, b, n)["session_key"]
    wrong_key = compute_shared_secret(eve["d"], bob["Q"], p, a, b, n)["session_key"]

    packet = encrypt_message("Transfer Rp10.000.000", session_key)

    # Manipulasi 1 bit pada ciphertext
    ct_bytes = bytearray.fromhex(packet["ciphertext"])
    ct_bytes[0] ^= 0x01
    tampered_ct = dict(packet, ciphertext=ct_bytes.hex())
    res_ct = decrypt_message(tampered_ct, session_key)
    assert res_ct["is_valid"] is False
    assert res_ct["status"] == "TAMPERED"
    assert res_ct["plaintext"] is None

    # Manipulasi nonce
    nonce_bytes = bytearray.fromhex(packet["nonce"])
    nonce_bytes[-1] ^= 0xFF
    tampered_nonce = dict(packet, nonce=nonce_bytes.hex())
    assert decrypt_message(tampered_nonce, session_key)["is_valid"] is False

    # Manipulasi tag
    tampered_tag = dict(packet, tag="0" * 64)
    assert decrypt_message(tampered_tag, session_key)["is_valid"] is False

    # Dekripsi dengan kunci sesi yang salah
    assert decrypt_message(packet, wrong_key)["is_valid"] is False

    # Format paket rusak
    assert decrypt_message({"nonce": "abcd"}, session_key)["is_valid"] is False

    # Format kunci sesi tidak valid melempar ValueError
    with pytest.raises(ValueError):
        encrypt_message("tes", "kunci_bukan_hex")
    with pytest.raises(ValueError):
        decrypt_message(packet, "aabbcc")
