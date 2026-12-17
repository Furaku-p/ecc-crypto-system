"""
test_ecc_elgamal.py
Pengujian unit test kriptosistem Elliptic Curve ElGamal dan pemetaan Koblitz
"""

import pytest
from ecc_core import is_on_curve, point_add, point_negate, scalar_mult
from ecc_elgamal import (
    decode_point_to_char,
    decrypt_text,
    encode_char_to_point,
    encrypt_text,
    generate_keypair,
)


# ----------------------------------------------------------------------------
# Pengujian Pemetaan Karakter Koblitz (Encode & Decode)
# ----------------------------------------------------------------------------
def test_koblitz_encode_decode_both_prime_mod4_cases():
    # Kasus 1: p = 3001 (p = 1 mod 4 -> Tonelli-Shanks)
    # Kasus 2: p = 4099 (p = 3 mod 4 -> jalur cepat p+1/4)
    sample_chars = "AZaz09 !?@#&*()_+-=[]{}|;:',.<>/"

    for p, a, b in ((3001, 2, 3), (4099, 2, 3)):
        for ch in sample_chars:
            encoded1 = encode_char_to_point(ch, p, a, b)
            encoded2 = encode_char_to_point(ch, p, a, b)

            # Deterministik dan titik berada di kurva
            assert encoded1["point"] == encoded2["point"]
            assert encoded1["j"] == encoded2["j"]
            assert is_on_curve(encoded1["point"], p, a, b) is True

            # Dekode kembali tepat ke karakter semula
            assert decode_point_to_char(encoded1["point"], p) == ch


def test_koblitz_small_prime_and_input_errors():
    # p terlalu kecil untuk ruang karakter ASCII (minimal 128 * KOBLITZ_K)
    with pytest.raises(ValueError):
        encode_char_to_point("A", 17, 2, 2)
    with pytest.raises(ValueError):
        encode_char_to_point("A", 97, 2, 3)
    with pytest.raises(ValueError):
        encode_char_to_point(" ", 1009, 2, 3)

    # Input bukan satu karakter
    with pytest.raises(ValueError):
        encode_char_to_point("AB", 3001, 2, 3)
    with pytest.raises(ValueError):
        encode_char_to_point("", 3001, 2, 3)

    # decode_point_to_char input tidak valid
    with pytest.raises(ValueError):
        decode_point_to_char(None, 3001)
    with pytest.raises(ValueError):
        decode_point_to_char((3005, 10), 3001)


# ----------------------------------------------------------------------------
# Pengujian Pembangkitan Kunci, Enkripsi & Dekripsi ECC-ElGamal
# ----------------------------------------------------------------------------
def test_ecc_elgamal_deterministic_roundtrip():
    p, a, b, G, n = 4099, 2, 3, (5, 954), 1009
    kp = generate_keypair(p, a, b, G, n, preferred_d=137)

    assert kp["d"] == 137
    assert kp["Q"] == scalar_mult(137, G, p, a, b)

    plaintext = "ECC-2026"
    custom_k = [11, 29, 43, 67, 89, 101, 151, 211]

    enc = encrypt_text(plaintext, kp["Q"], p, a, b, G, n, custom_k_list=custom_k)
    assert len(enc["cipher_pairs"]) == len(plaintext)
    assert len(enc["records"]) == len(plaintext)

    # Verifikasi rumus C1 = k*G dan C2 = M + k*Q pada tiap karakter
    for idx, rec in enumerate(enc["records"]):
        k_val = custom_k[idx]
        expected_c1 = scalar_mult(k_val, G, p, a, b)
        expected_c2 = point_add(rec["M"], scalar_mult(k_val, kp["Q"], p, a, b), p, a, b)
        assert rec["k"] == k_val
        assert rec["C1"] == expected_c1
        assert rec["C2"] == expected_c2
        assert enc["cipher_pairs"][idx] == (expected_c1, expected_c2)

    dec = decrypt_text(enc["cipher_pairs"], kp["d"], p, a, b, n)
    assert dec["plaintext"] == plaintext

    # Verifikasi langkah dekripsi M = C2 + (-d*C1)
    for enc_rec, dec_rec in zip(enc["records"], dec["records"]):
        assert dec_rec["M"] == enc_rec["M"]
        assert dec_rec["neg_S"] == point_negate(dec_rec["shared_S"], p)
        assert dec_rec["char"] == enc_rec["char"]


def test_ecc_elgamal_random_encryption_and_empty_text():
    p, a, b, G, n = 3001, 2, 3, (3, 6), 109
    kp = generate_keypair(p, a, b, G, n)

    plaintext = "Kriptografi Kurva Eliptik!"
    enc1 = encrypt_text(plaintext, kp["Q"], p, a, b, G, n)
    enc2 = encrypt_text(plaintext, kp["Q"], p, a, b, G, n)

    # Enkripsi probabilistik: kecil kemungkinan seluruh pasangan sama persis
    assert enc1["cipher_pairs"] != enc2["cipher_pairs"]

    dec1 = decrypt_text(enc1["cipher_pairs"], kp["d"], p, a, b, n)
    dec2 = decrypt_text(enc2["cipher_pairs"], kp["d"], p, a, b, n)
    assert dec1["plaintext"] == plaintext
    assert dec2["plaintext"] == plaintext

    # Teks kosong tetap valid
    enc_empty = encrypt_text("", kp["Q"], p, a, b, G, n)
    assert enc_empty["cipher_pairs"] == []
    assert decrypt_text([], kp["d"], p, a, b, n)["plaintext"] == ""


def test_ecc_elgamal_validation_errors():
    p, a, b, G, n = 3001, 2, 3, (3, 6), 109
    kp = generate_keypair(p, a, b, G, n, preferred_d=17)

    # Kunci publik Q di luar kurva atau bukan anggota subgrup berorde n
    with pytest.raises(ValueError):
        encrypt_text("HI", (3, 7), p, a, b, G, n)
    with pytest.raises(ValueError):
        encrypt_text("HI", (1, 1473), p, a, b, G, n)

    # custom_k di luar rentang [1, n - 1]
    with pytest.raises(ValueError):
        encrypt_text("HI", kp["Q"], p, a, b, G, n, custom_k_list=[0, 5])
    with pytest.raises(ValueError):
        encrypt_text("HI", kp["Q"], p, a, b, G, n, custom_k_list=[5, n])

    # Kurva terlalu kecil untuk pemetaan karakter
    kp_small = generate_keypair(17, 2, 2, (5, 1), 19, preferred_d=5)
    with pytest.raises(ValueError):
        encrypt_text("A", kp_small["Q"], 17, 2, 2, (5, 1), 19, custom_k_list=[3])

    # Dekripsi dengan d tidak valid atau titik ciphertext di luar kurva
    enc = encrypt_text("OK", kp["Q"], p, a, b, G, n, custom_k_list=[7, 13])
    with pytest.raises(ValueError):
        decrypt_text(enc["cipher_pairs"], 0, p, a, b, n)
    with pytest.raises(ValueError):
        decrypt_text([((3, 7), enc["cipher_pairs"][0][1])], kp["d"], p, a, b, n)
