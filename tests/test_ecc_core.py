"""
test_ecc_core.py
Pengujian unit test untuk modul primitif matematika Elliptic Curve Cryptography (ECC)
"""

import pytest
from ecc_core import (
    MAX_PRIME_VALUE,
    MAX_SCALAR_STEPS,
    is_prime,
    gcd,
    extended_gcd,
    mod_inverse,
    validate_curve,
    is_on_curve,
    point_negate,
    point_add,
    scalar_mult_trace,
    scalar_mult,
    order_of_point,
)


# ----------------------------------------------------------------------------
# Pengujian Teori Bilangan & Aritmetika Modular
# ----------------------------------------------------------------------------
def test_is_prime():
    assert is_prime(-7) is False
    assert is_prime(0) is False
    assert is_prime(1) is False
    assert is_prime(False) is False
    assert is_prime(True) is False
    assert is_prime(2) is True
    assert is_prime(3) is True
    assert is_prime(17) is True
    assert is_prime(97) is True
    assert is_prime(7919) is True
    assert is_prime(4) is False
    assert is_prime(9) is False
    assert is_prime(25) is False
    assert is_prime(100) is False


def test_gcd_and_extended_gcd():
    assert gcd(48, 18) == 6
    assert gcd(17, 31) == 1
    assert gcd(0, 5) == 5
    assert gcd(5, 0) == 5
    assert gcd(-48, 18) == 6

    g, x, y = extended_gcd(30, 20)
    assert g == 10
    assert 30 * x + 20 * y == g

    g_neg, x_neg, y_neg = extended_gcd(-30, 20)
    assert g_neg == 10
    assert (-30) * x_neg + 20 * y_neg == g_neg


def test_mod_inverse():
    # 3 * 5 = 15 = 1 (mod 7)
    assert mod_inverse(3, 7) == 5
    # Bilangan negatif: (-3) * 2 = -6 = 1 (mod 7)
    assert mod_inverse(-3, 7) == 2
    assert (11 * mod_inverse(11, 97)) % 97 == 1

    with pytest.raises(ValueError):
        mod_inverse(4, 8)
    with pytest.raises(ValueError):
        mod_inverse(0, 17)
    with pytest.raises(ValueError):
        mod_inverse(3, 1)


# ----------------------------------------------------------------------------
# Pengujian Validasi Kurva & Keanggotaan Titik
# ----------------------------------------------------------------------------
def test_validate_curve():
    # Kurva textbook valid: y^2 = x^3 + 2x + 2 (mod 17)
    ok, _ = validate_curve(17, 2, 2)
    assert ok is True

    # Koefisien negatif tetap valid selama diskriminan != 0 mod p
    ok_neg, _ = validate_curve(17, -1, 1)
    assert ok_neg is True

    # p <= 3 tidak valid untuk bentuk Weierstrass singkat
    ok_small, _ = validate_curve(3, 1, 1)
    assert ok_small is False
    ok_two, _ = validate_curve(2, 1, 1)
    assert ok_two is False

    # p bukan prima
    ok_comp, _ = validate_curve(15, 2, 2)
    assert ok_comp is False

    # p melebihi batas MAX_PRIME_VALUE
    ok_big, _ = validate_curve(MAX_PRIME_VALUE + 1, 2, 2)
    assert ok_big is False

    # Kurva singular: 4*0^3 + 27*0^2 = 0 (mod 17)
    ok_sing1, _ = validate_curve(17, 0, 0)
    assert ok_sing1 is False

    # Kurva singular: 4*(-3)^3 + 27*(2)^2 = -108 + 108 = 0 (mod 17)
    ok_sing2, _ = validate_curve(17, -3, 2)
    assert ok_sing2 is False


def test_is_on_curve():
    p, a, b = 17, 2, 2
    # Titik tak hingga O (None) selalu berada pada kurva
    assert is_on_curve(None, p, a, b) is True

    # Titik valid pada E_17(2, 2): (5, 1), (6, 3), (10, 6)
    assert is_on_curve((5, 1), p, a, b) is True
    assert is_on_curve((6, 3), p, a, b) is True
    assert is_on_curve((10, 6), p, a, b) is True

    # Titik tidak berada pada kurva atau koordinat di luar GF(p)
    assert is_on_curve((5, 2), p, a, b) is False
    assert is_on_curve((22, 1), p, a, b) is False
    assert is_on_curve((-1, 1), p, a, b) is False
    assert is_on_curve((0, 0), 3, 1, 1) is False


# ----------------------------------------------------------------------------
# Pengujian Operasi Grup Titik (Negasi, Identitas, Invers, Doubling, Addition)
# ----------------------------------------------------------------------------
def test_point_negate():
    assert point_negate(None, 17) is None
    assert point_negate((5, 1), 17) == (5, 16)
    assert point_negate((5, 16), 17) == (5, 1)
    # Titik dengan y = 0 adalah invers dari dirinya sendiri
    assert point_negate((0, 0), 23) == (0, 0)

    with pytest.raises(ValueError):
        point_negate((5, 1), 0)


def test_point_add_identity_and_inverse():
    p, a, b = 17, 2, 2
    G = (5, 1)
    neg_G = point_negate(G, p)

    # Identitas O + P = P, P + O = P, O + O = O
    assert point_add(None, G, p, a, b) == G
    assert point_add(G, None, p, a, b) == G
    assert point_add(None, None, p, a, b) is None

    # Invers: G + (-G) = O
    assert point_add(G, neg_G, p, a, b) is None
    assert point_add(neg_G, G, p, a, b) is None

    # Penggandaan titik dengan y = 0 menghasilkan O: pada E_23(1, 0), P = (0, 0)
    assert point_add((0, 0), (0, 0), 23, 1, 0) is None


def test_point_add_doubling_and_chord():
    p, a, b = 17, 2, 2
    G = (5, 1)

    # Doubling: 2G = (6, 3)
    P2 = point_add(G, G, p, a, b)
    assert P2 == (6, 3)
    assert is_on_curve(P2, p, a, b) is True

    # Penjumlahan titik berbeda (chord): 3G = 2G + G = (10, 6)
    P3 = point_add(P2, G, p, a, b)
    assert P3 == (10, 6)
    assert is_on_curve(P3, p, a, b) is True

    # Sifat komutatif: P + Q == Q + P
    assert point_add(P2, G, p, a, b) == point_add(G, P2, p, a, b)

    # Sifat asosiatif: (G + 2G) + 3G == G + (2G + 3G)
    left = point_add(point_add(G, P2, p, a, b), P3, p, a, b)
    right = point_add(G, point_add(P2, P3, p, a, b), p, a, b)
    assert left == right


# ----------------------------------------------------------------------------
# Pengujian Perkalian Skalar (Double-and-Add) & Akurasi Trace
# ----------------------------------------------------------------------------
def test_scalar_mult_and_repeated_addition():
    p, a, b = 17, 2, 2
    G = (5, 1)

    # Kasus batas k = 0 dan P = None
    assert scalar_mult(0, G, p, a, b) is None
    assert scalar_mult(5, None, p, a, b) is None

    # Bandingkan Double-and-Add dengan penjumlahan berulang untuk k = 0..24
    expected = None
    for k in range(25):
        assert scalar_mult(k, G, p, a, b) == expected
        expected = point_add(expected, G, p, a, b)

    # Orde G = 19, sehingga 18G = -G, 19G = O, 20G = G
    assert scalar_mult(18, G, p, a, b) == point_negate(G, p)
    assert scalar_mult(19, G, p, a, b) is None
    assert scalar_mult(20, G, p, a, b) == G

    # Skalar negatif: (-k) * G == -(k * G)
    assert scalar_mult(-1, G, p, a, b) == point_negate(G, p)
    assert scalar_mult(-3, G, p, a, b) == point_negate((10, 6), p)
    assert point_add(scalar_mult(7, G, p, a, b), scalar_mult(-7, G, p, a, b), p, a, b) is None


def test_scalar_mult_trace_accuracy():
    p, a, b = 17, 2, 2
    G = (5, 1)

    # k = 0 dan P = None menghasilkan trace kosong
    res_zero, trace_zero = scalar_mult_trace(0, G, p, a, b)
    assert res_zero is None
    assert trace_zero == []

    res_inf, trace_inf = scalar_mult_trace(13, None, p, a, b)
    assert res_inf is None
    assert trace_inf == []

    # k = 13 = 1101_2 -> 4 langkah Double-and-Add
    k = 13
    R, trace = scalar_mult_trace(k, G, p, a, b)
    bits = [int(bit_char) for bit_char in bin(k)[2:]]

    assert len(trace) == len(bits)
    assert trace[-1]["after"] == R
    assert R == scalar_mult(k, G, p, a, b)

    prev_point = None
    for idx, entry in enumerate(trace, start=1):
        expected_bit = bits[idx - 1]
        assert entry["step"] == idx
        assert entry["bit"] == expected_bit
        assert entry["before"] == prev_point

        expected_doubled = point_add(prev_point, prev_point, p, a, b)
        assert entry["after_double"] == expected_doubled

        if expected_bit == 1:
            assert entry["operation"] == "DOUBLE + ADD"
            expected_after = point_add(expected_doubled, G, p, a, b)
        else:
            assert entry["operation"] == "DOUBLE"
            expected_after = expected_doubled

        assert entry["after"] == expected_after
        assert is_on_curve(entry["after"], p, a, b) is True
        prev_point = entry["after"]


def test_scalar_mult_dh_symmetry_on_larger_curve():
    # Kurva y^2 = x^3 + 2x + 3 (mod 97), titik valid G = (17, 10)
    p, a, b = 97, 2, 3
    G = (17, 10)
    assert is_on_curve(G, p, a, b) is True

    # Sifat ECDH: dA * (dB * G) == dB * (dA * G)
    pub_a = scalar_mult(23, G, p, a, b)
    pub_b = scalar_mult(41, G, p, a, b)
    shared_a = scalar_mult(23, pub_b, p, a, b)
    shared_b = scalar_mult(41, pub_a, p, a, b)
    assert shared_a == shared_b
    assert is_on_curve(shared_a, p, a, b) is True


# ----------------------------------------------------------------------------
# Pengujian Orde Titik & Kasus Galat ValueError
# ----------------------------------------------------------------------------
def test_order_of_point():
    # Orde titik tak hingga O adalah 1
    assert order_of_point(None, 17, 2, 2) == 1

    # Orde titik (0, 0) pada E_23(1, 0) adalah 2
    assert order_of_point((0, 0), 23, 1, 0) == 2

    # Orde titik G = (5, 1) pada E_17(2, 2) adalah 19
    n = order_of_point((5, 1), 17, 2, 2)
    assert n == 19
    assert scalar_mult(n, (5, 1), 17, 2, 2) is None

    # Orde titik (3, 6) pada E_97(2, 3) adalah 5
    n_small = order_of_point((3, 6), 97, 2, 3)
    assert n_small == 5
    assert scalar_mult(n_small, (3, 6), 97, 2, 3) is None


def test_value_error_cases():
    # point_add dengan titik di luar kurva, modulus invalid, atau kurva singular
    with pytest.raises(ValueError):
        point_add((5, 2), (5, 1), 17, 2, 2)
    with pytest.raises(ValueError):
        point_add((5, 1), (5, 2), 17, 2, 2)
    with pytest.raises(ValueError):
        point_add((1, 1), (1, 1), 3, 1, 1)
    with pytest.raises(ValueError):
        point_add(None, None, 17, 0, 0)

    # scalar_mult / scalar_mult_trace dengan kurva tidak valid atau input salah
    with pytest.raises(ValueError):
        scalar_mult(5, (5, 1), 15, 2, 2)
    with pytest.raises(ValueError):
        scalar_mult(5, (5, 2), 17, 2, 2)
    with pytest.raises(ValueError):
        scalar_mult_trace(True, (5, 1), 17, 2, 2)
    with pytest.raises(ValueError):
        scalar_mult(5, None, MAX_PRIME_VALUE + 1, 2, 2)

    # order_of_point dengan parameter tidak valid atau max_steps tidak mencukupi
    with pytest.raises(ValueError):
        order_of_point((5, 1), 15, 2, 2)
    with pytest.raises(ValueError):
        order_of_point((5, 2), 17, 2, 2)
    with pytest.raises(ValueError):
        order_of_point((5, 1), 17, 2, 2, max_steps=0)
    with pytest.raises(ValueError):
        order_of_point((5, 1), 17, 2, 2, max_steps=MAX_SCALAR_STEPS + 1)
    with pytest.raises(ValueError):
        order_of_point((5, 1), 17, 2, 2, max_steps=10)
