"""
ecc_core.py
Modul Primitif Matematika Murni Elliptic Curve Cryptography (ECC) atas GF(p)
Implementasi mandiri tanpa dependensi pustaka kriptografi eksternal.
"""

# ----------------------------------------------------------------------------
# Konstanta Batas Keamanan Komputasi
# ----------------------------------------------------------------------------
MAX_PRIME_VALUE = 10**13
MAX_SCALAR_STEPS = 200000


# ----------------------------------------------------------------------------
# Primitif Teori Bilangan & Aritmetika Modular
# ----------------------------------------------------------------------------
def is_prime(n: int) -> bool:
    """
    Uji keprimaan bilangan bulat menggunakan metode Trial Division 6k +/- 1.
    Mengembalikan True jika n bilangan prima, False jika sebaliknya.
    """
    if isinstance(n, bool) or n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0 or n % 3 == 0:
        return False
    i = 5
    while i * i <= n:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    return True


def gcd(a: int, b: int) -> int:
    """Menghitung Pembagi Bersama Terbesar (PBB) dengan Algoritma Euclidean."""
    a, b = abs(a), abs(b)
    while b != 0:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """
    Algoritma Euclidean Diperluas (Extended Euclidean Algorithm).
    Menghasilkan tuple (gcd, x, y) yang memenuhi: a*x + b*y = gcd(a, b) dengan gcd >= 0.
    """
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_x, x = x, old_x - quotient * x
        old_y, y = y, old_y - quotient * y

    if old_r < 0:
        return -old_r, -old_x, -old_y
    return old_r, old_x, old_y


def mod_inverse(a: int, m: int) -> int:
    """
    Menghitung invers perkalian modular a^-1 mod m sehingga (a * x) mod m == 1.
    Prasyarat: m > 1 dan gcd(a, m) == 1.
    """
    if m <= 1:
        raise ValueError(f"Modulus m={m} harus lebih besar dari 1.")
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"Invers modular tidak ditemukan karena gcd({a}, {m}) != 1.")
    return x % m


# ----------------------------------------------------------------------------
# Validasi Kurva Eliptik & Titik pada GF(p)
# ----------------------------------------------------------------------------
def validate_curve(p: int, a: int, b: int) -> tuple[bool, str]:
    """
    Validasi parameter kurva eliptik bentuk Weierstrass singkat:
    y^2 = x^3 + a*x + b (mod p).
    Syarat: p bilangan prima dengan 3 < p <= MAX_PRIME_VALUE dan diskriminan
    4*a^3 + 27*b^2 mod p != 0 (kurva non-singular).
    """
    if p <= 3:
        return False, f"Modulus p={p} harus lebih besar dari 3 untuk kurva Weierstrass singkat."
    if p > MAX_PRIME_VALUE:
        return False, f"Modulus p={p} melebihi batas maksimum MAX_PRIME_VALUE={MAX_PRIME_VALUE}."
    if not is_prime(p):
        return False, f"Modulus p={p} bukan bilangan prima."

    a_mod = a % p
    b_mod = b % p
    a_cube = ((a_mod * a_mod) % p * a_mod) % p
    b_sq = (b_mod * b_mod) % p
    discriminant = (4 * a_cube + 27 * b_sq) % p

    if discriminant == 0:
        return False, f"Kurva singular karena diskriminan 4a^3 + 27b^2 mod {p} == 0."

    return True, "Parameter kurva eliptik valid."


def is_on_curve(P: tuple[int, int] | None, p: int, a: int, b: int) -> bool:
    """
    Memeriksa apakah titik P berada pada kurva y^2 = x^3 + a*x + b (mod p).
    Titik tak hingga O direpresentasikan oleh None dan selalu bernilai True.
    """
    if P is None:
        return True
    if p <= 3:
        return False

    x, y = P
    if not (0 <= x < p and 0 <= y < p):
        return False

    lhs = (y * y) % p
    rhs = (x * x * x + a * x + b) % p
    return lhs == rhs


# ----------------------------------------------------------------------------
# Operasi Grup Titik Kurva Eliptik
# ----------------------------------------------------------------------------
def point_negate(P: tuple[int, int] | None, p: int) -> tuple[int, int] | None:
    """
    Menghitung invers aditif titik -P pada GF(p).
    Rumus: -O = O, sedangkan -(x, y) = (x mod p, (-y) mod p).
    """
    if p <= 0:
        raise ValueError(f"Modulus p={p} harus berupa bilangan bulat positif.")
    if P is None:
        return None
    x, y = P
    return (x % p, (-y) % p)


def point_add(
    P: tuple[int, int] | None,
    Q: tuple[int, int] | None,
    p: int,
    a: int,
    b: int,
) -> tuple[int, int] | None:
    """
    Menghitung penjumlahan dua titik R = P + Q pada kurva y^2 = x^3 + a*x + b (mod p).
    Menangani identitas (None), invers P + (-P) = None, penggandaan titik (P == Q)
    dengan gradien lambda = (3*x1^2 + a) * (2*y1)^-1 mod p, serta penjumlahan titik
    berbeda (P != Q) dengan gradien lambda = (y2 - y1) * (x2 - x1)^-1 mod p.
    """
    if p <= 3:
        raise ValueError(f"Modulus p={p} harus berupa bilangan prima lebih besar dari 3.")

    a_mod = a % p
    b_mod = b % p
    discriminant = (4 * ((a_mod * a_mod) % p * a_mod) + 27 * (b_mod * b_mod)) % p
    if discriminant == 0:
        raise ValueError(f"Kurva singular karena diskriminan 4a^3 + 27b^2 mod {p} == 0.")

    if not is_on_curve(P, p, a, b):
        raise ValueError(f"Titik P={P} tidak berada pada kurva eliptik.")
    if not is_on_curve(Q, p, a, b):
        raise ValueError(f"Titik Q={Q} tidak berada pada kurva eliptik.")

    # Kasus 1: Elemen identitas O (None)
    if P is None:
        return Q
    if Q is None:
        return P

    x1, y1 = P
    x2, y2 = Q

    # Kasus 2: Titik saling invers P + (-P) = O (termasuk penggandaan saat y1 == 0)
    if x1 == x2 and (y1 + y2) % p == 0:
        return None

    # Kasus 3: Penggandaan titik (Point Doubling, P == Q)
    if P == Q:
        numerator = (3 * x1 * x1 + a) % p
        denominator = (2 * y1) % p
    # Kasus 4: Penjumlahan dua titik berbeda (Chord Slope, P != Q)
    else:
        numerator = (y2 - y1) % p
        denominator = (x2 - x1) % p

    slope = (numerator * mod_inverse(denominator, p)) % p
    x3 = (slope * slope - x1 - x2) % p
    y3 = (slope * (x1 - x3) - y1) % p
    return (x3, y3)


# ----------------------------------------------------------------------------
# Perkalian Skalar (Double-and-Add) & Orde Titik
# ----------------------------------------------------------------------------
def scalar_mult_trace(
    k: int,
    P: tuple[int, int] | None,
    p: int,
    a: int,
    b: int,
) -> tuple[tuple[int, int] | None, list[dict]]:
    """
    Menghitung perkalian skalar R = k * P menggunakan algoritma Double-and-Add
    (MSB ke LSB) sekaligus mencatat jejak tiap langkah untuk tampilan UI.
    Prasyarat: kurva valid, P berada pada kurva, dan k bilangan bulat.
    Jika k == 0 atau P is None, mengembalikan (None, []).
    Jika k < 0, dihitung sebagai |k| * (-P).
    """
    is_valid, message = validate_curve(p, a, b)
    if not is_valid:
        raise ValueError(message)
    if not is_on_curve(P, p, a, b):
        raise ValueError(f"Titik P={P} tidak berada pada kurva eliptik.")
    if isinstance(k, bool) or not isinstance(k, int):
        raise ValueError("Skalar k harus berupa bilangan bulat.")

    if k == 0 or P is None:
        return None, []

    if k < 0:
        scalar = -k
        base = point_negate(P, p)
    else:
        scalar = k
        base = P

    if scalar.bit_length() > MAX_SCALAR_STEPS:
        raise ValueError(
            f"Panjang bit skalar k ({scalar.bit_length()}) melebihi batas maksimum {MAX_SCALAR_STEPS}."
        )

    R: tuple[int, int] | None = None
    trace: list[dict] = []
    bits = bin(scalar)[2:]

    for step, bit_char in enumerate(bits, start=1):
        bit = int(bit_char)
        before = R
        doubled = point_add(R, R, p, a, b)

        if bit == 1:
            R = point_add(doubled, base, p, a, b)
            operation = "DOUBLE + ADD"
        else:
            R = doubled
            operation = "DOUBLE"

        trace.append({
            "step": step,
            "bit": bit,
            "operation": operation,
            "before": before,
            "after_double": doubled,
            "after": R,
        })

    return R, trace


def scalar_mult(
    k: int,
    P: tuple[int, int] | None,
    p: int,
    a: int,
    b: int,
) -> tuple[int, int] | None:
    """
    Menghitung perkalian skalar k * P pada kurva eliptik dengan metode Double-and-Add.
    """
    R, _ = scalar_mult_trace(k, P, p, a, b)
    return R


def order_of_point(
    P: tuple[int, int] | None,
    p: int,
    a: int,
    b: int,
    max_steps: int = 10000,
) -> int:
    """
    Menghitung orde n dari titik P, yaitu bilangan bulat positif terkecil n >= 1
    sehingga n * P = O (None), dengan batas pencarian maksimal max_steps.
    Prasyarat: kurva valid, P berada pada kurva, dan 1 <= max_steps <= MAX_SCALAR_STEPS.
    """
    is_valid, message = validate_curve(p, a, b)
    if not is_valid:
        raise ValueError(message)
    if not is_on_curve(P, p, a, b):
        raise ValueError(f"Titik P={P} tidak berada pada kurva eliptik.")
    if max_steps < 1:
        raise ValueError(f"Batas langkah max_steps={max_steps} harus minimal 1.")
    if max_steps > MAX_SCALAR_STEPS:
        raise ValueError(
            f"Batas langkah max_steps={max_steps} melebihi batas maksimum {MAX_SCALAR_STEPS}."
        )

    # Orde titik tak hingga O adalah 1 karena 1 * O = O
    if P is None:
        return 1

    current: tuple[int, int] | None = P
    for step in range(1, max_steps + 1):
        if current is None:
            return step
        if step < max_steps:
            current = point_add(current, P, p, a, b)

    raise ValueError(
        f"Orde titik P={P} tidak ditemukan dalam batas {max_steps} langkah."
    )
