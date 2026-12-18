"""
ecc_elgamal.py
Implementasi Kriptosistem Kunci Publik Elliptic Curve ElGamal (ECC-ElGamal)
dengan Pemetaan Karakter ke Titik Kurva Metode Koblitz Deterministik.
"""

import secrets
from ecc_core import (
    is_on_curve,
    is_prime,
    point_add,
    point_negate,
    scalar_mult,
    scalar_mult_trace,
    validate_curve,
)

# ----------------------------------------------------------------------------
# Konstanta Pemetaan Karakter Koblitz
# ----------------------------------------------------------------------------
KOBLITZ_K = 20
MIN_ASCII_SPACE = 128
MAX_RANDOM_K_RETRIES = 100


# ----------------------------------------------------------------------------
# Helper Akar Kuadrat Modular (Tonelli-Shanks) & Validasi Domain
# ----------------------------------------------------------------------------
def _mod_sqrt(rhs: int, p: int) -> int | None:
    """
    Menghitung akar kuadrat modular terkecil y dalam [0, (p - 1) // 2]
    sehingga y^2 = rhs (mod p) untuk bilangan prima ganjil p > 3.
    Mengembalikan None jika rhs bukan residu kuadratik modulo p.
    """
    rhs = rhs % p
    if rhs == 0:
        return 0

    # Uji Kriteria Euler: rhs^((p - 1) / 2) mod p == 1
    if pow(rhs, (p - 1) // 2, p) != 1:
        return None

    # Jalur cepat untuk p = 3 (mod 4)
    if p % 4 == 3:
        y = pow(rhs, (p + 1) // 4, p)
        return min(y, p - y)

    # Algoritma Tonelli-Shanks untuk kasus umum p = 1 (mod 4)
    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1

    # Cari non-residu kuadratik terkecil z
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1

    m = s
    c = pow(z, q, p)
    t = pow(rhs, q, p)
    r = pow(rhs, (q + 1) // 2, p)

    while t != 1:
        i = 1
        temp = (t * t) % p
        while temp != 1:
            temp = (temp * temp) % p
            i += 1

        b_val = pow(c, 1 << (m - i - 1), p)
        m = i
        c = (b_val * b_val) % p
        t = (t * c) % p
        r = (r * b_val) % p

    return min(r, p - r)


def _validate_domain(
    p: int,
    a: int,
    b: int,
    G: tuple[int, int],
    n: int,
) -> None:
    """Validasi internal parameter domain ECC (p, a, b, G, n) dan melempar ValueError jika tidak valid."""
    is_valid, message = validate_curve(p, a, b)
    if not is_valid:
        raise ValueError(message)

    if G is None:
        raise ValueError("Titik generator G tidak boleh berupa titik tak hingga O.")
    if not is_on_curve(G, p, a, b):
        raise ValueError(f"Titik generator G={G} tidak berada pada kurva eliptik.")

    if isinstance(n, bool) or not isinstance(n, int) or n <= 2 or not is_prime(n):
        raise ValueError(f"Orde subgrup n={n} harus berupa bilangan prima lebih besar dari 2.")
    if scalar_mult(n, G, p, a, b) is not None:
        raise ValueError(f"Titik generator G={G} tidak memiliki orde n={n} (n * G != O).")


# ----------------------------------------------------------------------------
# Pembangkitan Pasangan Kunci ECC-ElGamal
# ----------------------------------------------------------------------------
def generate_keypair(
    p: int,
    a: int,
    b: int,
    G: tuple[int, int],
    n: int,
    preferred_d: int = None,
) -> dict:
    """
    Membangkitkan pasangan kunci ECC-ElGamal:
    Kunci Privat: d dengan 1 <= d <= n - 1
    Kunci Publik: Q = d * G pada kurva E(GF(p)).
    """
    _validate_domain(p, a, b, G, n)

    if preferred_d is not None:
        if isinstance(preferred_d, bool) or not isinstance(preferred_d, int):
            raise ValueError("Kunci privat d harus berupa bilangan bulat.")
        if not (1 <= preferred_d < n):
            raise ValueError(f"Kunci privat d harus berada pada rentang 1 <= d <= {n - 1}.")
        d = preferred_d
    else:
        d = secrets.randbelow(n - 1) + 1

    Q, trace = scalar_mult_trace(d, G, p, a, b)

    return {
        "p": p,
        "a": a,
        "b": b,
        "G": G,
        "n": n,
        "d": d,
        "Q": Q,
        "trace": trace,
    }


# ----------------------------------------------------------------------------
# Pemetaan Karakter <-> Titik Kurva (Metode Koblitz Deterministik)
# ----------------------------------------------------------------------------
def encode_char_to_point(ch: str, p: int, a: int, b: int) -> dict:
    """
    Memetakan satu karakter menjadi titik valid M = (x, y) pada kurva
    y^2 = x^3 + a*x + b (mod p) secara deterministik menggunakan metode Koblitz:
    x = ord(ch) * KOBLITZ_K + j untuk j terkecil dalam [0, KOBLITZ_K - 1]
    yang menghasilkan residu kuadratik, dengan y akar kuadrat terkecil.
    Prasyarat: p >= max(128, ord(ch) + 1) * KOBLITZ_K.
    """
    if not isinstance(ch, str) or len(ch) != 1:
        raise ValueError("Parameter ch harus berupa tepat satu karakter string.")

    is_valid, message = validate_curve(p, a, b)
    if not is_valid:
        raise ValueError(message)

    codepoint = ord(ch)
    min_required_p = max(MIN_ASCII_SPACE, codepoint + 1) * KOBLITZ_K
    if p < min_required_p:
        raise ValueError(
            f"Modulus p={p} terlalu kecil untuk ruang karakter '{ch}' "
            f"(codepoint={codepoint}); diperlukan minimal p >= {min_required_p}."
        )

    base_x = codepoint * KOBLITZ_K
    for j in range(KOBLITZ_K):
        x = base_x + j
        rhs = (x * x * x + a * x + b) % p
        y = _mod_sqrt(rhs, p)
        if y is not None:
            point = (x, y)
            return {
                "char": ch,
                "codepoint": codepoint,
                "j": j,
                "point": point,
                "M": point,
                "koblitz_k": KOBLITZ_K,
            }

    raise ValueError(
        f"Gagal memetakan karakter '{ch}' ke titik kurva dalam {KOBLITZ_K} percobaan Koblitz."
    )


def decode_point_to_char(M: tuple[int, int], p: int) -> str:
    """
    Mengembalikan titik kurva M = (x, y) menjadi karakter asli menggunakan
    rumus invers Koblitz: codepoint = x // KOBLITZ_K.
    """
    if isinstance(p, bool) or not isinstance(p, int) or p <= 3:
        raise ValueError(f"Modulus p={p} harus lebih besar dari 3.")
    if M is None or not isinstance(M, tuple) or len(M) != 2:
        raise ValueError("Titik pesan M harus berupa pasangan koordinat (x, y) dan bukan None.")

    x, y = M
    if not (0 <= x < p and 0 <= y < p):
        raise ValueError(f"Koordinat titik M={M} berada di luar rentang GF({p}).")

    codepoint = x // KOBLITZ_K
    if not (0 <= codepoint <= 0x10FFFF) or (0xD800 <= codepoint <= 0xDFFF):
        raise ValueError(f"Nilai codepoint={codepoint} dari titik M={M} tidak valid.")

    return chr(codepoint)


# ----------------------------------------------------------------------------
# Enkripsi & Dekripsi Teks ECC-ElGamal
# ----------------------------------------------------------------------------
def encrypt_text(
    plaintext: str,
    Q: tuple[int, int],
    p: int,
    a: int,
    b: int,
    G: tuple[int, int],
    n: int,
    custom_k_list: list[int] = None,
) -> dict:
    """
    Mengenkripsi teks plaintext per karakter dengan skema ECC-ElGamal:
    C1 = k * G
    C2 = M + k * Q
    Mengembalikan daftar pasangan titik (C1, C2) dan jejak per karakter.
    """
    if not isinstance(plaintext, str):
        raise ValueError("Plaintext harus berupa string (str).")

    _validate_domain(p, a, b, G, n)

    if Q is None:
        raise ValueError("Kunci publik Q tidak boleh berupa titik tak hingga O.")
    if not is_on_curve(Q, p, a, b):
        raise ValueError(f"Kunci publik Q={Q} tidak berada pada kurva eliptik.")
    if scalar_mult(n, Q, p, a, b) is not None:
        raise ValueError(f"Kunci publik Q={Q} tidak berada pada subgrup berorde n={n}.")

    cipher_pairs: list[tuple[tuple[int, int], tuple[int, int]]] = []
    records: list[dict] = []

    for idx, ch in enumerate(plaintext):
        encoded = encode_char_to_point(ch, p, a, b)
        M = encoded["point"]

        use_custom_k = custom_k_list is not None and idx < len(custom_k_list)
        if use_custom_k:
            k = custom_k_list[idx]
            if isinstance(k, bool) or not isinstance(k, int) or not (1 <= k < n):
                raise ValueError(
                    f"Nilai k pada indeks {idx} harus berada pada rentang 1 <= k <= {n - 1}."
                )
            C1, c1_trace = scalar_mult_trace(k, G, p, a, b)
            kQ, kq_trace = scalar_mult_trace(k, Q, p, a, b)
            C2 = point_add(M, kQ, p, a, b)
            if C2 is None:
                raise ValueError(
                    f"Nilai k={k} menghasilkan C2 = O untuk karakter '{ch}'; pilih nilai k lain."
                )
        else:
            C1 = None
            C2 = None
            kQ = None
            c1_trace = []
            kq_trace = []
            k = 0
            for _ in range(MAX_RANDOM_K_RETRIES):
                candidate_k = secrets.randbelow(n - 1) + 1
                cand_c1, cand_c1_trace = scalar_mult_trace(candidate_k, G, p, a, b)
                cand_kq, cand_kq_trace = scalar_mult_trace(candidate_k, Q, p, a, b)
                cand_c2 = point_add(M, cand_kq, p, a, b)
                if cand_c1 is not None and cand_c2 is not None:
                    k = candidate_k
                    C1, c1_trace = cand_c1, cand_c1_trace
                    kQ, kq_trace = cand_kq, cand_kq_trace
                    C2 = cand_c2
                    break
            else:
                raise ValueError(
                    f"Gagal memilih nonce acak k yang valid untuk karakter '{ch}'."
                )

        cipher_pairs.append((C1, C2))
        records.append({
            "index": idx + 1,
            "char": ch,
            "codepoint": encoded["codepoint"],
            "j": encoded["j"],
            "M": M,
            "k": k,
            "C1": C1,
            "kQ": kQ,
            "C2": C2,
            "c1_trace": c1_trace,
            "kq_trace": kq_trace,
        })

    return {
        "cipher_pairs": cipher_pairs,
        "records": records,
    }


def decrypt_text(
    cipher_pairs: list[tuple[tuple[int, int], tuple[int, int]]],
    d: int,
    p: int,
    a: int,
    b: int,
    n: int,
) -> dict:
    """
    Mendekripsi daftar pasangan titik (C1, C2) menggunakan kunci privat d:
    S = d * C1
    M = C2 + (-S)
    lalu mengembalikan teks asli hasil dekode titik Koblitz.
    """
    is_valid, message = validate_curve(p, a, b)
    if not is_valid:
        raise ValueError(message)

    if isinstance(n, bool) or not isinstance(n, int) or n <= 2 or not is_prime(n):
        raise ValueError(f"Orde subgrup n={n} harus berupa bilangan prima lebih besar dari 2.")

    if isinstance(d, bool) or not isinstance(d, int) or not (1 <= d < n):
        raise ValueError(f"Kunci privat d harus berada pada rentang 1 <= d <= {n - 1}.")

    chars: list[str] = []
    records: list[dict] = []

    for idx, pair in enumerate(cipher_pairs):
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise ValueError(f"Pasangan ciphertext pada indeks {idx} harus berupa tuple (C1, C2).")
        C1, C2 = pair
        if C1 is None or not is_on_curve(C1, p, a, b):
            raise ValueError(f"Titik C1={C1} pada indeks {idx} tidak berada pada kurva eliptik.")
        if scalar_mult(n, C1, p, a, b) is not None:
            raise ValueError(
                f"Titik C1={C1} pada indeks {idx} tidak berada pada subgrup berorde n={n}."
            )
        if not is_on_curve(C2, p, a, b):
            raise ValueError(f"Titik C2={C2} pada indeks {idx} tidak berada pada kurva eliptik.")

        shared_S, s_trace = scalar_mult_trace(d, C1, p, a, b)
        neg_S = point_negate(shared_S, p)
        M = point_add(C2, neg_S, p, a, b)
        ch = decode_point_to_char(M, p)

        chars.append(ch)
        records.append({
            "index": idx + 1,
            "C1": C1,
            "C2": C2,
            "shared_S": shared_S,
            "neg_S": neg_S,
            "M": M,
            "char": ch,
            "codepoint": ord(ch),
            "trace": s_trace,
        })

    return {
        "plaintext": "".join(chars),
        "records": records,
    }
