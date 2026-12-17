"""
ecdsa.py
Implementasi Algoritma Tanda Tangan Digital Elliptic Curve (ECDSA)
menggunakan SHA-256 sesuai standar FIPS 186-4 / SEC 1 tanpa pustaka kriptografi eksternal.
"""

import hashlib
import secrets
from ecc_core import (
    is_on_curve,
    is_prime,
    mod_inverse,
    point_add,
    scalar_mult,
    scalar_mult_trace,
    validate_curve,
)

# ----------------------------------------------------------------------------
# Konstanta Batas Percobaan Penandatanganan
# ----------------------------------------------------------------------------
MAX_SIGN_ATTEMPTS = 1000


# ----------------------------------------------------------------------------
# Helper Validasi Domain & Pemetaan Hash Pesan
# ----------------------------------------------------------------------------
def _validate_domain(
    p: int,
    a: int,
    b: int,
    G: tuple[int, int],
    n: int,
) -> None:
    """Validasi internal parameter domain ECDSA (p, a, b, G, n)."""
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


def hash_message_to_int(message: str | bytes, n: int) -> int:
    """
    Menghitung ringkasan SHA-256 dari pesan (str UTF-8 atau bytes) lalu memotong
    ke L_n bit paling kiri (leftmost bits) dengan L_n = n.bit_length() sesuai
    standar ECDSA (FIPS 186-4).
    """
    if isinstance(n, bool) or not isinstance(n, int) or n <= 1:
        raise ValueError(f"Orde subgrup n={n} harus lebih besar dari 1.")

    if isinstance(message, str):
        data = message.encode("utf-8")
    elif isinstance(message, (bytes, bytearray)):
        data = bytes(message)
    else:
        raise ValueError("Pesan harus berupa string (str) atau bytes.")

    digest = hashlib.sha256(data).digest()
    h = int.from_bytes(digest, byteorder="big")

    digest_bits = len(digest) * 8
    bit_len_n = n.bit_length()
    if digest_bits > bit_len_n:
        return h >> (digest_bits - bit_len_n)
    return h


# ----------------------------------------------------------------------------
# Pembangkitan Pasangan Kunci ECDSA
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
    Membangkitkan pasangan kunci ECDSA:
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
# Penandatanganan & Verifikasi Digital ECDSA
# ----------------------------------------------------------------------------
def sign_message(
    message: str | bytes,
    d: int,
    p: int,
    a: int,
    b: int,
    G: tuple[int, int],
    n: int,
    custom_k: int = None,
) -> dict:
    """
    Membuat tanda tangan digital ECDSA (r, s) untuk pesan menggunakan kunci privat d:
    z = hash_message_to_int(message, n)
    R = k * G = (x_R, y_R)
    r = x_R mod n  (harus r != 0)
    s = k^-1 * (z + r * d) mod n  (harus s != 0)
    Jika custom_k diberikan dan menghasilkan r == 0 atau s == 0, melempar ValueError.
    """
    _validate_domain(p, a, b, G, n)

    if isinstance(d, bool) or not isinstance(d, int) or not (1 <= d < n):
        raise ValueError(f"Kunci privat d harus berada pada rentang 1 <= d <= {n - 1}.")

    z = hash_message_to_int(message, n)

    if custom_k is not None:
        if isinstance(custom_k, bool) or not isinstance(custom_k, int):
            raise ValueError("Nonce k harus berupa bilangan bulat.")
        if not (1 <= custom_k < n):
            raise ValueError(f"Nonce k harus berada pada rentang 1 <= k <= {n - 1}.")

        R, trace = scalar_mult_trace(custom_k, G, p, a, b)
        if R is None:
            raise ValueError("Titik R = k * G menghasilkan titik tak hingga O; pilih nilai k lain.")

        r = R[0] % n
        if r == 0:
            raise ValueError(f"Komponen r = R.x mod {n} bernilai 0 untuk k={custom_k}; pilih k lain.")

        k_inv = mod_inverse(custom_k, n)
        s = (k_inv * (z + r * d)) % n
        if s == 0:
            raise ValueError(f"Komponen s bernilai 0 untuk k={custom_k}; pilih nilai k lain.")

        return {
            "r": r,
            "s": s,
            "z": z,
            "k": custom_k,
            "R": R,
            "trace": trace,
        }

    # Mode nonce acak: ulangi hingga r != 0 dan s != 0
    for _ in range(MAX_SIGN_ATTEMPTS):
        k = secrets.randbelow(n - 1) + 1
        R, trace = scalar_mult_trace(k, G, p, a, b)
        if R is None:
            continue
        r = R[0] % n
        if r == 0:
            continue
        k_inv = mod_inverse(k, n)
        s = (k_inv * (z + r * d)) % n
        if s == 0:
            continue

        return {
            "r": r,
            "s": s,
            "z": z,
            "k": k,
            "R": R,
            "trace": trace,
        }

    raise ValueError(
        f"Gagal menghasilkan tanda tangan valid (r != 0, s != 0) dalam {MAX_SIGN_ATTEMPTS} percobaan."
    )


def verify_signature(
    message: str | bytes,
    signature: dict,
    Q: tuple[int, int],
    p: int,
    a: int,
    b: int,
    G: tuple[int, int],
    n: int,
) -> dict:
    """
    Memverifikasi keabsahan tanda tangan ECDSA (r, s) menggunakan kunci publik Q:
    w  = s^-1 mod n
    u1 = (z * w) mod n
    u2 = (r * w) mod n
    R  = u1 * G + u2 * Q
    Sah jika R != O dan R.x mod n == r.
    Mengembalikan dictionary status terstruktur beserta nilai perantara verifikasi.
    """
    _validate_domain(p, a, b, G, n)

    if Q is None or not is_on_curve(Q, p, a, b) or scalar_mult(n, Q, p, a, b) is not None:
        return {
            "status": "INVALID_SIGNATURE",
            "is_valid": False,
            "message": "Kunci publik Q tidak valid atau tidak berada pada subgrup berorde n.",
            "z": None,
            "w": None,
            "u1": None,
            "u2": None,
            "R": None,
        }

    if not isinstance(signature, dict) or "r" not in signature or "s" not in signature:
        return {
            "status": "INVALID_SIGNATURE",
            "is_valid": False,
            "message": "Format tanda tangan tidak valid: harus memuat field 'r' dan 's'.",
            "z": None,
            "w": None,
            "u1": None,
            "u2": None,
            "R": None,
        }

    r = signature["r"]
    s = signature["s"]
    if (
        isinstance(r, bool)
        or isinstance(s, bool)
        or not isinstance(r, int)
        or not isinstance(s, int)
    ):
        return {
            "status": "INVALID_SIGNATURE",
            "is_valid": False,
            "message": "Komponen tanda tangan r dan s harus berupa bilangan bulat.",
            "z": None,
            "w": None,
            "u1": None,
            "u2": None,
            "R": None,
        }

    if not (1 <= r < n and 1 <= s < n):
        return {
            "status": "INVALID_SIGNATURE",
            "is_valid": False,
            "message": f"Komponen tanda tangan (r={r}, s={s}) berada di luar rentang [1, {n - 1}].",
            "z": None,
            "w": None,
            "u1": None,
            "u2": None,
            "R": None,
        }

    z = hash_message_to_int(message, n)
    w = mod_inverse(s, n)
    u1 = (z * w) % n
    u2 = (r * w) % n

    P1 = scalar_mult(u1, G, p, a, b)
    P2 = scalar_mult(u2, Q, p, a, b)
    R = point_add(P1, P2, p, a, b)

    if R is None:
        return {
            "status": "TAMPERED",
            "is_valid": False,
            "message": "Verifikasi gagal: hasil penjumlahan u1*G + u2*Q adalah titik tak hingga O.",
            "z": z,
            "w": w,
            "u1": u1,
            "u2": u2,
            "R": None,
        }

    if R[0] % n == r:
        return {
            "status": "VERIFIED",
            "is_valid": True,
            "message": "Tanda tangan digital ECDSA sah dan integritas pesan terverifikasi.",
            "z": z,
            "w": w,
            "u1": u1,
            "u2": u2,
            "R": R,
        }

    return {
        "status": "TAMPERED",
        "is_valid": False,
        "message": "Tanda tangan tidak cocok: pesan telah dimodifikasi atau kunci publik tidak sesuai.",
        "z": z,
        "w": w,
        "u1": u1,
        "u2": u2,
        "R": R,
    }
