"""
ecdsa.py
Implementasi Algoritma Tanda Tangan Digital Elliptic Curve (ECDSA)
menggunakan SHA-256 sesuai standar NIST FIPS 186-5 & SEC 1 v2.0,
termasuk pembangkitan nonce deterministik RFC 6979 dan normalisasi Low-S.
"""

import hashlib
import hmac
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
    standar ECDSA (NIST FIPS 186-5 Bagian 6.4).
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


def _bits2int(b: bytes, qlen: int) -> int:
    """RFC 6979 Bagian 2.3.2: konversi urutan bit ke bilangan bulat sepanjang qlen bit."""
    blen = len(b) * 8
    val = int.from_bytes(b, byteorder="big")
    if blen > qlen:
        val >>= blen - qlen
    return val


def _int2octets(x: int, rlen: int) -> bytes:
    """RFC 6979 Bagian 2.3.3: pengkodean bilangan bulat ke rlen oktet big-endian."""
    return x.to_bytes(rlen, byteorder="big")


def _bits2octets(b: bytes, q: int, qlen: int, rlen: int) -> bytes:
    """RFC 6979 Bagian 2.3.4: reduksi urutan bit modulo q lalu dikodekan ke rlen oktet."""
    z1 = _bits2int(b, qlen)
    z2 = z1 - q
    if z2 < 0:
        z2 = z1
    return _int2octets(z2 % q, rlen)


def generate_deterministic_k(
    message: str | bytes,
    d: int,
    n: int,
    G: tuple[int, int] = None,
    p: int = None,
    a: int = None,
    b: int = None,
) -> int:
    """
    Membangkitkan nonce deterministik k dalam [1, n - 1] sesuai RFC 6979 Bagian 3.2
    (HMAC-DRBG berbasis SHA-256) sebagaimana diadopsi NIST FIPS 186-5 untuk mencegah
    serangan pemakaian ulang nonce (nonce reuse) dan pembangkit acak lemah.
    """
    if isinstance(n, bool) or not isinstance(n, int) or n <= 2:
        raise ValueError(f"Orde subgrup n={n} harus lebih besar dari 2.")
    if isinstance(d, bool) or not isinstance(d, int) or not (1 <= d < n):
        raise ValueError(f"Kunci privat d harus berada pada rentang 1 <= d <= {n - 1}.")

    if isinstance(message, str):
        data = message.encode("utf-8")
    elif isinstance(message, (bytes, bytearray)):
        data = bytes(message)
    else:
        raise ValueError("Pesan harus berupa string (str) atau bytes.")

    h1 = hashlib.sha256(data).digest()
    hlen = len(h1)
    qlen = n.bit_length()
    rlen = (qlen + 7) // 8

    bx = _int2octets(d, rlen) + _bits2octets(h1, n, qlen, rlen)

    V = b"\x01" * hlen
    K = b"\x00" * hlen

    K = hmac.new(K, V + b"\x00" + bx, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + bx, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()

    z = _bits2int(h1, qlen)

    for _ in range(MAX_SIGN_ATTEMPTS):
        T = b""
        while len(T) < rlen:
            V = hmac.new(K, V, hashlib.sha256).digest()
            T += V
        k = _bits2int(T, qlen)
        if 1 <= k < n:
            if G is None or p is None or a is None or b is None:
                return k
            R = scalar_mult(k, G, p, a, b)
            if R is not None:
                r = R[0] % n
                if r != 0:
                    s = (mod_inverse(k, n) * (z + r * d)) % n
                    if s != 0:
                        return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()

    raise ValueError(
        f"Gagal membangkitkan nonce deterministik RFC 6979 dalam {MAX_SIGN_ATTEMPTS} iterasi."
    )


def normalize_low_s(s: int, n: int) -> int:
    """
    Menormalisasi komponen s ke bentuk kanonis Low-S (s <= n // 2) untuk
    mencegah signature malleability (r, s) <-> (r, n - s).
    """
    return n - s if s > n // 2 else s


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
    deterministic: bool = False,
    low_s: bool = False,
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
        if low_s:
            s = normalize_low_s(s, n)

        return {
            "r": r,
            "s": s,
            "z": z,
            "k": custom_k,
            "R": R,
            "trace": trace,
            "nonce_mode": "manual",
        }

    if deterministic:
        k = generate_deterministic_k(message, d, n, G=G, p=p, a=a, b=b)
        R, trace = scalar_mult_trace(k, G, p, a, b)
        r = R[0] % n
        k_inv = mod_inverse(k, n)
        s = (k_inv * (z + r * d)) % n
        if low_s:
            s = normalize_low_s(s, n)
        return {
            "r": r,
            "s": s,
            "z": z,
            "k": k,
            "R": R,
            "trace": trace,
            "nonce_mode": "rfc6979",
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
        if low_s:
            s = normalize_low_s(s, n)

        return {
            "r": r,
            "s": s,
            "z": z,
            "k": k,
            "R": R,
            "trace": trace,
            "nonce_mode": "csprng",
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
