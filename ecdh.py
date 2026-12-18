"""
ecdh.py
Implementasi Protokol Pertukaran Kunci Elliptic Curve Diffie-Hellman (ECDH)
sesuai NIST SP 800-56A Rev. 3 (validasi kunci publik penuh) dengan derivasi
kunci HKDF-SHA256 (RFC 5869 / NIST SP 800-56C Rev. 2) dan enkripsi simetris
terautentikasi (PRF-CTR HMAC-SHA256 + Encrypt-then-MAC HMAC-SHA256).
"""

import hashlib
import hmac
import secrets
from ecc_core import (
    is_on_curve,
    is_prime,
    scalar_mult,
    scalar_mult_trace,
    validate_curve,
)

# ----------------------------------------------------------------------------
# Konstanta Pemisahan Domain, HKDF-SHA256 (RFC 5869) & Parameter Simetris
# ----------------------------------------------------------------------------
KDF_DOMAIN_TAG = b"ECC-ECDH-HKDF-SHA256-SESSION-v2"
KEYSTREAM_DOMAIN_TAG = b"ECC-ECDH-HMAC-CTR-STREAM-v2"
MAC_DOMAIN_TAG = b"ECC-ECDH-HMAC-SHA256-v2"
NONCE_BYTES = 16
SESSION_KEY_BYTES = 32


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract berbasis HMAC-SHA256 sesuai RFC 5869 Bagian 2.2."""
    if not salt:
        salt = b"\x00" * hashlib.sha256().digest_size
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand berbasis HMAC-SHA256 sesuai RFC 5869 Bagian 2.3."""
    hash_len = hashlib.sha256().digest_size
    if length < 0 or length > 255 * hash_len:
        raise ValueError(f"Panjang keluaran HKDF-Expand {length} di luar batas valid.")
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def hkdf_sha256(ikm: bytes, length: int, salt: bytes = b"", info: bytes = b"") -> bytes:
    """Fungsi derivasi kunci lengkap HKDF-SHA256 (Extract-then-Expand, RFC 5869)."""
    prk = hkdf_extract(salt, ikm)
    return hkdf_expand(prk, info, length)


# ----------------------------------------------------------------------------
# Validasi Domain & Pembangkitan Pasangan Kunci ECDH
# ----------------------------------------------------------------------------
def validate_dh_domain(
    p: int,
    a: int,
    b: int,
    G: tuple[int, int],
    n: int,
) -> tuple[bool, str]:
    """
    Validasi parameter domain ECDH (p, a, b, G, n).
    Syarat: kurva valid (non-singular dengan p prima > 3), titik generator G
    berada pada kurva (bukan O), n bilangan prima > 2, dan n * G = O.
    """
    is_valid, message = validate_curve(p, a, b)
    if not is_valid:
        return False, message

    if G is None:
        return False, "Titik generator G tidak boleh berupa titik tak hingga O."
    if not is_on_curve(G, p, a, b):
        return False, f"Titik generator G={G} tidak berada pada kurva eliptik."

    if isinstance(n, bool) or not isinstance(n, int) or n <= 2 or not is_prime(n):
        return False, f"Orde subgrup n={n} harus berupa bilangan prima lebih besar dari 2."

    # Karena n prima dan G != O, syarat n * G = O menjamin orde tepat G adalah n
    if scalar_mult(n, G, p, a, b) is not None:
        return False, f"Titik generator G={G} tidak memiliki orde n={n} (n * G != O)."

    return True, "Parameter domain ECDH valid."


def generate_keypair(
    p: int,
    a: int,
    b: int,
    G: tuple[int, int],
    n: int,
    preferred_d: int = None,
) -> dict:
    """
    Membangkitkan pasangan kunci ECDH:
    Kunci Privat: d dengan 1 <= d <= n - 1
    Kunci Publik: Q = d * G pada kurva E(GF(p)).
    """
    is_valid, message = validate_dh_domain(p, a, b, G, n)
    if not is_valid:
        raise ValueError(message)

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
# Komputasi Rahasia Bersama & Derivasi Kunci Sesi
# ----------------------------------------------------------------------------
def compute_shared_secret(
    private_d: int,
    peer_Q: tuple[int, int],
    p: int,
    a: int,
    b: int,
    n: int,
) -> dict:
    """
    Menghitung titik rahasia bersama S = d * Q_peer beserta jejak Double-and-Add,
    lalu menurunkan kunci sesi 32-byte (heksadesimal) melalui SHA-256 dengan
    pemisahan domain. Memvalidasi peer_Q berada pada kurva dan subgrup berorde n.
    """
    is_valid, message = validate_curve(p, a, b)
    if not is_valid:
        raise ValueError(message)

    if isinstance(n, bool) or not isinstance(n, int) or n <= 2 or not is_prime(n):
        raise ValueError(f"Orde subgrup n={n} harus berupa bilangan prima lebih besar dari 2.")

    if isinstance(private_d, bool) or not isinstance(private_d, int):
        raise ValueError("Kunci privat d harus berupa bilangan bulat.")
    if not (1 <= private_d < n):
        raise ValueError(f"Kunci privat d harus berada pada rentang 1 <= d <= {n - 1}.")

    if peer_Q is None:
        raise ValueError("Kunci publik lawan bicara tidak boleh berupa titik tak hingga O.")
    if not is_on_curve(peer_Q, p, a, b):
        raise ValueError(f"Kunci publik lawan bicara peer_Q={peer_Q} tidak berada pada kurva.")
    if scalar_mult(n, peer_Q, p, a, b) is not None:
        raise ValueError(
            f"Kunci publik lawan bicara peer_Q={peer_Q} tidak berada pada subgrup berorde n={n}."
        )

    S, trace = scalar_mult_trace(private_d, peer_Q, p, a, b)
    if S is None:
        raise ValueError("Titik rahasia bersama S tidak valid (menghasilkan titik tak hingga O).")

    x_s, y_s = S
    # Pengkodean kanonis koordinat x_S (FE2OSP / SEC 1) + konteks domain untuk HKDF-SHA256
    coord_len = (p.bit_length() + 7) // 8
    ikm = x_s.to_bytes(coord_len, byteorder="big")
    domain_salt = hashlib.sha256(f"p={p}|a={a}|b={b}|n={n}".encode("utf-8")).digest()
    session_key = hkdf_sha256(
        ikm=ikm,
        length=SESSION_KEY_BYTES,
        salt=domain_salt,
        info=KDF_DOMAIN_TAG,
    ).hex()

    return {
        "S": S,
        "shared_point": S,
        "shared_x": x_s,
        "session_key": session_key,
        "trace": trace,
    }


# ----------------------------------------------------------------------------
# Enkripsi & Dekripsi Pesan Terautentikasi (HMAC-SHA256 CTR + Encrypt-then-MAC)
# ----------------------------------------------------------------------------
def _parse_session_key(session_key_hex: str) -> tuple[bytes, bytes]:
    """
    Memvalidasi string kunci sesi heksadesimal 32 byte dan menurunkan pasangan
    kunci enkripsi (enc_key) serta kunci autentikasi (mac_key) secara terpisah
    melalui HKDF-Expand (RFC 5869) dengan pemisahan domain.
    """
    if not isinstance(session_key_hex, str):
        raise ValueError("Kunci sesi harus berupa string heksadesimal.")
    try:
        key_bytes = bytes.fromhex(session_key_hex)
    except ValueError as exc:
        raise ValueError("Format heksadesimal kunci sesi tidak valid.") from exc

    if len(key_bytes) != SESSION_KEY_BYTES:
        raise ValueError(
            f"Panjang kunci sesi harus tepat {SESSION_KEY_BYTES} byte (64 karakter heksadesimal)."
        )

    enc_key = hkdf_expand(key_bytes, KEYSTREAM_DOMAIN_TAG, SESSION_KEY_BYTES)
    mac_key = hkdf_expand(key_bytes, MAC_DOMAIN_TAG, SESSION_KEY_BYTES)
    return enc_key, mac_key


def _generate_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """
    Membangkitkan keystream sepanjang length byte menggunakan PRF HMAC-SHA256
    dalam mode counter (kebal terhadap length-extension attack).
    """
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        block = hmac.new(
            enc_key,
            nonce + counter.to_bytes(4, byteorder="big"),
            hashlib.sha256,
        ).digest()
        stream.extend(block)
        counter += 1
    return bytes(stream[:length])


def encrypt_message(plaintext: str, session_key_hex: str) -> dict:
    """
    Mengenkripsi pesan teks UTF-8 menggunakan keystream SHA-256 CTR dan melampirkan
    tag autentikasi HMAC-SHA256 (skema Encrypt-then-MAC) untuk deteksi manipulasi.
    """
    if not isinstance(plaintext, str):
        raise ValueError("Plaintext harus berupa string (str).")

    enc_key, mac_key = _parse_session_key(session_key_hex)
    plaintext_bytes = plaintext.encode("utf-8")
    nonce = secrets.token_bytes(NONCE_BYTES)

    keystream = _generate_keystream(enc_key, nonce, len(plaintext_bytes))
    ciphertext_bytes = bytes(b ^ k for b, k in zip(plaintext_bytes, keystream))
    tag = hmac.new(
        mac_key,
        MAC_DOMAIN_TAG + nonce + ciphertext_bytes,
        hashlib.sha256,
    ).hexdigest()

    return {
        "nonce": nonce.hex(),
        "ciphertext": ciphertext_bytes.hex(),
        "tag": tag,
    }


def decrypt_message(packet: dict, session_key_hex: str) -> dict:
    """
    Memverifikasi tag autentikasi HMAC-SHA256 dan mendekripsi paket pesan.
    Jika tag tidak cocok atau format paket rusak, mengembalikan status TAMPERED
    tanpa membocorkan plaintext korup.
    """
    enc_key, mac_key = _parse_session_key(session_key_hex)

    if not isinstance(packet, dict):
        return {
            "is_valid": False,
            "status": "TAMPERED",
            "plaintext": None,
            "message": "Format paket tidak valid: harus berupa dictionary.",
        }

    nonce_hex = packet.get("nonce")
    ciphertext_hex = packet.get("ciphertext")
    provided_tag = packet.get("tag")

    if not all(isinstance(val, str) for val in (nonce_hex, ciphertext_hex, provided_tag)):
        return {
            "is_valid": False,
            "status": "TAMPERED",
            "plaintext": None,
            "message": "Paket tidak lengkap: field nonce, ciphertext, dan tag wajib bertipe string.",
        }

    try:
        nonce = bytes.fromhex(nonce_hex)
        ciphertext_bytes = bytes.fromhex(ciphertext_hex)
    except ValueError:
        return {
            "is_valid": False,
            "status": "TAMPERED",
            "plaintext": None,
            "message": "Format heksadesimal pada nonce atau ciphertext tidak valid.",
        }

    if len(nonce) != NONCE_BYTES:
        return {
            "is_valid": False,
            "status": "TAMPERED",
            "plaintext": None,
            "message": f"Panjang nonce tidak sesuai spesifikasi ({NONCE_BYTES} byte).",
        }

    expected_tag = hmac.new(
        mac_key,
        MAC_DOMAIN_TAG + nonce + ciphertext_bytes,
        hashlib.sha256,
    ).hexdigest()

    # Perbandingan waktu konstan untuk mencegah timing attack
    if not hmac.compare_digest(expected_tag, provided_tag.lower()):
        return {
            "is_valid": False,
            "status": "TAMPERED",
            "plaintext": None,
            "message": "Autentikasi gagal: ciphertext, nonce, atau tag telah dimodifikasi atau kunci sesi tidak cocok.",
        }

    keystream = _generate_keystream(enc_key, nonce, len(ciphertext_bytes))
    plaintext_bytes = bytes(b ^ k for b, k in zip(ciphertext_bytes, keystream))

    try:
        plaintext = plaintext_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return {
            "is_valid": False,
            "status": "TAMPERED",
            "plaintext": None,
            "message": "Data hasil dekripsi bukan encoding UTF-8 yang valid.",
        }

    return {
        "is_valid": True,
        "status": "VERIFIED",
        "plaintext": plaintext,
        "message": "Pesan berhasil didekripsi dan integritasnya terverifikasi.",
    }
