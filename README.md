# Bank Nusantara — ECC Customer Dispute & e-KYC Vault (`ecc-crypto-system`)

Implementasi sistem brankas sengketa ATM dan verifikasi dokumen e-KYC berbasis **Elliptic Curve Cryptography (ECC)** atas medan prima $\mathbb{F}_p$, dibangun dari primitif matematika murni tanpa pustaka kriptografi eksternal. Sistem ini menggabungkan tiga skema utama ECC secara terintegrasi:

1. **ECDH (Elliptic Curve Diffie-Hellman)** — Pertukaran kunci sesi lintas pengguna (Nasabah $\leftrightarrow$ Auditor) dengan validasi kunci publik penuh sesuai **NIST SP 800-56A Rev. 3**, derivasi kunci **HKDF-SHA256 (RFC 5869 / NIST SP 800-56C Rev. 2)**, dan enkripsi simetris terautentikasi (*PRF-CTR HMAC-SHA256 + Encrypt-then-MAC*).
2. **ECC-ElGamal** — Enkripsi kunci publik per karakter menggunakan pemetaan titik deterministik **Koblitz** dan akar kuadrat modular **Tonelli-Shanks** untuk kode sensitif pendek (ATM STAN & kode otorisasi berbagi), disertai validasi subgrup pada titik $C_1$.
3. **ECDSA (Elliptic Curve Digital Signature Algorithm)** — Penandatanganan dan verifikasi dokumen bukti PDF dengan SHA-256 sesuai **NIST FIPS 186-5**, mendukung nonce deterministik **RFC 6979**, normalisasi *Low-S*, deteksi manipulasi konten (`TAMPERED`), serta deteksi *public-key spoofing* (`KEY_MISMATCH`).

---

## Struktur Repositori

| Berkas | Deskripsi |
|---|---|
| `ecc_core.py` | Primitif aritmetika modular & grup kurva eliptik (Miller-Rabin, Extended Euclidean, `point_add`, `scalar_mult` Double-and-Add + trace, `STANDARD_CURVES`: $E_{10007}(3,6)$ dan **NIST P-256 / `secp256r1`**). |
| `ecdh.py` | Protokol ECDH dengan validasi subgrup penuh, HKDF-SHA256 (RFC 5869), dan enkripsi terautentikasi *Encrypt-then-MAC*. |
| `ecc_elgamal.py` | Skema ECC-ElGamal ($C_1 = kG, C_2 = M + kQ$), pemetaan Koblitz, dan Tonelli-Shanks. |
| `ecdsa.py` | Penandatanganan & verifikasi ECDSA SHA-256 (FIPS 186-5), pembangkitan nonce deterministik RFC 6979, serta normalisasi *Low-S*. |
| `bank_service.py` | Layanan aplikasi Bank Nusantara: autentikasi PBKDF2-HMAC-SHA256 (600.000 iterasi, OWASP), brankas *zero-plaintext* (Tier 0/1/2 sesuai UU PDP No. 27/2022), rotasi kunci penuh, berbagi kasus ECDH, serta penandatanganan/verifikasi PDF. |
| `app.py` | Antarmuka web interaktif berbasis Streamlit (4 tab utama: *Vault Explorer*, *Submit Dispute*, *Data Sharing (ECDH)*, *Verify Signature (ECDSA)*). |
| `benchmark_security.py` | Skrip benchmark kinerja ($E_{10007}$ vs NIST P-256) dan simulasi empiris serangan ECDLP (Baby-Step Giant-Step). |
| `tests/` | 44 pengujian otomatis (`pytest`), mencakup uji unit primitif ECC, integrasi layanan perbankan, vektor uji resmi **RFC 6979 Lampiran A.2.5 (NIST P-256)**, serta simulasi serangan & mitigasi keamanan. |

---

## Parameter Kurva yang Didukung

- **Kurva Demo Edukasi (Default UI):** $E_{10007}(3, 6): y^2 \equiv x^3 + 3x + 6 \pmod{10007}$, $G = (5, 4270)$, orde prima $n = 10039$, kofaktor $h = 1$. Dipilih agar koordinat titik dan jejak *Double-and-Add* mudah diperiksa secara transparan saat demo.
- **Kurva Standar Industri:** **NIST P-256 (`secp256r1`)** sesuai FIPS 186-5 / SEC 2 v2.0 (prima 256-bit, orde prima $n$ 256-bit, $h = 1$, tingkat keamanan klasik 128-bit). Diverifikasi penuh terhadap vektor uji resmi RFC 6979 Lampiran A.2.5 dan alur *end-to-end* layanan Bank Nusantara.

---

## Instalasi & Menjalankan Aplikasi

```bash
# 1. Buat dan aktifkan virtual environment
python3 -m venv .venv
source .venv/bin/activate  # Linux/macOS
# .venv\Scripts\activate   # Windows

# 2. Pasang dependensi
pip install -r requirements.txt

# 3. Jalankan aplikasi Streamlit
streamlit run app.py
```

Akun demo siap pakai pada aplikasi:
- **Nasabah:** `demo_customer` / `Demo1234!`
- **Auditor Investigasi:** `auditor_bank` / `Audit1234!`

---

## Menjalankan Pengujian & Benchmark

```bash
# Jalankan seluruh 44 unit & security test
pytest -v

# Jalankan benchmark kinerja (E_10007 vs NIST P-256) dan simulasi serangan BSGS
python benchmark_security.py
```
