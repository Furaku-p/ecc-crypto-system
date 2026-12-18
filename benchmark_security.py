"""
benchmark_security.py
Skrip evaluasi reproduksibel untuk mengukur kinerja operasi ECC (E_10007 vs NIST P-256)
serta memverifikasi simulasi serangan kriptografi secara empiris.
"""

import json
import math
import statistics
import time

import bank_service
import ecc_core
import ecc_elgamal
import ecdh
import ecdsa


def _time_ms(fn, runs: int) -> dict:
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    samples.sort()
    p95_idx = min(len(samples) - 1, max(0, int(math.ceil(0.95 * len(samples))) - 1))
    return {
        "runs": runs,
        "mean_ms": round(statistics.mean(samples), 3),
        "median_ms": round(statistics.median(samples), 3),
        "p95_ms": round(samples[p95_idx], 3),
        "min_ms": round(samples[0], 3),
        "max_ms": round(samples[-1], 3),
    }


def benchmark_curve(curve_key: str, runs: int = 30) -> dict:
    dom = ecc_core.STANDARD_CURVES[curve_key]
    p, a, b, G, n = dom["p"], dom["a"], dom["b"], dom["G"], dom["n"]

    kp_a = ecdh.generate_keypair(p, a, b, G, n)
    kp_b = ecdh.generate_keypair(p, a, b, G, n)
    stan = "STAN8841"
    enc_stan = ecc_elgamal.encrypt_text(stan, kp_a["Q"], p, a, b, G, n)
    sample_msg = "BANK-NUSANTARA-PDF-ECDSA-v1|CASE-DEMO|2500000"
    sig_det = ecdsa.sign_message(sample_msg, kp_a["d"], p, a, b, G, n, deterministic=True)

    return {
        "curve": dom["name"],
        "p_bits": p.bit_length(),
        "n_bits": n.bit_length(),
        "keygen": _time_ms(lambda: ecdh.generate_keypair(p, a, b, G, n), runs),
        "ecdh_shared_hkdf": _time_ms(
            lambda: ecdh.compute_shared_secret(kp_a["d"], kp_b["Q"], p, a, b, n), runs
        ),
        "elgamal_encrypt_8ch": _time_ms(
            lambda: ecc_elgamal.encrypt_text(stan, kp_a["Q"], p, a, b, G, n), runs
        ),
        "elgamal_decrypt_8ch": _time_ms(
            lambda: ecc_elgamal.decrypt_text(enc_stan["cipher_pairs"], kp_a["d"], p, a, b, n), runs
        ),
        "ecdsa_sign_rfc6979": _time_ms(
            lambda: ecdsa.sign_message(sample_msg, kp_a["d"], p, a, b, G, n, deterministic=True),
            runs,
        ),
        "ecdsa_verify": _time_ms(
            lambda: ecdsa.verify_signature(sample_msg, sig_det, kp_a["Q"], p, a, b, G, n), runs
        ),
    }


def benchmark_bsgs_demo() -> dict:
    dom = ecc_core.STANDARD_CURVES["E_10007"]
    p, a, b, G, n = dom["p"], dom["a"], dom["b"], dom["G"], dom["n"]
    target_d = 1237
    Q = ecc_core.scalar_mult(target_d, G, p, a, b)

    t0 = time.perf_counter()
    m = math.isqrt(n) + 1
    baby = {}
    cur = None
    for j in range(m):
        baby[cur] = j
        cur = ecc_core.point_add(cur, G, p, a, b)
    neg_mG = ecc_core.point_negate(ecc_core.scalar_mult(m, G, p, a, b), p)
    gamma = Q
    giant_steps = 0
    recovered = None
    for i in range(m):
        giant_steps += 1
        if gamma in baby:
            recovered = i * m + baby[gamma]
            break
        gamma = ecc_core.point_add(gamma, neg_mG, p, a, b)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return {
        "curve": dom["name"],
        "n": n,
        "table_size_m": m,
        "giant_steps_used": giant_steps,
        "target_d": target_d,
        "recovered_d": recovered,
        "success": recovered == target_d,
        "elapsed_ms": round(elapsed_ms, 3),
    }


def benchmark_bank_e2e() -> dict:
    store = bank_service.create_initial_bank_store()
    budi = store["users"]["demo_customer"]
    siti = store["users"]["auditor_bank"]
    case_id = next(iter(store["cases"].keys()))

    dec_stats = _time_ms(lambda: bank_service.decrypt_dispute_case(store, case_id, budi), 20)
    raw_pdf = bank_service.generate_dispute_pdf(bank_service.generate_demo_case_input())
    signed_pdf, _ = bank_service.sign_pdf_ecdsa(raw_pdf, budi, deterministic=True)
    pdf_sign_stats = _time_ms(
        lambda: bank_service.sign_pdf_ecdsa(raw_pdf, budi, deterministic=True), 20
    )
    pdf_verify_stats = _time_ms(
        lambda: bank_service.verify_pdf_ecdsa(signed_pdf, expected_Q=budi["Q"], users=store["users"]),
        20,
    )
    pbkdf2_stats = _time_ms(lambda: bank_service.hash_password("Demo1234!"), 5)

    return {
        "vault_decrypt_e10007": dec_stats,
        "pdf_sign_ecdsa_e10007": pdf_sign_stats,
        "pdf_verify_ecdsa_e10007": pdf_verify_stats,
        "pbkdf2_600k": pbkdf2_stats,
    }


def main() -> None:
    report = {
        "e_10007": benchmark_curve("E_10007", runs=30),
        "nist_p256": benchmark_curve("NIST_P256", runs=15),
        "bsgs_attack_e10007": benchmark_bsgs_demo(),
        "bank_e2e": benchmark_bank_e2e(),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
