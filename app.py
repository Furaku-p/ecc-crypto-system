"""
app.py
Antarmuka Streamlit — Bank Nusantara ECC Customer Dispute & e-KYC Vault
Menggunakan ECDH (berbagi kunci sesi), ECC ElGamal (enkripsi titik kode pendek),
dan ECDSA SHA-256 (tanda tangan & verifikasi PDF).
"""

import html
import secrets

import streamlit as st

import bank_service

st.set_page_config(
    page_title="Bank Nusantara — Customer Vault",
    page_icon="BN",
    layout="wide",
)

# ----------------------------------------------------------------------------
# Konstanta Preset Uji & Gaya Visual Restrained Banking
# ----------------------------------------------------------------------------
PRESET_STAN_K_LIST = "11, 29, 43, 67, 89, 101, 151, 211"
PRESET_SHARE_K_LIST = "31, 47, 59, 73, 89, 103"
PRESET_ECDSA_K = "2903"
PRESET_ROTATE_D = "2026"
PRESET_ECDH_D_A = 1237
PRESET_ECDH_D_B = 4813

STATUS_META = {
    "VERIFIED": ("st-ok", "VERIFIED"),
    "APPROVED": ("st-ok", "APPROVED"),
    "TAMPERED": ("st-err", "TAMPERED"),
    "REVOKED": ("st-err", "REVOKED"),
    "INVALID_SIGNATURE": ("st-warn", "INVALID_SIGNATURE"),
    "KEY_MISMATCH": ("st-warn", "KEY_MISMATCH"),
    "PENDING": ("st-warn", "PENDING"),
    "UNSIGNED": ("st-muted", "UNSIGNED"),
}

CSS = """
<style>
.block-container{padding-top:1.25rem;padding-bottom:2.2rem;max-width:1180px}
/* Top Bar */
.bn-topbar{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.75rem;
  padding:.75rem 0 .85rem 0;border-bottom:1px solid #cbd5e1;margin-bottom:1rem}
.bn-brand{display:flex;align-items:baseline;gap:.6rem}
.bn-brand-name{font-size:1.22rem;font-weight:700;color:#0f172a;letter-spacing:-.01em}
.bn-brand-sub{font-size:.86rem;color:#475569}
.bn-user-meta{display:flex;align-items:center;gap:.9rem;font-size:.84rem;color:#334155}
/* Monospace & Data Typography */
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.83rem;color:#0f172a}
.muted{color:#64748b;font-size:.82rem}
/* Section & Key-Value List */
.bn-sec-title{font-size:.76rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;
  color:#475569;margin:0 0 .5rem 0;padding-bottom:.35rem;border-bottom:1px solid #e2e8f0}
.kv-table{width:100%;border-collapse:collapse}
.kv-row{display:flex;justify-content:space-between;align-items:baseline;gap:1rem;
  padding:.38rem 0;border-bottom:1px solid #f1f5f9;font-size:.88rem}
.kv-row:last-child{border-bottom:none}
.kv-k{color:#64748b;font-size:.84rem;white-space:nowrap}
.kv-v{color:#0f172a;font-weight:500;text-align:right;word-break:break-word}
/* Status Banner & Inline Tag (hanya untuk status kriptografi/alur nyata) */
.st-box{border:1px solid #cbd5e1;border-left:4px solid #475569;border-radius:6px;
  padding:.7rem .95rem;margin:.5rem 0 .85rem 0;background:#ffffff}
.st-box .st-code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:.8rem;font-weight:700;letter-spacing:.04em}
.st-box .st-msg{font-size:.88rem;color:#1e293b;margin-top:.15rem}
.st-ok{border-color:#bbf7d0;border-left-color:#15803d;background:#f0fdf4}
.st-ok .st-code{color:#15803d}
.st-err{border-color:#fecaca;border-left-color:#b91c1c;background:#fef2f2}
.st-err .st-code{color:#b91c1c}
.st-warn{border-color:#fde68a;border-left-color:#b45309;background:#fffbeb}
.st-warn .st-code{color:#b45309}
.st-muted{border-color:#e2e8f0;border-left-color:#64748b;background:#f8fafc}
.st-muted .st-code{color:#475569}
.st-tag{display:inline-block;padding:.08rem .45rem;border-radius:4px;font-size:.72rem;
  font-weight:700;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  border:1px solid;vertical-align:middle;margin-left:.35rem}
.st-tag.st-ok{color:#15803d;border-color:#86efac;background:#f0fdf4}
.st-tag.st-err{color:#b91c1c;border-color:#fca5a5;background:#fef2f2}
.st-tag.st-warn{color:#b45309;border-color:#fcd34d;background:#fffbeb}
.st-tag.st-muted{color:#475569;border-color:#cbd5e1;background:#f8fafc}
/* Auth Header */
.auth-head{margin:1.2rem 0 1rem 0}
.auth-head h2{margin:0;font-size:1.45rem;font-weight:700;color:#0f172a}
.auth-head p{margin:.2rem 0 0 0;font-size:.88rem;color:#475569}
/* Surface tweak for bordered containers */
div[data-testid="stVerticalBlockBorderWrapper"]{background:#ffffff;border-color:#e2e8f0 !important;border-radius:8px}
/* Sidebar identity block */
.sb-kv{font-size:.82rem;line-height:1.55;color:#334155}
.sb-kv code{font-size:.78rem;color:#0f172a}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


# ----------------------------------------------------------------------------
# Inisialisasi Terpusat Session State
# ----------------------------------------------------------------------------
def init_session_state() -> None:
    """Menginisialisasi store Bank Nusantara dan seluruh state sesi secara terpusat."""
    if "bank_store" not in st.session_state:
        st.session_state.bank_store = bank_service.create_initial_bank_store()

    defaults = {
        "active_username": None,
        "selected_case_id": None,
        "vault_sign_custom_k": "",
        "vault_tamper_result": None,
        "vault_verify_result": None,
        "last_approve_info": None,
        "unlocked_share_info": None,
        "share_approve_k_list": "",
        "share_approve_code": "",
        "ecdh_manual_da": str(PRESET_ECDH_D_A),
        "ecdh_manual_db": str(PRESET_ECDH_D_B),
        "ecdh_manual_result": None,
        "rotate_manual_d": "",
        "pdf_work_bytes": None,
        "pdf_work_name": None,
        "pdf_sign_custom_k": "",
        "pdf_last_sign_record": None,
        "pdf_verify_result": None,
        "pdf_verify_qx": "",
        "pdf_verify_qy": "",
        # Form Submit Dispute
        "f_terminal": "ATM-JKT-SUDIRMAN-04",
        "f_full_name": "",
        "f_nik": "",
        "f_phone": "",
        "f_mother": "",
        "f_pan": "",
        "f_account": "",
        "f_stan": "",
        "f_amount": 2500000,
        "f_narrative": "",
        "f_custom_k": "",
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


init_session_state()


# ----------------------------------------------------------------------------
# Fungsi Pembantu Format, Parsing & Sanitasi HTML
# ----------------------------------------------------------------------------
def format_point(P: tuple[int, int] | None) -> str:
    """Memformat koordinat titik kurva eliptik atau O (titik tak hingga)."""
    if P is None:
        return "O"
    return f"({P[0]}, {P[1]})"


def format_idr(amount: int) -> str:
    """Memformat angka nominal Rupiah dengan pemisah titik ribuan."""
    return f"Rp {int(amount):,}".replace(",", ".")


def render_status_tag(status: str) -> str:
    """Menghasilkan tag status ringkas untuk status kriptografi atau alur nyata."""
    cls, label = STATUS_META.get(status, ("st-muted", str(status)))
    return f'<span class="st-tag {cls}">{html.escape(label)}</span>'


def render_status_banner(status: str, message: str) -> None:
    """Menampilkan kotak status terstruktur dengan sanitasi HTML penuh."""
    cls, label = STATUS_META.get(status, ("st-muted", str(status)))
    safe_label = html.escape(label)
    safe_msg = html.escape(str(message))
    st.markdown(
        f'<div class="st-box {cls}">'
        f'<div class="st-code">{safe_label}</div>'
        f'<div class="st-msg">{safe_msg}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_kv_section(title: str, rows: list[tuple[str, str, bool]]) -> None:
    """Merender daftar pasangan key-value rapi; flag ketiga menandai gaya monospace."""
    items = []
    for key_lbl, val_str, is_mono in rows:
        cls = "kv-v mono" if is_mono else "kv-v"
        items.append(
            f'<div class="kv-row">'
            f'<span class="kv-k">{html.escape(key_lbl)}</span>'
            f'<span class="{cls}">{html.escape(str(val_str))}</span>'
            f"</div>"
        )
    st.markdown(
        f'<div class="bn-sec-title">{html.escape(title)}</div>' + "".join(items),
        unsafe_allow_html=True,
    )


def render_trace_table(trace: list[dict]) -> None:
    """Menampilkan tabel langkah Double-and-Add."""
    if not trace:
        st.caption("Tidak ada langkah Double-and-Add.")
        return
    rows = [
        {
            "Langkah": item["step"],
            "Bit": item["bit"],
            "Operasi": item["operation"],
            "Sebelum": format_point(item["before"]),
            "Setelah Double": format_point(item["after_double"]),
            "Hasil": format_point(item["after"]),
        }
        for item in trace
    ]
    st.dataframe(rows, hide_index=True, width="stretch")


def parse_optional_int(raw_text: str, label: str) -> int | None:
    """Mengurai input string integer opsional; melempar ValueError jika tidak valid."""
    cleaned = str(raw_text).strip()
    if not cleaned:
        return None
    try:
        return int(cleaned)
    except ValueError as exc:
        raise ValueError(f"Nilai {label} harus berupa bilangan bulat.") from exc


def parse_k_list(raw_text: str) -> list[int] | None:
    """Mengurai daftar nonce k dipisahkan koma menjadi list[int] opsional."""
    cleaned = str(raw_text).strip()
    if not cleaned:
        return None
    result = []
    for part in cleaned.split(","):
        token = part.strip()
        if not token:
            continue
        try:
            result.append(int(token))
        except ValueError as exc:
            raise ValueError(f"Nilai k '{token}' bukan bilangan bulat.") from exc
    return result or None


def validate_scalar_range(value: int, n: int, label: str) -> int:
    """Memvalidasi rentang skalar 1 <= nilai <= n - 1."""
    if not (1 <= value < n):
        raise ValueError(f"Nilai {label}={value} di luar rentang 1 <= {label} <= {n - 1}.")
    return value


# ----------------------------------------------------------------------------
# Callback Manajemen Sesi & Parameter Manual
# ----------------------------------------------------------------------------
def cb_clear_transient_views() -> None:
    """Membersihkan hasil sementara brankas, berbagi, dan verifikasi."""
    st.session_state.selected_case_id = None
    st.session_state.vault_tamper_result = None
    st.session_state.vault_verify_result = None
    st.session_state.last_approve_info = None
    st.session_state.unlocked_share_info = None
    st.session_state.pdf_verify_result = None


def cb_quick_login(username: str) -> None:
    """Masuk cepat ke akun demo terdaftar."""
    if username in st.session_state.bank_store["users"]:
        st.session_state.active_username = username
        cb_clear_transient_views()


def cb_sign_out() -> None:
    """Mengakhiri sesi aktif."""
    st.session_state.active_username = None
    cb_clear_transient_views()


def cb_reset_demo_store() -> None:
    """Mereset seluruh data store kembali ke kondisi awal demo."""
    st.session_state.bank_store = bank_service.create_initial_bank_store()
    st.session_state.active_username = None
    st.session_state.pdf_work_bytes = None
    st.session_state.pdf_work_name = None
    st.session_state.pdf_last_sign_record = None
    st.session_state.ecdh_manual_result = None
    cb_clear_transient_views()


def cb_fill_demo_dispute_form() -> None:
    """Mengisi formulir Submit Dispute dengan data contoh."""
    sample = bank_service.generate_demo_case_input()
    st.session_state.f_terminal = sample["atm_terminal"]
    st.session_state.f_full_name = sample["full_name"]
    st.session_state.f_nik = sample["nik"]
    st.session_state.f_phone = sample["phone"]
    st.session_state.f_mother = sample["mothers_maiden_name"]
    st.session_state.f_pan = sample["card_pan"]
    st.session_state.f_account = sample["account_number"]
    st.session_state.f_stan = sample["atm_stan"]
    st.session_state.f_amount = sample["disputed_amount"]
    st.session_state.f_narrative = sample["incident_narrative"]


def cb_clear_dispute_form() -> None:
    """Mengosongkan isian formulir Submit Dispute."""
    st.session_state.f_terminal = "ATM-JKT-SUDIRMAN-04"
    st.session_state.f_full_name = ""
    st.session_state.f_nik = ""
    st.session_state.f_phone = ""
    st.session_state.f_mother = ""
    st.session_state.f_pan = ""
    st.session_state.f_account = ""
    st.session_state.f_stan = ""
    st.session_state.f_amount = 2500000
    st.session_state.f_narrative = ""
    st.session_state.f_custom_k = ""


def cb_set_state(key: str, value) -> None:
    """Mengatur nilai state melalui tombol preset."""
    st.session_state[key] = value


def cb_random_scalar_str(key: str, n: int) -> None:
    """Mengisi field dengan skalar acak valid dalam [1, n - 1]."""
    st.session_state[key] = str(secrets.randbelow(n - 1) + 1)


def cb_preset_ecdh_manual(d_a: int, d_b: int) -> None:
    """Mengisi pasangan d_A dan d_B pada uji manual ECDH."""
    st.session_state.ecdh_manual_da = str(d_a)
    st.session_state.ecdh_manual_db = str(d_b)
    st.session_state.ecdh_manual_result = None


def cb_random_ecdh_manual(n: int) -> None:
    """Mengacak d_A dan d_B pada uji manual ECDH."""
    st.session_state.ecdh_manual_da = str(secrets.randbelow(n - 1) + 1)
    st.session_state.ecdh_manual_db = str(secrets.randbelow(n - 1) + 1)
    st.session_state.ecdh_manual_result = None


store = st.session_state.bank_store
domain = store["domain"]
active_username = st.session_state.active_username
active_user = store["users"].get(active_username) if active_username else None


# ----------------------------------------------------------------------------
# Sidebar (Ringkasan Sesi & Akses Cepat Demo)
# ----------------------------------------------------------------------------
with st.sidebar:
    st.markdown("**Bank Nusantara**")
    st.markdown(
        f'<div class="sb-kv">'
        f"Kurva: <code>{html.escape(domain['name'])}</code><br>"
        f"G = <code>{html.escape(format_point(domain['G']))}</code> · n = <code>{domain['n']}</code>"
        f"</div>",
        unsafe_allow_html=True,
    )
    st.divider()

    if active_user:
        st.markdown(
            f'<div class="sb-kv">'
            f"<strong>{html.escape(active_user['full_name'])}</strong><br>"
            f"{html.escape(active_user['username'])} · {html.escape(active_user['role'])}<br>"
            f"d (Demo) = <code>{active_user['d']}</code><br>"
            f"Q = <code>{html.escape(format_point(active_user['Q']))}</code><br>"
            f"FP = <code>{html.escape(active_user['fingerprint'])}</code>"
            f"</div>",
            unsafe_allow_html=True,
        )
        st.caption("Mode edukasi: skalar d ditampilkan untuk verifikasi demo; di produksi disimpan di HSM.")
        st.divider()
        st.caption("Beralih Akun")
        for uname, urec in store["users"].items():
            if uname != active_user["username"]:
                st.button(
                    f"{urec['full_name']} ({uname})",
                    on_click=cb_quick_login,
                    args=(uname,),
                    width="stretch",
                    key=f"sb_switch_{uname}",
                )
        st.button("Keluar", on_click=cb_sign_out, width="stretch", key="sb_signout")
    else:
        st.caption("Akses Demo Cepat")
        st.button(
            "Budi Santoso (Nasabah)",
            on_click=cb_quick_login,
            args=("demo_customer",),
            width="stretch",
            key="sb_quick_customer",
        )
        st.button(
            "Siti Rahmawati (Auditor)",
            on_click=cb_quick_login,
            args=("auditor_bank",),
            width="stretch",
            key="sb_quick_auditor",
        )

    st.divider()
    st.button("Reset Data Demo", on_click=cb_reset_demo_store, width="stretch", key="sb_reset")


# ============================================================================
# HALAMAN AUTENTIKASI
# ============================================================================
def render_auth_screen(store: dict, domain: dict) -> None:
    """Merender halaman login, registrasi, dan akses cepat akun demo."""
    _, col_auth, _ = st.columns([1.15, 1.5, 1.15])
    with col_auth:
        st.markdown(
            '<div class="auth-head">'
            "<h2>Bank Nusantara</h2>"
            "<p>Brankas Sengketa ATM &amp; e-KYC berbasis ECC (ECDH · ElGamal · ECDSA)</p>"
            "</div>",
            unsafe_allow_html=True,
        )

        with st.container(border=True):
            tab_in, tab_reg = st.tabs(["Masuk", "Daftar Akun"])

            with tab_in:
                with st.form("form_sign_in"):
                    in_user = st.text_input("Username", placeholder="demo_customer")
                    in_pass = st.text_input("Kata Sandi", type="password", placeholder="Demo1234!")
                    submit_in = st.form_submit_button("Masuk", type="primary", width="stretch")

                if submit_in:
                    try:
                        user = bank_service.authenticate_user(store, in_user, in_pass)
                        st.session_state.active_username = user["username"]
                        cb_clear_transient_views()
                        st.rerun()
                    except Exception as err:
                        st.error(f"Gagal masuk: {err}")

            with tab_reg:
                with st.form("form_register"):
                    reg_name = st.text_input("Nama Lengkap", placeholder="Andi Wijaya")
                    rc1, rc2 = st.columns(2)
                    reg_user = rc1.text_input("Username", placeholder="andi_wijaya")
                    reg_role = rc2.selectbox("Peran", ["Nasabah", "Auditor Investigasi"])
                    rc3, rc4 = st.columns(2)
                    reg_pass = rc3.text_input("Kata Sandi", type="password")
                    reg_d_txt = rc4.text_input(
                        f"Kunci d Opsional (1..{domain['n'] - 1})",
                        placeholder="Kosong = acak",
                    )
                    submit_reg = st.form_submit_button(
                        "Buat Brankas", type="primary", width="stretch"
                    )

                if submit_reg:
                    try:
                        pref_d = parse_optional_int(reg_d_txt, "d")
                        if pref_d is not None:
                            validate_scalar_range(pref_d, domain["n"], "d")
                        new_user = bank_service.register_user(
                            store,
                            reg_user,
                            reg_name,
                            reg_pass,
                            role=reg_role,
                            preferred_d=pref_d,
                        )
                        st.session_state.active_username = new_user["username"]
                        cb_clear_transient_views()
                        st.rerun()
                    except Exception as err:
                        st.error(f"Gagal mendaftar: {err}")

            st.divider()
            st.caption("Masuk Cepat Akun Demo")
            q1, q2 = st.columns(2)
            q1.button(
                "Budi Santoso (Nasabah)",
                on_click=cb_quick_login,
                args=("demo_customer",),
                width="stretch",
                key="btn_quick_customer",
            )
            q2.button(
                "Siti Rahmawati (Auditor)",
                on_click=cb_quick_login,
                args=("auditor_bank",),
                width="stretch",
                key="btn_quick_auditor",
            )
            st.caption("Kredensial: `demo_customer / Demo1234!` · `auditor_bank / Audit1234!`")


# ============================================================================
# PORTAL TERAUTENTIKASI (4 TAB UTAMA)
# ============================================================================
def render_portal(store: dict, domain: dict, active_user: dict) -> None:
    """Merender header portal dan 4 tab utama Bank Nusantara."""
    my_cases = [
        rec for rec in store["cases"].values() if rec["owner_username"] == active_user["username"]
    ]

    st.markdown(
        '<div class="bn-topbar">'
        '<div class="bn-brand">'
        '<span class="bn-brand-name">Bank Nusantara</span>'
        '<span class="bn-brand-sub">/ Customer Vault (UU PDP 27/2022)</span>'
        "</div>"
        '<div class="bn-user-meta">'
        f'<span><strong>{html.escape(active_user["full_name"])}</strong> ({html.escape(active_user["role"])})</span>'
        f'<span class="mono">FP: {html.escape(active_user["fingerprint"])}</span>'
        "</div></div>",
        unsafe_allow_html=True,
    )

    tab_vault, tab_submit, tab_share, tab_verify = st.tabs([
        "Vault Explorer",
        "Submit Dispute",
        "Data Sharing (ECDH)",
        "Verify Signature (ECDSA)",
    ])


    # ============================================================================
    # TAB 1: VAULT EXPLORER
    # ============================================================================
    with tab_vault:
        vh1, vh2 = st.columns([3.4, 1.1])
        vh1.subheader("Vault Explorer")
        if vh2.button("Buat Kasus Demo", type="primary", width="stretch", key="btn_gen_demo_case"):
            try:
                created = bank_service.create_dispute_case(
                    store, active_user["username"], bank_service.generate_demo_case_input()
                )
                st.session_state.selected_case_id = created["case_id"]
                st.session_state.vault_tamper_result = None
                st.session_state.vault_verify_result = None
                st.rerun()
            except Exception as err:
                st.error(f"Gagal membuat kasus demo: {err}")

        if not my_cases:
            st.info("Belum ada kasus pada akun ini. Buat kasus demo atau ajukan lewat tab Submit Dispute.")
        else:
            case_ids = [c["case_id"] for c in my_cases]
            if st.session_state.selected_case_id not in case_ids:
                st.session_state.selected_case_id = case_ids[0]

            col_list, col_detail = st.columns([1, 2.45], gap="large")

            with col_list:
                with st.container(border=True):
                    st.markdown(
                        f'<div class="bn-sec-title">Rekaman Kasus ({len(my_cases)})</div>',
                        unsafe_allow_html=True,
                    )
                    selected_id = st.radio(
                        "Pilih kasus",
                        case_ids,
                        index=case_ids.index(st.session_state.selected_case_id),
                        format_func=lambda cid: f"{cid} · {store['cases'][cid]['atm_terminal']}",
                        label_visibility="collapsed",
                        key="vault_case_radio",
                    )
                    if selected_id != st.session_state.selected_case_id:
                        st.session_state.selected_case_id = selected_id
                        st.session_state.vault_tamper_result = None
                        st.session_state.vault_verify_result = None
                        st.rerun()

                    st.divider()
                    for c_rec in my_cases:
                        st_tag = render_status_tag("VERIFIED" if c_rec["pdf_signature_info"] else "UNSIGNED")
                        st.markdown(
                            f'<div style="margin-bottom:.45rem">'
                            f'<span class="mono"><strong>{html.escape(c_rec["case_id"])}</strong></span>{st_tag}<br>'
                            f'<span class="muted">{html.escape(c_rec["created_at"])}</span>'
                            f"</div>",
                            unsafe_allow_html=True,
                        )

            with col_detail:
                raw_record = store["cases"][st.session_state.selected_case_id]
                try:
                    dec_case = bank_service.decrypt_dispute_case(
                        store, st.session_state.selected_case_id, active_user
                    )
                except Exception as err:
                    st.error(f"Gagal membuka brankas kasus: {err}")
                    dec_case = None

                if dec_case:
                    with st.container(border=True):
                        dh1, dh2 = st.columns([2.5, 1])
                        dh1.markdown(
                            f'<div class="mono" style="font-size:1.05rem;font-weight:700">'
                            f'{html.escape(dec_case["case_id"])}</div>'
                            f'<div class="muted">{html.escape(dec_case["atm_terminal"])} · '
                            f'{html.escape(dec_case["created_at"])}</div>',
                            unsafe_allow_html=True,
                        )
                        dh2.markdown(
                            f'<div style="text-align:right"><span class="muted">Dekripsi + HMAC</span><br>'
                            f'<span class="mono"><strong>{dec_case["decrypt_ms"]:.2f} ms</strong></span></div>',
                            unsafe_allow_html=True,
                        )

                        st.divider()
                        t1_col, t2_col = st.columns(2, gap="large")
                        with t1_col:
                            render_kv_section(
                                "Tier 1 · Data Pribadi (UU PDP Pasal 4(3))",
                                [
                                    ("Nama Lengkap", dec_case["tier1"]["full_name"], False),
                                    ("NIK", dec_case["tier1"]["nik"], True),
                                    ("Telepon", dec_case["tier1"]["phone"], True),
                                    ("Ibu Kandung", dec_case["tier1"]["mothers_maiden_name"], False),
                                ],
                            )
                        with t2_col:
                            render_kv_section(
                                "Tier 2 · Data Finansial & ATM (UU PDP Pasal 4(2))",
                                [
                                    ("Nominal Sengketa", format_idr(dec_case["tier2"]["disputed_amount"]), True),
                                    ("Card PAN", dec_case["tier2"]["card_pan"], True),
                                    ("No. Rekening", dec_case["tier2"]["account_number"], True),
                                    ("ATM STAN (ElGamal)", dec_case["tier2"]["atm_stan"], True),
                                ],
                            )

                        st.markdown(
                            f'<div style="margin:.8rem 0;padding:.65rem .85rem;background:#f8fafc;'
                            f'border:1px solid #e2e8f0;border-radius:6px;font-size:.88rem;color:#1e293b">'
                            f'<div class="muted" style="margin-bottom:.2rem">Kronologi Kejadian</div>'
                            f'{html.escape(dec_case["tier2"]["incident_narrative"])}</div>',
                            unsafe_allow_html=True,
                        )

                        # Lampiran PDF, Penandatanganan ECDSA & Uji Tamper
                        sig_info = dec_case["pdf_signature_info"]
                        pdf_status_tag = render_status_tag("VERIFIED" if sig_info else "UNSIGNED")
                        st.markdown(
                            f'<div class="bn-sec-title" style="margin-top:.8rem">Lampiran PDF &amp; Integritas</div>'
                            f'<div style="font-size:.88rem;margin-bottom:.5rem">'
                            f'<span class="mono">{html.escape(dec_case["pdf_filename"])}</span> '
                            f'<span class="muted">({len(dec_case["pdf_bytes"]):,} B · SHA-256 '
                            f'{"utuh" if dec_case["pdf_sha256_ok"] else "rusak"})</span>{pdf_status_tag}'
                            f"</div>",
                            unsafe_allow_html=True,
                        )
                        if sig_info:
                            st.markdown(
                                f'<div class="mono" style="font-size:.8rem;color:#334155;margin-bottom:.55rem">'
                                f'Penandatangan: {html.escape(sig_info["signer_username"])} · '
                                f'r={sig_info["r"]}, s={sig_info["s"]}, k={sig_info["k"]} · '
                                f'{html.escape(sig_info["signed_at"])}</div>',
                                unsafe_allow_html=True,
                            )

                        vk1, vk2, vk3 = st.columns([2.4, 0.85, 0.85])
                        vk1.text_input(
                            f"Nonce k opsional ECDSA (1..{domain['n'] - 1})",
                            key="vault_sign_custom_k",
                            placeholder="Kosong = acak",
                            label_visibility="collapsed",
                        )
                        vk2.button(
                            f"k={PRESET_ECDSA_K}",
                            on_click=cb_set_state,
                            args=("vault_sign_custom_k", PRESET_ECDSA_K),
                            width="stretch",
                            key="btn_vault_preset_k",
                        )
                        vk3.button(
                            "Acak k",
                            on_click=cb_random_scalar_str,
                            args=("vault_sign_custom_k", domain["n"]),
                            width="stretch",
                            key="btn_vault_rand_k",
                        )

                        pa1, pa2, pa3, pa4 = st.columns(4)
                        if pa1.button("Tandatangani PDF", type="primary", width="stretch", key="btn_vault_sign"):
                            try:
                                k_opt = parse_optional_int(st.session_state.vault_sign_custom_k, "k")
                                if k_opt is not None:
                                    validate_scalar_range(k_opt, domain["n"], "k")
                                bank_service.sign_case_pdf_in_vault(
                                    store, dec_case["case_id"], active_user, custom_k=k_opt
                                )
                                st.session_state.vault_verify_result = None
                                st.rerun()
                            except Exception as err:
                                st.error(f"Gagal menandatangani PDF: {err}")

                        if pa2.button("Verifikasi PDF", width="stretch", key="btn_vault_verify"):
                            try:
                                st.session_state.vault_verify_result = bank_service.verify_pdf_ecdsa(
                                    dec_case["pdf_bytes"],
                                    domain=domain,
                                    expected_Q=active_user["Q"],
                                    users=store["users"],
                                )
                            except Exception as err:
                                st.error(f"Gagal memverifikasi PDF: {err}")

                        pa3.download_button(
                            "Unduh PDF",
                            data=dec_case["pdf_bytes"],
                            file_name=dec_case["pdf_filename"],
                            mime="application/pdf",
                            width="stretch",
                            key="btn_vault_dl_pdf",
                        )

                        if pa4.button("Tamper Test (1-Bit)", width="stretch", key="btn_vault_tamper"):
                            try:
                                st.session_state.vault_tamper_result = bank_service.run_vault_tamper_test(
                                    store, dec_case["case_id"], active_user, target="pdf"
                                )
                            except Exception as err:
                                st.error(f"Gagal menjalankan tamper test: {err}")

                        if st.session_state.vault_verify_result:
                            vr = st.session_state.vault_verify_result
                            render_status_banner(vr["status"], vr["message"])

                        if st.session_state.vault_tamper_result:
                            tr = st.session_state.vault_tamper_result
                            render_status_banner(
                                tr["decrypt_result"]["status"],
                                tr["decrypt_result"]["message"],
                            )
                            st.code(
                                f"target={tr['target']}  flip=XOR 0x01 @ byte {tr['bit_flip_offset']}\n"
                                f"hmac_asli={tr['original_tag']}",
                                language="text",
                            )

                    # Inspeksi Teknis (Terlipat agar area utama tetap bersih)
                    with st.expander("Detail Titik ECC ElGamal — Kode ATM STAN (C1 = kG, C2 = M + kQ)"):
                        stan_rows = [
                            {
                                "Char": repr(e_rec["char"]),
                                "M": format_point(e_rec["M"]),
                                "k": e_rec["k"],
                                "C1 = kG": format_point(e_rec["C1"]),
                                "C2 = M + kQ": format_point(e_rec["C2"]),
                                "d*C1": format_point(d_rec["shared_S"]),
                                "M Pulih": format_point(d_rec["M"]),
                            }
                            for e_rec, d_rec in zip(
                                raw_record["stan_elgamal_records"], dec_case["stan_dec_records"]
                            )
                        ]
                        st.dataframe(stan_rows, hide_index=True, width="stretch")

                    with st.expander("Inspeksi Penyimpanan Mentah (Zero-Plaintext at Rest)"):
                        st.json(
                            {
                                "tier0": {
                                    "case_id": raw_record["case_id"],
                                    "owner_username": raw_record["owner_username"],
                                    "atm_terminal": raw_record["atm_terminal"],
                                    "created_at": raw_record["created_at"],
                                },
                                "encrypted_fields": {
                                    "nonce": raw_record["encrypted_fields"]["nonce"],
                                    "ciphertext_preview": raw_record["encrypted_fields"]["ciphertext"][:64] + "...",
                                    "tag": raw_record["encrypted_fields"]["tag"],
                                },
                                "stan_elgamal_pairs": [
                                    {"C1": list(c1), "C2": list(c2)}
                                    for c1, c2 in raw_record["stan_elgamal_pairs"]
                                ],
                                "encrypted_pdf": {
                                    "filename": raw_record["pdf_filename"],
                                    "size_bytes": raw_record["pdf_size_bytes"],
                                    "nonce": raw_record["encrypted_pdf"]["nonce"],
                                    "tag": raw_record["encrypted_pdf"]["tag"],
                                },
                            }
                        )


    # ============================================================================
    # TAB 2: SUBMIT DISPUTE
    # ============================================================================
    with tab_submit:
        sh1, sh2, sh3, sh4 = st.columns([2.6, 0.95, 0.95, 0.9])
        sh1.subheader("Submit Dispute")
        sh2.button("Isi Contoh", on_click=cb_fill_demo_dispute_form, width="stretch", key="btn_fill_form")
        sh3.button(
            "Preset k",
            on_click=cb_set_state,
            args=("f_custom_k", PRESET_STAN_K_LIST),
            width="stretch",
            key="btn_preset_form_k",
        )
        sh4.button("Kosongkan", on_click=cb_clear_dispute_form, width="stretch", key="btn_clear_form")

        with st.container(border=True):
            with st.form("form_submit_dispute", border=False):
                sc1, sc2 = st.columns(2, gap="large")
                with sc1:
                    st.markdown('<div class="bn-sec-title">Tier 1 · Identitas Nasabah</div>', unsafe_allow_html=True)
                    st.text_input("Nama Lengkap", key="f_full_name", placeholder="Budi Santoso")
                    st.text_input("NIK (16 digit)", key="f_nik", max_chars=16, placeholder="3171041508920003")
                    st.text_input("Nomor Telepon", key="f_phone", placeholder="+62 812-3456-7890")
                    st.text_input("Nama Ibu Kandung", key="f_mother", placeholder="Siti Aminah")
                    st.text_input("Terminal ATM (Tier 0)", key="f_terminal", placeholder="ATM-JKT-SUDIRMAN-04")

                with sc2:
                    st.markdown('<div class="bn-sec-title">Tier 2 · Transaksi &amp; Finansial</div>', unsafe_allow_html=True)
                    st.text_input("Nomor Kartu / PAN (16 digit)", key="f_pan", max_chars=16, placeholder="4532019283746510")
                    st.text_input("Nomor Rekening (10–15 digit)", key="f_account", max_chars=15, placeholder="1230098765432")
                    st.text_input("Kode ATM STAN (maks. 8 karakter, ECC ElGamal)", key="f_stan", max_chars=8, placeholder="STAN8841")
                    st.number_input("Nominal Sengketa (IDR)", min_value=50000, step=50000, key="f_amount")
                    st.text_area("Kronologi Kejadian", key="f_narrative", height=84)

                st.divider()
                up1, up2 = st.columns(2, gap="large")
                uploaded_pdf = up1.file_uploader(
                    "Lampiran PDF (opsional — dibuat otomatis jika kosong)",
                    type=["pdf"],
                    key="f_upload_pdf",
                )
                up2.text_input(
                    f"Nonce k manual STAN (pisahkan koma, 1..{domain['n'] - 1})",
                    key="f_custom_k",
                    placeholder="Kosong = acak",
                )

                submitted = st.form_submit_button("Enkripsi & Simpan ke Brankas", type="primary", width="stretch")

        if submitted:
            try:
                k_list = parse_k_list(st.session_state.f_custom_k)
                if k_list is not None:
                    for idx_k, k_val in enumerate(k_list):
                        validate_scalar_range(k_val, domain["n"], f"k[{idx_k}]")
                created = bank_service.create_dispute_case(
                    store,
                    active_user["username"],
                    {
                        "atm_terminal": st.session_state.f_terminal,
                        "full_name": st.session_state.f_full_name,
                        "nik": st.session_state.f_nik,
                        "phone": st.session_state.f_phone,
                        "mothers_maiden_name": st.session_state.f_mother,
                        "card_pan": st.session_state.f_pan,
                        "account_number": st.session_state.f_account,
                        "atm_stan": st.session_state.f_stan,
                        "disputed_amount": int(st.session_state.f_amount),
                        "incident_narrative": st.session_state.f_narrative,
                    },
                    pdf_bytes=uploaded_pdf.getvalue() if uploaded_pdf else None,
                    pdf_name=uploaded_pdf.name if uploaded_pdf else None,
                    custom_k_list=k_list,
                )
                st.session_state.selected_case_id = created["case_id"]
                st.success(f"Kasus {created['case_id']} berhasil dienkripsi dan disimpan.")
            except Exception as err:
                st.error(f"Gagal menyimpan kasus: {err}")


    # ============================================================================
    # TAB 3: DATA SHARING (ECDH)
    # ============================================================================
    with tab_share:
        st.subheader("Data Sharing (ECDH)")
        st.markdown(
            f'<div class="mono" style="margin-bottom:.8rem;color:#334155">'
            f'Akun: {html.escape(active_user["username"])} · '
            f'd = {active_user["d"]} · Q = {html.escape(format_point(active_user["Q"]))} · '
            f'FP = {html.escape(active_user["fingerprint"])}</div>',
            unsafe_allow_html=True,
        )

        # 1. Minta Akses Kasus
        with st.container(border=True):
            st.markdown('<div class="bn-sec-title">1. Minta Akses Kasus (Direktori Tier 0)</div>', unsafe_allow_html=True)
            other_cases = [
                rec for rec in store["cases"].values() if rec["owner_username"] != active_user["username"]
            ]
            if not other_cases:
                st.caption("Tidak ada kasus milik akun lain. Beralih akun melalui sidebar untuk menguji permintaan akses.")
            else:
                with st.form("form_share_request", border=False):
                    sr1, sr2, sr3 = st.columns([1.8, 1.4, 0.8])
                    target_case_id = sr1.selectbox(
                        "Kasus Tujuan",
                        [c["case_id"] for c in other_cases],
                        format_func=lambda cid: (
                            f"{cid} · {store['cases'][cid]['owner_username']} "
                            f"({store['users'][store['cases'][cid]['owner_username']]['fingerprint']})"
                        ),
                    )
                    req_reason = sr2.text_input("Alasan Audit", value="Review investigasi sengketa ATM")
                    sr3.markdown("<div style='height:1.72rem'></div>", unsafe_allow_html=True)
                    send_req = sr3.form_submit_button("Minta Akses", type="primary", width="stretch")

                if send_req:
                    try:
                        created_share = bank_service.create_share_request(
                            store, target_case_id, active_user["username"], req_reason
                        )
                        st.success(f"Permintaan {created_share['share_id']} dikirim (PENDING).")
                    except Exception as err:
                        st.error(f"Gagal mengirim permintaan: {err}")

        # 2. Permintaan Masuk (Pemilik) & 3. Dibagikan kepada Saya (Pemohon)
        col_in, col_out = st.columns(2, gap="large")

        with col_in:
            with st.container(border=True):
                incoming = [
                    s for s in store["shares"].values() if s["owner_username"] == active_user["username"]
                ]
                st.markdown(
                    f'<div class="bn-sec-title">2. Permintaan Masuk — Pemilik ({len(incoming)})</div>',
                    unsafe_allow_html=True,
                )

                if incoming:
                    with st.expander("Parameter manual persetujuan (k & kode ElGamal)"):
                        ap1, ap2, ap3 = st.columns([1.7, 1.1, 0.8])
                        ap1.text_input(
                            f"Nonce k ElGamal (1..{domain['n'] - 1})",
                            key="share_approve_k_list",
                            placeholder="Kosong = acak",
                        )
                        ap2.text_input("Kode opsional", key="share_approve_code", placeholder="BN-xxx")
                        ap3.markdown("<div style='height:1.72rem'></div>", unsafe_allow_html=True)
                        ap3.button(
                            "Preset k",
                            on_click=cb_set_state,
                            args=("share_approve_k_list", PRESET_SHARE_K_LIST),
                            width="stretch",
                            key="btn_preset_share_k",
                        )

                if not incoming:
                    st.caption("Belum ada permintaan masuk.")
                else:
                    for sh in incoming:
                        req_u = store["users"][sh["requester_username"]]
                        st.markdown(
                            f'<div style="padding:.55rem 0;border-bottom:1px solid #f1f5f9">'
                            f'<span class="mono"><strong>{html.escape(sh["share_id"])}</strong></span> · '
                            f'<span class="mono">{html.escape(sh["case_id"])}</span>'
                            f'{render_status_tag(sh["status"])}<br>'
                            f'<span class="muted">Pemohon: {html.escape(req_u["full_name"])} '
                            f'({html.escape(req_u["username"])}) · Q={html.escape(format_point(req_u["Q"]))}</span><br>'
                            f'<span style="font-size:.84rem">{html.escape(sh["reason"])}</span></div>',
                            unsafe_allow_html=True,
                        )
                        ba1, ba2 = st.columns(2)
                        if sh["status"] == "PENDING":
                            if ba1.button(
                                "Setujui (ECDH)",
                                type="primary",
                                width="stretch",
                                key=f"btn_approve_{sh['share_id']}",
                            ):
                                try:
                                    k_list = parse_k_list(st.session_state.share_approve_k_list)
                                    if k_list is not None:
                                        for idx_k, k_val in enumerate(k_list):
                                            validate_scalar_range(k_val, domain["n"], f"k[{idx_k}]")
                                    st.session_state.last_approve_info = bank_service.approve_share_request(
                                        store,
                                        sh["share_id"],
                                        active_user,
                                        custom_k_list=k_list,
                                        custom_approval_code=st.session_state.share_approve_code,
                                    )
                                    st.rerun()
                                except Exception as err:
                                    st.error(f"Gagal menyetujui: {err}")
                        if sh["status"] != "REVOKED":
                            if ba2.button("Cabut Akses", width="stretch", key=f"btn_revoke_{sh['share_id']}"):
                                try:
                                    bank_service.revoke_share_request(store, sh["share_id"], active_user)
                                    st.session_state.last_approve_info = None
                                    st.session_state.unlocked_share_info = None
                                    st.rerun()
                                except Exception as err:
                                    st.error(f"Gagal mencabut akses: {err}")

                if st.session_state.last_approve_info:
                    ai = st.session_state.last_approve_info
                    if ai["share"]["owner_username"] == active_user["username"]:
                        render_status_banner(
                            "APPROVED",
                            f"{ai['share']['share_id']} disetujui. Kunci sesi diturunkan via ECDH.",
                        )
                        st.code(
                            f"S (ECDH)    = {format_point(ai['shared_point'])}\n"
                            f"session_key = {ai['session_key']}\n"
                            f"kode_elgamal= {ai['approval_code']}",
                            language="text",
                        )
                        with st.expander("Jejak Double-and-Add ECDH (Pemilik)"):
                            render_trace_table(ai["ecdh_trace"])

        with col_out:
            with st.container(border=True):
                outgoing = [
                    s for s in store["shares"].values() if s["requester_username"] == active_user["username"]
                ]
                st.markdown(
                    f'<div class="bn-sec-title">3. Dibagikan kepada Saya — Pemohon ({len(outgoing)})</div>',
                    unsafe_allow_html=True,
                )
                if not outgoing:
                    st.caption("Belum ada permintaan berbagi.")
                else:
                    for sh in outgoing:
                        own_u = store["users"][sh["owner_username"]]
                        st.markdown(
                            f'<div style="padding:.55rem 0;border-bottom:1px solid #f1f5f9">'
                            f'<span class="mono"><strong>{html.escape(sh["share_id"])}</strong></span> · '
                            f'<span class="mono">{html.escape(sh["case_id"])}</span>'
                            f'{render_status_tag(sh["status"])}<br>'
                            f'<span class="muted">Pemilik: {html.escape(own_u["full_name"])} '
                            f'({html.escape(own_u["username"])}) · Q={html.escape(format_point(own_u["Q"]))}</span></div>',
                            unsafe_allow_html=True,
                        )
                        if st.button(
                            "Buka Kasus (ECDH)",
                            type="primary" if sh["status"] == "APPROVED" else "secondary",
                            width="stretch",
                            key=f"btn_unlock_{sh['share_id']}",
                        ):
                            try:
                                st.session_state.unlocked_share_info = bank_service.unlock_shared_case(
                                    store, sh["share_id"], active_user
                                )
                            except Exception as err:
                                st.session_state.unlocked_share_info = None
                                st.error(f"Akses ditolak: {err}")

                if st.session_state.unlocked_share_info:
                    un = st.session_state.unlocked_share_info
                    sh_ref = store["shares"].get(un["share_id"])
                    if (
                        sh_ref
                        and sh_ref["status"] == "APPROVED"
                        and sh_ref["requester_username"] == active_user["username"]
                    ):
                        render_status_banner(
                            "VERIFIED",
                            f"Snapshot {un['case_id']} terbuka via ECDH. Kode ElGamal: {un['approval_code']}.",
                        )
                        st.code(
                            f"S (ECDH)    = {format_point(un['shared_point'])}\n"
                            f"session_key = {un['session_key']}\n"
                            f"kode_elgamal= {un['approval_code']}",
                            language="text",
                        )
                        render_kv_section(
                            "Ringkasan Snapshot Terbuka",
                            [
                                ("Nama / NIK", f"{un['tier1']['full_name']} · {un['tier1']['nik']}", False),
                                ("Nominal", format_idr(un["tier2"]["disputed_amount"]), True),
                                ("Card PAN", un["tier2"]["card_pan"], True),
                                ("ATM STAN", un["tier2"]["atm_stan"], True),
                            ],
                        )
                        st.download_button(
                            f"Unduh PDF ({un['pdf_filename']})",
                            data=un["pdf_bytes"],
                            file_name=f"shared_{un['pdf_filename']}",
                            mime="application/pdf",
                            width="stretch",
                            key="btn_dl_shared_pdf",
                        )
                        with st.expander("Jejak ECDH & Dekripsi Kode ElGamal"):
                            render_trace_table(un["ecdh_trace"])
                            st.dataframe(
                                [
                                    {
                                        "Idx": r["index"],
                                        "C1": format_point(r["C1"]),
                                        "C2": format_point(r["C2"]),
                                        "d*C1": format_point(r["shared_S"]),
                                        "M": format_point(r["M"]),
                                        "Char": repr(r["char"]),
                                    }
                                    for r in un["code_dec_records"]
                                ],
                                hide_index=True,
                                width="stretch",
                            )

        # Uji Manual ECDH (d_A, d_B)
        with st.expander("Uji Manual Parameter ECDH (Input d_A & d_B)"):
            mb1, mb2, mb3, _ = st.columns([1.1, 1.0, 1.1, 1.8])
            mb1.button(
                "Preset (1237, 4813)",
                on_click=cb_preset_ecdh_manual,
                args=(PRESET_ECDH_D_A, PRESET_ECDH_D_B),
                width="stretch",
                key="btn_ecdh_preset_manual",
            )
            mb2.button(
                "Acak d_A & d_B",
                on_click=cb_random_ecdh_manual,
                args=(domain["n"],),
                width="stretch",
                key="btn_ecdh_rand_manual",
            )
            mb3.button(
                "Uji d Invalid",
                on_click=cb_preset_ecdh_manual,
                args=(0, domain["n"]),
                width="stretch",
                key="btn_ecdh_oob_manual",
            )

            mi1, mi2, mi3 = st.columns([1.2, 1.2, 0.9])
            mi1.text_input(f"d_A (1..{domain['n'] - 1})", key="ecdh_manual_da")
            mi2.text_input(f"d_B (1..{domain['n'] - 1})", key="ecdh_manual_db")
            mi3.markdown("<div style='height:1.72rem'></div>", unsafe_allow_html=True)
            if mi3.button("Hitung ECDH", type="primary", width="stretch", key="btn_run_manual_ecdh"):
                try:
                    da_val = parse_optional_int(st.session_state.ecdh_manual_da, "d_A")
                    db_val = parse_optional_int(st.session_state.ecdh_manual_db, "d_B")
                    if da_val is None or db_val is None:
                        raise ValueError("Nilai d_A dan d_B wajib diisi.")
                    validate_scalar_range(da_val, domain["n"], "d_A")
                    validate_scalar_range(db_val, domain["n"], "d_B")
                    st.session_state.ecdh_manual_result = bank_service.run_manual_ecdh_test(
                        da_val, db_val, domain=domain
                    )
                except Exception as err:
                    st.session_state.ecdh_manual_result = None
                    st.error(f"Validasi ECDH gagal: {err}")

            emr = st.session_state.ecdh_manual_result
            if emr:
                render_status_banner(
                    "VERIFIED" if emr["is_match"] else "TAMPERED",
                    f"S_A = {format_point(emr['S_a'])} == S_B = {format_point(emr['S_b'])}.",
                )
                st.code(
                    f"d_A={emr['d_a']}  Q_A={format_point(emr['Q_a'])}\n"
                    f"d_B={emr['d_b']}  Q_B={format_point(emr['Q_b'])}\n"
                    f"S={format_point(emr['S_a'])}\n"
                    f"session_key={emr['session_key_a']}",
                    language="text",
                )


    # ============================================================================
    # TAB 4: VERIFY SIGNATURE (ECDSA)
    # ============================================================================
    with tab_verify:
        st.subheader("Verify Signature (ECDSA)")

        # Panel A: Identitas Kunci & Kontrol Manual d
        with st.container(border=True):
            pa_l, pa_r = st.columns([1.3, 1.4], gap="large")
            with pa_l:
                render_kv_section(
                    "Kunci Penandatangan Aktif",
                    [
                        ("Akun", f"{active_user['full_name']} ({active_user['username']})", False),
                        ("Kunci Privat d", str(active_user["d"]), True),
                        ("Kunci Publik Q", format_point(active_user["Q"]), True),
                        ("Sidik Jari", active_user["fingerprint"], True),
                    ],
                )
            with pa_r:
                st.markdown('<div class="bn-sec-title">Ubah / Rotasi Kunci Privat d</div>', unsafe_allow_html=True)
                st.text_input(
                    f"Nilai preferred_d (1..{domain['n'] - 1}, kosong = acak)",
                    key="rotate_manual_d",
                    placeholder="Kosong = acak",
                )
                rb1, rb2, rb3 = st.columns(3)
                rb1.button(
                    f"d={PRESET_ROTATE_D}",
                    on_click=cb_set_state,
                    args=("rotate_manual_d", PRESET_ROTATE_D),
                    width="stretch",
                    key="btn_preset_rot_d",
                )
                rb2.button(
                    "Acak d",
                    on_click=cb_random_scalar_str,
                    args=("rotate_manual_d", domain["n"]),
                    width="stretch",
                    key="btn_rand_rot_d",
                )
                if rb3.button("Terapkan", type="primary", width="stretch", key="btn_rotate_key"):
                    try:
                        pref_d = parse_optional_int(st.session_state.rotate_manual_d, "d")
                        if pref_d is not None:
                            validate_scalar_range(pref_d, domain["n"], "d")
                        bank_service.rotate_user_ecc_keypair(
                            store, active_user["username"], preferred_d=pref_d
                        )
                        st.session_state.pdf_verify_result = None
                        st.rerun()
                    except Exception as err:
                        st.error(f"Gagal memperbarui kunci: {err}")

            with st.expander("Direktori Kunci Publik Terdaftar"):
                st.dataframe(
                    [
                        {
                            "Username": u["username"],
                            "Nama": u["full_name"],
                            "Peran": u["role"],
                            "d (Demo)": u["d"],
                            "Q": format_point(u["Q"]),
                            "Fingerprint": u["fingerprint"],
                        }
                        for u in store["users"].values()
                    ],
                    hide_index=True,
                    width="stretch",
                )

        # Panel B: Penandatanganan, Simulasi Tamper & Verifikasi PDF
        with st.container(border=True):
            col_l, col_r = st.columns(2, gap="large")

            with col_l:
                st.markdown('<div class="bn-sec-title">Dokumen PDF &amp; Penandatanganan</div>', unsafe_allow_html=True)
                pdf_source = st.radio(
                    "Sumber PDF",
                    ["Unggah PDF", "PDF Brankas", "Buat Contoh PDF"],
                    horizontal=True,
                    key="pdf_src_radio",
                )

                cand_bytes = None
                cand_name = None

                if pdf_source == "Unggah PDF":
                    up_pdf = st.file_uploader("Pilih berkas PDF", type=["pdf"], key="verify_pdf_uploader")
                    if up_pdf:
                        cand_bytes = up_pdf.getvalue()
                        cand_name = up_pdf.name
                elif pdf_source == "PDF Brankas":
                    if not my_cases:
                        st.caption("Belum ada kasus pada brankas akun ini.")
                    else:
                        picked_cid = st.selectbox(
                            "Kasus Brankas",
                            [c["case_id"] for c in my_cases],
                            key="verify_pick_case",
                        )
                        try:
                            dec_p = bank_service.decrypt_dispute_case(store, picked_cid, active_user)
                            cand_bytes = dec_p["pdf_bytes"]
                            cand_name = dec_p["pdf_filename"]
                        except Exception as err:
                            st.error(f"Gagal memuat PDF: {err}")
                else:
                    if st.button("Buat Contoh PDF", width="stretch", key="btn_make_sample_pdf"):
                        sample_in = bank_service.generate_demo_case_input()
                        sample_in["case_id"] = "CASE-SAMPLE-PDF"
                        sample_in["full_name"] = active_user["full_name"]
                        st.session_state.pdf_work_bytes = bank_service.generate_dispute_pdf(sample_in)
                        st.session_state.pdf_work_name = "affidavit_bank_nusantara.pdf"
                        st.session_state.pdf_last_sign_record = None
                        st.session_state.pdf_verify_result = None
                    cand_bytes = st.session_state.pdf_work_bytes
                    cand_name = st.session_state.pdf_work_name

                if cand_bytes is not None and pdf_source != "Buat Contoh PDF":
                    if st.button("Muat ke Area Kerja", width="stretch", key="btn_load_pdf_work"):
                        st.session_state.pdf_work_bytes = cand_bytes
                        st.session_state.pdf_work_name = cand_name
                        st.session_state.pdf_last_sign_record = None
                        st.session_state.pdf_verify_result = None

                active_pdf = st.session_state.pdf_work_bytes or cand_bytes
                active_pdf_name = st.session_state.pdf_work_name or cand_name

                if active_pdf:
                    st.markdown(
                        f'<div class="mono" style="margin:.45rem 0;color:#334155">'
                        f'{html.escape(str(active_pdf_name))} ({len(active_pdf):,} B)</div>',
                        unsafe_allow_html=True,
                    )

                    pk1, pk2, pk3 = st.columns([2, 0.9, 0.9])
                    pk1.text_input(
                        f"Nonce k (1..{domain['n'] - 1})",
                        key="pdf_sign_custom_k",
                        placeholder="Kosong = acak / RFC 6979",
                    )
                    pk2.markdown("<div style='height:1.72rem'></div>", unsafe_allow_html=True)
                    pk2.button(
                        f"k={PRESET_ECDSA_K}",
                        on_click=cb_set_state,
                        args=("pdf_sign_custom_k", PRESET_ECDSA_K),
                        width="stretch",
                        key="btn_pdf_preset_k",
                    )
                    pk3.markdown("<div style='height:1.72rem'></div>", unsafe_allow_html=True)
                    pk3.button(
                        "Acak k",
                        on_click=cb_random_scalar_str,
                        args=("pdf_sign_custom_k", domain["n"]),
                        width="stretch",
                        key="btn_pdf_rand_k",
                    )
                    use_rfc6979 = st.checkbox(
                        "Gunakan nonce deterministik RFC 6979 (jika k kosong)",
                        value=True,
                        key="pdf_use_rfc6979",
                    )

                    ac1, ac2, ac3 = st.columns(3)
                    if ac1.button("Tandatangani", type="primary", width="stretch", key="btn_sign_work_pdf"):
                        try:
                            k_opt = parse_optional_int(st.session_state.pdf_sign_custom_k, "k")
                            if k_opt is not None:
                                validate_scalar_range(k_opt, domain["n"], "k")
                            signed_b, sig_rec = bank_service.sign_pdf_ecdsa(
                                active_pdf,
                                active_user,
                                domain=domain,
                                custom_k=k_opt,
                                deterministic=(use_rfc6979 and k_opt is None),
                            )
                            st.session_state.pdf_work_bytes = signed_b
                            base = (active_pdf_name or "dokumen.pdf").removesuffix(".pdf")
                            st.session_state.pdf_work_name = f"{base}_signed.pdf"
                            st.session_state.pdf_last_sign_record = sig_rec
                            st.session_state.pdf_verify_result = None
                            st.rerun()
                        except Exception as err:
                            st.error(f"Gagal menandatangani PDF: {err}")

                    if ac2.button("Tamper PDF", width="stretch", key="btn_tamper_work_pdf"):
                        try:
                            tampered = bank_service.tamper_pdf_bytes(active_pdf)
                            st.session_state.pdf_work_bytes = tampered
                            base = (active_pdf_name or "dokumen.pdf").removesuffix(".pdf")
                            st.session_state.pdf_work_name = f"{base}_tampered.pdf"
                            st.session_state.pdf_verify_result = None
                            st.rerun()
                        except Exception as err:
                            st.error(f"Gagal memanipulasi PDF: {err}")

                    ac3.download_button(
                        "Unduh",
                        data=active_pdf,
                        file_name=active_pdf_name or "dokumen.pdf",
                        mime="application/pdf",
                        width="stretch",
                        key="btn_dl_work_pdf",
                    )

                    if st.session_state.pdf_last_sign_record:
                        sr = st.session_state.pdf_last_sign_record
                        st.code(
                            f"signer={sr['signer_username']}  k={sr['k']}\n"
                            f"r={sr['r']}  s={sr['s']}  R={format_point(sr['R'])}\n"
                            f"sha256={sr['doc_hash']}",
                            language="text",
                        )

            with col_r:
                st.markdown('<div class="bn-sec-title">Verifikasi Tanda Tangan</div>', unsafe_allow_html=True)
                key_mode = st.selectbox(
                    "Kunci Publik Verifikasi",
                    ["Kunci tertanam pada PDF", "Input manual Q (x, y)"]
                    + [f"Akun terdaftar: {u}" for u in store["users"].keys()],
                    key="verify_key_mode",
                )

                if key_mode == "Input manual Q (x, y)":
                    mq1, mq2 = st.columns(2)
                    mq1.text_input("Q.x", key="pdf_verify_qx", placeholder="5")
                    mq2.text_input("Q.y", key="pdf_verify_qy", placeholder="4270")

                if st.button("Verifikasi PDF", type="primary", width="stretch", key="btn_run_pdf_verify"):
                    if not active_pdf:
                        st.warning("Pilih atau buat dokumen PDF terlebih dahulu.")
                    else:
                        try:
                            exp_Q = None
                            if key_mode.startswith("Akun terdaftar: "):
                                chosen_u = key_mode.split(": ", 1)[1]
                                exp_Q = store["users"][chosen_u]["Q"]
                            elif key_mode == "Input manual Q (x, y)":
                                qx = parse_optional_int(st.session_state.pdf_verify_qx, "Q.x")
                                qy = parse_optional_int(st.session_state.pdf_verify_qy, "Q.y")
                                if qx is None or qy is None:
                                    raise ValueError("Koordinat Q.x dan Q.y wajib diisi.")
                                exp_Q = (qx, qy)

                            st.session_state.pdf_verify_result = bank_service.verify_pdf_ecdsa(
                                active_pdf,
                                domain=domain,
                                expected_Q=exp_Q,
                                users=store["users"],
                            )
                        except Exception as err:
                            st.error(f"Gagal memverifikasi PDF: {err}")

                pvr = st.session_state.pdf_verify_result
                if pvr:
                    render_status_banner(pvr["status"], pvr["message"])

                    if pvr["status"] != "UNSIGNED" and pvr.get("original_hash"):
                        reg_u = pvr.get("registered_user")
                        reg_note = (
                            f"{reg_u['username']} ({'cocok' if pvr.get('key_registry_match') else 'berbeda dari kunci aktif'})"
                            if reg_u
                            else "tidak terdaftar"
                        )
                        st.code(
                            f"hash_segel  = {pvr['original_hash']}\n"
                            f"hash_hitung = {pvr['current_hash']}\n"
                            f"direktori   = {reg_note}",
                            language="text",
                        )
                        st.dataframe(
                            [
                                {"Parameter": "Q Verifikasi", "Nilai": format_point(pvr.get("verified_with_Q"))},
                                {"Parameter": "(r, s)", "Nilai": f"({pvr.get('r')}, {pvr.get('s')})"},
                                {"Parameter": "z", "Nilai": str(pvr.get("z"))},
                                {"Parameter": "w = s^-1 mod n", "Nilai": str(pvr.get("w"))},
                                {"Parameter": "u1 = (z*w) mod n", "Nilai": str(pvr.get("u1"))},
                                {"Parameter": "u2 = (r*w) mod n", "Nilai": str(pvr.get("u2"))},
                                {"Parameter": "R = u1*G + u2*Q", "Nilai": format_point(pvr.get("R"))},
                                {
                                    "Parameter": "R.x mod n",
                                    "Nilai": str(pvr["R"][0] % domain["n"]) if pvr.get("R") is not None else "-",
                                },
                            ],
                            hide_index=True,
                            width="stretch",
                        )


# ----------------------------------------------------------------------------
# Titik Masuk Tampilan Utama
# ----------------------------------------------------------------------------
if not active_user:
    render_auth_screen(store, domain)
else:
    render_portal(store, domain, active_user)
