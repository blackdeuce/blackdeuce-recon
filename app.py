import streamlit as st
import re, os, time, zipfile

# =========================================================
# CONFIG
# =========================================================
st.set_page_config(
    page_title="Blackdeuce Recon Hunter",
    layout="wide",
    page_icon="🕷️"
)

# =========================================================
# SESSION STATE (NO RERUN ON DOWNLOAD)
# =========================================================
if "done" not in st.session_state:
    st.session_state.done = False
    st.session_state.results = {}
    st.session_state.output_dir = ""
    st.session_state.zip_path = ""

# =========================================================
# UI STYLE (UNCHANGED)
# =========================================================
st.markdown("""
<style>
body { background:#050b10; color:#eaeaea; }
h1,h2,h3 { color:#00eaff; }
.card {
    background: rgba(255,255,255,0.04);
    border-radius: 16px;
    padding: 16px;
    border: 1px solid #00eaff30;
}
.result-box {
    background:#000;
    border-radius:12px;
    padding:14px;
    max-height:420px;
    overflow-y:auto;
    font-family: monospace;
    font-size:14px;
}
</style>
""", unsafe_allow_html=True)

# =========================================================
# HEADER
# =========================================================
st.markdown("## 🕷️ Blackdeuce Recon Hunter (Grep Engine)")
st.caption("Exact Bash Grep Logic • UI + Copy + Download")

# =========================================================
# SIDEBAR
# =========================================================
st.sidebar.header("⚙️ Hunter Control Panel")
uploaded_file = st.sidebar.file_uploader("Upload URL Wordlist (.txt)", type=["txt"])
run = st.sidebar.button("🚀 Run Recon")

# =========================================================
# GREP REGEX MAP (EXACT BASH LOGIC)
# =========================================================
regex_map = {
    "sensitive_keywords.txt": re.compile(r"apikey|api_key|secret|token|access_token|auth|authentication|authorization|password|passwd|pwd|admin|user|username|login|signin|email|session|cookie|jwt|bearer|key| reedentials|client_id|client_secret|private_key|public_key|aws_secret|aws_access|s3|bucket|gcp|azure|gitlab|github|git_token|slack_token|webhook|webhook_url|db|database|db_user|db_pass|mysql|pgsql|sql|query|dump|backup|config|configuration|\.env|env|environment|vault|secrets|ssh|rsa|pem|cert|certificate|ftp|smtp|imap|hostname|host|ip|port|netloc|route|router|endpoint|callback|redirect|url|base_url|origin|firebase|firebaseio|twilio|nexmo|plivo|sendgrid|stripe|paypal|payment|billing|invoice|adminpanel|dashboard|console|superuser|root|debug|debugger|stacktrace|traceback|exception|error_log|logs|logfile|shell|cmd|exec|eval", re.I),
    "ssrf_params.txt": re.compile(r"url=|uri=|path=|target=|dest=|domain=|destination=|redirect=|redir=|return=|image=|continue=|data=|callback=|returnUrl=", re.I),
    "xss_params.txt": re.compile(r"q=|query=|search=|s=|keyword=|message=|comment=|feedback=|input=|redirect=|page=|url=|next=|return=|text=", re.I),
    "rce_params.txt": re.compile(r"cmd=|exec=|execute=|run=|process=|shell=|terminal=|ping=|call=|path=|load=|module=|read=|write=|binary=", re.I),
    "extension_leaks.txt": re.compile(r"https?://[^ ]+\.(env|yaml|yml|json|xml|log|sql|ini|bak|conf|config|db|dbf|tar|gz|backup|swp|old|key|pem|crt|pfx|pdf|xlsx|xls|ppt|pptx)", re.I),
    "sqli_candidates.txt": re.compile(r"id=|page=|dir=|search=|category=|file=|class=|url=|news=|item=|menu=|lang=|name=|ref=|title=|view=|topic=|thread=|type=|date=|form=|join=|main=|nav|region=", re.I),
    "open_redirects.txt": re.compile(r"next=|url=|target=|rurl=|dest=|destination=|redir=|redirect_uri=|redirect_url=|redirect=|redirect/|cgi-bin/redirect.cgi|out/|out\?|view=|login=to|image_url=|go=|return=|returnTo=|return_to=|checkout_url=|continue=|return_path=", re.I),
    "params.txt": re.compile(r"="),
    "param_endpoints_for_fuzz.txt": re.compile(r"\?.+=|&.+=|="),
    "javascript_files.txt": re.compile(r"\.js$", re.I),
    "jwt_tokens.txt": re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    "emails.txt": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-z]{2,}"),
    "base64.txt": re.compile(r"[A-Za-z0-9+/]{20,}={0,2}"),
    "debug.txt": re.compile(r"debug|trace|verbose|test=1|dev=1", re.I),
    "upload.txt": re.compile(r"upload|file=|image=|media=", re.I),
    "git_exposed.txt": re.compile(r"/\.git|/\.svn|/\.htaccess|/\.DS_Store", re.I),
    "payment.txt": re.compile(r"stripe|paypal|payu|checkout|billing|invoice", re.I),
    "privilege.txt": re.compile(r"role=|privilege=|=admin", re.I),
    "ipv4.txt": re.compile(r"(\d{1,3}\.){3}\d{1,3}"),
    "private_ips.txt": re.compile(r"(10\.|192\.168|172\.(1[6-9]|2[0-9]|3[0-1]))"),
    "ipv6.txt": re.compile(r"([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"),
    "http_urls.txt": re.compile(r"^http://", re.I),
    "https_urls.txt": re.compile(r"^https://", re.I),
}

# =========================================================
# RUN GREP ENGINE
# =========================================================
if run and uploaded_file and not st.session_state.done:
    output_dir = f"grep_results_{int(time.time())}"
    os.makedirs(output_dir, exist_ok=True)

    results = {k: [] for k in regex_map}

    with st.spinner("⚡ Running grep-style scan..."):
        for raw in uploaded_file:
            line = raw.decode(errors="ignore").rstrip("\n")
            for name, rx in regex_map.items():
                if rx.search(line):
                    results[name].append(line)

    for fname, data in results.items():
        with open(f"{output_dir}/{fname}", "w") as f:
            f.write("\n".join(data))

    zip_path = f"{output_dir}.zip"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        for f in os.listdir(output_dir):
            zipf.write(os.path.join(output_dir, f), f)

    st.session_state.results = results
    st.session_state.output_dir = output_dir
    st.session_state.zip_path = zip_path
    st.session_state.done = True

    st.success("✅ Grep scan completed")

# =========================================================
# DISPLAY RESULTS (COPY BUTTON ADDED HERE)
# =========================================================
if st.session_state.done:
    tabs = st.tabs(st.session_state.results.keys())

    for tab, (fname, data) in zip(tabs, st.session_state.results.items()):
        with tab:
            st.markdown(f"<div class='card'><h3>{fname} — {len(data)}</h3>", unsafe_allow_html=True)

            # ✅ COPY BUTTON (BUILT-IN)
            st.code("\n".join(data[:1000]), language="text")

            with open(f"{st.session_state.output_dir}/{fname}", "rb") as f:
                st.download_button(
                    f"⬇️ Download {fname}",
                    f,
                    file_name=fname,
                    key=f"dl_{fname}"
                )

    with open(st.session_state.zip_path, "rb") as f:
        st.download_button(
            "📦 Download ALL Results (ZIP)",
            f,
            file_name=os.path.basename(st.session_state.zip_path),
            key="zip_all"
        )
