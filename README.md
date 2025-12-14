# 🔐 Blackdeuce Recon Hunter

A fast, grep-based URL analysis tool for bug bounty and penetration testing workflows.

This tool replicates classic `grep` recon logic in a modern Streamlit UI, allowing security researchers to quickly categorize large URL wordlists into meaningful attack surface files.

---

## 🚀 Features

- Grep-style URL analysis (1:1 with Bash logic)
- Separate `.txt` output files for each category
- One-click copy & download
- ZIP download for all results
- Handles large wordlists efficiently
- Clean, dark recon-focused UI

---

## 📂 Output Categories

- sensitive_keywords.txt
- ssrf_params.txt
- xss_params.txt
- rce_params.txt
- sqli_candidates.txt
- open_redirects.txt
- javascript_files.txt
- jwt_tokens.txt
- emails.txt
- base64.txt
- debug.txt
- upload.txt
- git_exposed.txt
- payment.txt
- privilege.txt
- ipv4.txt
- private_ips.txt
- ipv6.txt
- params.txt
- param_endpoints_for_fuzz.txt
- http_urls.txt
- https_urls.txt
- extension_leaks.txt

---

## 🛠️ Local Usage

```bash
pip install -r requirements.txt
streamlit run app.py
