# 🔐 JWT Analyzer

A **Python 3** command-line utility that decodes and audits **JSON Web Tokens (JWTs)** for common security weaknesses—including `alg:none` bypasses, weak HMAC secrets, sensitive payload fields, and claim or expiration issues.

---

## ✨ What It Does

* **Flexible Token Input:** Reads a JWT directly from the command line (`-t`), from a text file (`-f`), or attempts to extract one from a URL response (`-u`) via `Authorization` headers, `Set-Cookie`, or response body matching.
* **Decodes Token Structure:** Splits the JWT into its three sections and prints the decoded **Header**, **Payload**, and **Signature**.
* **Checks Algorithm & Forges `alg:none` Token:** Evaluates the header `alg` (`none`, HMAC `HS*`, or asymmetric algorithms) and generates a forged unsigned `alg:none` token for manual testing.
* **Brute-Forces Weak HMAC Secrets:** Tests HMAC-signed tokens (`HS256`, `HS384`, `HS512`) against a custom wordlist (`-w`) or a combined list of built-in secrets and `wordlists/passwords-top10k.txt` when available.
* **Audits Claims & Sensitive Fields:** Flags missing or future/expired time claims (`exp`, `nbf`), missing `aud` or `iss` claims, and potentially sensitive keys in the payload.
* **Exports JSON Reports:** Optionally writes the decoded token data, forged `alg:none` token, and findings to a JSON file (`-o`).

---

## 🛠️ Requirements

* **🐍 Python:** Python 3
* **📦 Dependencies:** `requests`, `urllib3` (plus Python standard library modules such as `argparse`, `base64`, `json`, `hmac`, `hashlib`, `datetime`, and `sys`)

```bash
pip install -r requirements.txt
```

---

## 🚀 Usage

Analyze a token directly, load it from a file or URL, test with a wordlist, or save a JSON report:

```bash
# Analyze a token directly
python3 jwt_analyzer.py -t "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.xxx"

# Load token from a file
python3 jwt_analyzer.py -f token.txt

# Fetch token from a URL
python3 jwt_analyzer.py -u https://example.com

# Brute-force HMAC secret with a custom wordlist
python3 jwt_analyzer.py -t <token> -w wordlist.txt

# Save analysis report to JSON
python3 jwt_analyzer.py -t <token> -o report.json
```

| Flag | Option | Description |
| :--- | :--- | :--- |
| 🎟️ `-t` | `--token` | JWT token string to analyze |
| 📄 `-f` | `--file` | Path to a file containing a JWT token |
| 🌐 `-u` | `--url` | URL to fetch a JWT from (checks `Authorization`, `Set-Cookie`, and response body) |
| 📚 `-w` | `--wordlist` | Wordlist file for HMAC secret brute-forcing |
| 🏷️ `--header` | `--header` | Header name option (default: `Authorization`) |
| 💾 `-o` | `--output` | Save the analysis report to a JSON file |

---

## 🔍 Security Checks

| Check | Severity | Details |
| :--- | :--- | :--- |
| 🚫 `alg:none` bypass | 🔴 Critical | Token uses `none` or an empty algorithm with no signature verification |
| 🔑 Weak HMAC secret | 🔴 Critical | Matches `HS256`/`HS384`/`HS512` signature against a candidate secret |
| 🕵️ Sensitive payload fields | 🟠 High | Detects keys matching sensitive terms (such as `password`, `secret`, `key`, `token`, `credit_card`, `ssn`, or `dob`) in base64-encoded payload data |
| ⏳ Missing `exp` claim | 🟠 High | Token has no expiration (`exp`) claim |
| 🕒 Expired token | 🟡 Medium | Current UTC time is past the token's `exp` timestamp |
| ⏱️ Not-yet-valid `nbf` | 🟡 Medium | Current UTC time is earlier than the token's `nbf` timestamp |
| 🎯 Missing `aud` or `iss` | 🔵 Low | Token lacks an audience (`aud`) or issuer (`iss`) claim |

---

## 📝 Notes

* 🧪 **Manual Verification:** The tool outputs a forged `alg:none` token that you can test manually against your target endpoint.
* 🔒 **Authorized Testing Only:** Only analyze and test tokens or endpoints that you own or have explicit permission to test.
* ⚠️ **TLS Warnings Suppressed:** Disables `InsecureRequestWarning` when making HTTP/HTTPS requests via `requests`.
* 🧩 **Script Path Note:** The script references `os` for resolving its default `wordlists` path, so make sure `import os` is present if you run it as-is.