#!/usr/bin/env python3

import argparse
import base64
import json
import sys
import hmac
import hashlib
import requests
from datetime import datetime
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
WORDLISTS_DIR = os.path.join(SCRIPT_DIR, "..", "wordlists")

RESET  = "\033[0m"
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
BLUE   = "\033[94m"

# Common weak secrets to test
COMMON_SECRETS = [
    "secret", "password", "123456", "qwerty", "admin",
    "key", "jwt", "token", "test", "supersecret",
    "your-256-bit-secret", "your-secret-key", "change_this",
    "mysecret", "s3cr3t", "passwd", "letmein", "welcome",
    "secret123", "secretkey", "jwtkey", "signingkey",
    "HS256", "default", "none", "", "null",
]


def get_arguments():
    parser = argparse.ArgumentParser(description="Decode and analyze JWT tokens for vulnerabilities")
    parser.add_argument("-t", "--token", dest="token", default=None,
                        help="JWT token to analyze")
    parser.add_argument("-f", "--file", dest="file", default=None,
                        help="File containing JWT token")
    parser.add_argument("-u", "--url", dest="url", default=None,
                        help="URL to fetch a JWT from (checks Authorization header and Set-Cookie)")
    parser.add_argument("-w", "--wordlist", dest="wordlist", default=None,
                        help="Wordlist for secret brute-force (default: uses built-in list + wordlists/passwords-top10k.txt if available)")
    parser.add_argument("--header", dest="header", default="Authorization",
                        help="Header name to send JWT in (default: Authorization)")
    parser.add_argument("-o", "--output", dest="output", default=None,
                        help="Save report to a JSON file")
    return parser.parse_args()


def base64_decode(data):
    """Decode base64url without padding."""
    padding = 4 - len(data) % 4
    if padding != 4:
        data += "=" * padding
    return base64.urlsafe_b64decode(data)


def decode_jwt(token):
    parts = token.strip().split(".")
    if len(parts) != 3:
        print(f"[-] Not a valid JWT (expected 3 parts, got {len(parts)})")
        sys.exit(1)
    try:
        header = json.loads(base64_decode(parts[0]))
        payload = json.loads(base64_decode(parts[1]))
        signature = parts[2]
        return header, payload, signature, parts
    except Exception as e:
        print(f"[-] Failed to decode JWT: {e}")
        sys.exit(1)


def check_alg_none(parts):
    """Test alg:none attack — forge a token with no signature."""
    fake_header = {"alg": "none", "typ": "JWT"}
    encoded_header = base64.urlsafe_b64encode(json.dumps(fake_header).encode()).rstrip(b"=").decode()
    forged = f"{encoded_header}.{parts[1]}."
    return forged


def check_weak_secret(parts, wordlist):
    """Try to brute-force the HMAC secret."""
    message = f"{parts[0]}.{parts[1]}".encode()
    sig_bytes = base64_decode(parts[2])

    for secret in wordlist:
        for alg, hashfn in [("HS256", hashlib.sha256), ("HS384", hashlib.sha384), ("HS512", hashlib.sha512)]:
            expected = hmac.new(secret.encode(), message, hashfn).digest()
            if hmac.compare_digest(expected, sig_bytes):
                return secret, alg
    return None, None


def analyze_payload(payload):
    findings = []
    now = datetime.utcnow().timestamp()

    # Expiry
    exp = payload.get("exp")
    if exp is None:
        findings.append(("high", "No expiration (exp) claim — token never expires"))
    elif exp < now:
        findings.append(("medium", f"Token is expired (exp: {datetime.utcfromtimestamp(exp)})"))
    else:
        remaining = exp - now
        findings.append(("info", f"Token expires in {int(remaining // 3600)}h {int((remaining % 3600) // 60)}m"))

    # nbf
    nbf = payload.get("nbf")
    if nbf and nbf > now:
        findings.append(("medium", f"Token not yet valid (nbf: {datetime.utcfromtimestamp(nbf)})"))

    # Sensitive data in payload
    sensitive_keys = ["password", "passwd", "secret", "key", "token", "credit_card", "ssn", "dob"]
    for key in payload:
        if any(s in key.lower() for s in sensitive_keys):
            findings.append(("high", f"Sensitive field in payload: '{key}' — JWTs are only base64 encoded, not encrypted"))

    # Audience / issuer
    if "aud" not in payload:
        findings.append(("low", "No audience (aud) claim — token can be used on any service"))
    if "iss" not in payload:
        findings.append(("low", "No issuer (iss) claim"))

    return findings


def fetch_jwt_from_url(url, timeout=10):
    try:
        r = requests.get(url, timeout=timeout, verify=False)
        # Check Authorization header in response
        auth = r.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:]
        # Check Set-Cookie
        cookies = r.headers.get("Set-Cookie", "")
        for part in cookies.split(";"):
            part = part.strip()
            if part.count(".") == 2 and len(part) > 50:
                return part.split("=", 1)[-1] if "=" in part else part
        # Check response body for JWT pattern
        body = r.text
        import re
        match = re.search(r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', body)
        if match:
            return match.group(0)
    except Exception as e:
        print(f"[-] Could not fetch URL: {e}")
    return None


if __name__ == "__main__":
    options = get_arguments()

    token = None

    if options.token:
        token = options.token.strip()
    elif options.file:
        with open(options.file) as f:
            token = f.read().strip()
    elif options.url:
        print(f"[*] Fetching JWT from {options.url}...")
        token = fetch_jwt_from_url(options.url)
        if not token:
            print("[-] No JWT found in the response.")
            sys.exit(1)
        print(f"[+] Found JWT: {token[:40]}...\n")
    else:
        print("[-] Provide a token (-t), file (-f), or URL (-u).")
        sys.exit(1)

    header, payload, signature, parts = decode_jwt(token)

    print(f"\n{'='*65}")
    print(f"  JWT Analyzer")
    print(f"  Analyzed : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*65}\n")

    # Print decoded token
    print(f"  {BLUE}[Header]{RESET}")
    for k, v in header.items():
        print(f"    {k}: {v}")

    print(f"\n  {BLUE}[Payload]{RESET}")
    for k, v in payload.items():
        print(f"    {k}: {v}")

    print(f"\n  {BLUE}[Signature]{RESET}")
    print(f"    {signature[:40]}...")

    report = {"token": token, "header": header, "payload": payload, "findings": []}

    # --- Algorithm check ---
    print(f"\n  {BLUE}[Algorithm Analysis]{RESET}")
    alg = header.get("alg", "").upper()

    if alg == "NONE" or alg == "":
        print(f"  {RED}[CRITICAL] Algorithm is 'none' — no signature verification!{RESET}")
        report["findings"].append({"severity": "critical", "issue": "alg:none — no signature"})
    elif alg in ("HS256", "HS384", "HS512"):
        print(f"  {YELLOW}[INFO] HMAC algorithm: {alg} — symmetric, brute-forceable if secret is weak{RESET}")
    elif alg in ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256"):
        print(f"  {GREEN}[OK] Asymmetric algorithm: {alg}{RESET}")
    else:
        print(f"  {YELLOW}[WARN] Unknown algorithm: {alg}{RESET}")

    # --- alg:none attack ---
    print(f"\n  {BLUE}[alg:none Attack]{RESET}")
    forged = check_alg_none(parts)
    print(f"  Forged token (test manually against the endpoint):")
    print(f"  {YELLOW}{forged}{RESET}")
    report["forged_none_token"] = forged

    # --- Weak secret brute-force ---
    if alg in ("HS256", "HS384", "HS512"):
        print(f"\n  {BLUE}[Weak Secret Brute-force]{RESET}")
    if options.wordlist:
        with open(options.wordlist) as f:
            wordlist = [line.strip() for line in f if line.strip()]
        print(f"  [*] Testing {len(wordlist)} secrets from wordlist...")
    else:
        # Auto-load from wordlists folder if available
        auto_wordlist_path = os.path.join(WORDLISTS_DIR, "passwords-top10k.txt")
        if os.path.exists(auto_wordlist_path):
            with open(auto_wordlist_path) as f:
                extra = [line.strip() for line in f if line.strip()]
            wordlist = list(dict.fromkeys(COMMON_SECRETS + extra))  # deduplicated
            print(f"  [*] Testing {len(wordlist)} secrets (built-in + wordlists/passwords-top10k.txt)...")
        else:
            print(f"  [*] Testing {len(wordlist)} built-in common secrets...")

        found_secret, found_alg = check_weak_secret(parts, wordlist)
        if found_secret is not None:
            print(f"  {RED}[CRITICAL] Weak secret found: '{found_secret}' (alg: {found_alg}){RESET}")
            report["findings"].append({"severity": "critical", "issue": f"Weak secret: '{found_secret}'"})
        else:
            print(f"  {GREEN}[OK] No common weak secret found.{RESET}")

    # --- Payload analysis ---
    print(f"\n  {BLUE}[Payload Analysis]{RESET}")
    payload_findings = analyze_payload(payload)
    for severity, msg in payload_findings:
        if severity == "info":
            color = GREEN
        elif severity == "low":
            color = BLUE
        elif severity == "medium":
            color = YELLOW
        else:
            color = RED
        print(f"  {color}[{severity.upper()}]{RESET} {msg}")
        if severity != "info":
            report["findings"].append({"severity": severity, "issue": msg})

    # Summary
    critical = sum(1 for f in report["findings"] if f["severity"] == "critical")
    high = sum(1 for f in report["findings"] if f["severity"] == "high")
    medium = sum(1 for f in report["findings"] if f["severity"] == "medium")

    print(f"\n{'='*65}")
    print(f"  Analysis complete.")
    print(f"  {RED}{critical} critical{RESET}, {YELLOW}{high} high{RESET}, {YELLOW}{medium} medium{RESET} finding(s).")
    print(f"{'='*65}\n")

    if options.output:
        with open(options.output, "w") as f:
            json.dump(report, f, indent=4, default=str)
        print(f"[+] Report saved to {options.output}")
