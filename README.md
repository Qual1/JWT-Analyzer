# JWT Analyzer

A Python 3 tool to decode and analyze JWT tokens for common vulnerabilities — `alg:none` bypass, weak HMAC secrets, missing claims, sensitive data in payload, and expired tokens.

## Requirements

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Analyze a token directly
python3 jwt_analyzer.py -t "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.xxx"

# From a file
python3 jwt_analyzer.py -f token.txt

# Brute-force with custom wordlist
python3 jwt_analyzer.py -t <token> -w wordlist.txt

# Save report
python3 jwt_analyzer.py -t <token> -o report.json
```

| Argument | Description |
|---|---|
| `-t`, `--token` | JWT token string |
| `-f`, `--file` | File containing the token |
| `-u`, `--url` | Fetch JWT from a URL automatically |
| `-w`, `--wordlist` | Wordlist for secret brute-force |
| `-o`, `--output` | Save report to JSON file |

## Checks

| Check | Severity |
|---|---|
| `alg:none` — no signature verification | Critical |
| Weak HMAC secret (brute-forced) | Critical |
| Sensitive data in payload | High |
| No expiration (`exp`) claim | High |
| No audience (`aud`) or issuer (`iss`) claim | Low |
| Token already expired | Medium |
| Token not yet valid (`nbf`) | Medium |

## Note

The tool also outputs a forged `alg:none` token you can test manually against the target endpoint.
