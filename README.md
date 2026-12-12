# CryptoBench v1.0 — Interactive Cryptography & Cryptanalysis Workbench

A locally hosted Flask + Vanilla JS workbench for exploring classical symmetric ciphers, from-scratch RSA & digital signatures, finite-field Elliptic Curve Cryptography (ECC), password brute-force complexity, and real-world RSA vs. ECC key generation benchmarks.

## Project Structure

```
├── app.py                  # Flask web server & REST API endpoints
├── requirements.txt        # Python dependencies (flask, cryptography)
├── README.md               # Setup and usage instructions
├── engines/
│   ├── __init__.py
│   ├── symmetric.py        # Caesar, XOR/Block-XOR, & cryptanalysis crackers
│   ├── rsa_engine.py       # From-scratch RSA, SHA-256 signatures, & factorization
│   ├── ecc_engine.py       # Finite-field ECC arithmetic, scalar mult, & toy ECDLP
│   ├── bruteforce.py       # Search-space estimator & timed itertools brute-force
│   └── benchmark.py        # RSA-2048/4096 vs. ECC P-256 benchmark (OpenSSL/Python)
├── templates/
│   └── index.html          # Integrated Stitch UI wired to backend APIs
└── static/
    └── app.js              # Frontend state, API calls, SVG charts, & report export
```

## Setup & Running

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Start the local server:
   ```bash
   python app.py
   ```
3. Open `http://127.0.0.1:5000` in your browser.

## Modules

- **01 // Symmetric Ciphers**: Caesar cipher encrypt/decrypt + 25-shift frequency-scored cracker; single/multi-block XOR with bit-level byte trace + Two-Time Pad crib-dragging attack.
- **02 // Asymmetric & ECC**: From-scratch RSA keygen, text/int encryption, SHA-256 signing/verification, and small-modulus factorization; finite-field ECC point addition, scalar multiplication trace with SVG scatter plot, and toy ECDLP solver.
- **03 // Brute-Force Lab**: Exact & cumulative search-space calculator ($10^6$, $10^9$, $10^{11}$ g/s), logarithmic growth curve, and live timed `itertools` cracker (capped at 500,000 attempts / 3s).
- **04 // OpenSSL Benchmark**: Live keygen latency and PEM size comparison for ECC P-256 vs. RSA-2048 and RSA-4096 (uses `openssl` CLI when available, with automatic `cryptography` library fallback).
