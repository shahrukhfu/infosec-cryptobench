# CryptoBench v1.0 — Interactive Cryptography, Cryptanalysis & ML Password Audit Workbench

A locally hosted Flask + Vanilla JS + scikit-learn workbench for exploring classical symmetric ciphers, from-scratch RSA & digital signatures, finite-field Elliptic Curve Cryptography (ECC), password brute-force complexity, ML-based password vulnerability classification, and real-world RSA vs. ECC key generation benchmarks.

## Project Structure

```
├── app.py                  # Flask web server & REST API endpoints
├── requirements.txt        # Python dependencies (flask, cryptography, scikit-learn, joblib)
├── README.md               # Setup and usage instructions
├── engines/
│   ├── __init__.py
│   ├── symmetric.py        # Caesar, XOR/Block-XOR, & cryptanalysis crackers
│   ├── rsa_engine.py       # From-scratch RSA, SHA-256 signatures, & factorization
│   ├── ecc_engine.py       # Finite-field ECC arithmetic, scalar mult, & toy ECDLP
│   ├── bruteforce.py       # Search-space estimator & timed itertools brute-force
│   ├── ml_engine.py        # Random Forest password vulnerability & pattern classifier
│   └── benchmark.py        # RSA-2048/4096 vs. ECC P-256 benchmark (OpenSSL/Python)
├── models/
│   └── password_rf.joblib  # Pre-trained Random Forest model bundle (1.27 MB)
├── templates/
│   └── index.html          # Integrated Swiss-grid UI wired to backend APIs
└── static/
    └── app.js              # Frontend state, API calls, SVG charts, & report export
```

## Setup & Running

1. Create a virtual environment and install dependencies:
   ```bash
   python3 -m venv .venv
   .venv/bin/python -m pip install -r requirements.txt
   ```
2. Ensure the trained model file `password_rf.joblib` is inside the `models/` folder (`models/password_rf.joblib`) before running. (It is included in this repository; if removed, `app.py` will automatically regenerate it on startup.)
3. Start the local server:
   ```bash
   .venv/bin/python app.py
   ```
4. Open `http://127.0.0.1:5000` in your browser.

## Modules

- **01 // Symmetric Ciphers**: Caesar cipher encrypt/decrypt + 25-shift frequency-scored cracker; single/multi-block XOR with bit-level byte trace + Two-Time Pad crib-dragging attack.
- **02 // Asymmetric & ECC**: From-scratch RSA keygen, text/int encryption, SHA-256 signing/verification, and small-modulus factorization; finite-field ECC point addition, scalar multiplication trace with SVG scatter plot, and toy ECDLP solver.
- **03 // Brute-Force Lab**: Exact & cumulative search-space calculator ($10^6$, $10^9$, $10^{11}$ g/s), logarithmic growth curve, live timed `itertools` cracker (capped at 500,000 attempts / 3s), and integrated **ML Vulnerability Assessment (Random Forest)** showing keyspace-vs-predictability contrasts.
- **04 // OpenSSL Benchmark**: Live keygen latency and PEM size comparison for ECC P-256 vs. RSA-2048 and RSA-4096 (uses `openssl` CLI when available, with automatic `cryptography` library fallback).
- **05 // ML Password Audit**: Dedicated Random Forest classifier (`n_estimators=120`, `max_depth=12`) evaluating 10 structural & cryptographic features (length, Shannon entropy bits, character class ratios, unique character ratio, ASCII/keyboard sequential runs, leetspeak dictionary matching, and human Title-Case/year templates) to classify passwords as `WEAK / PREDICTABLE`, `MODERATE`, or `STRONG` with class probability charts and diagnostic reasons.

## ML Classifier API

- `POST /api/ml/password-audit` with `{"password": "..."}` returns classification `label`, `severity`, `confidence`, `class_probabilities`, `metrics`, `diagnostic_reasons`, and `inference_ms`.
- `POST /api/bruteforce/estimate` and `POST /api/bruteforce/run` automatically include `ml_assessment` alongside mathematical keyspace metrics.
