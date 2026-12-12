"""Real-world RSA (2048/4096-bit) vs. ECC (P-256) key generation & size/speed benchmark."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def _bench_openssl_cli(alg: str) -> dict[str, Any] | None:
    """Benchmark using OpenSSL CLI if available."""
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return None

    with tempfile.TemporaryDirectory() as tmpdir:
        priv_path = Path(tmpdir) / "priv.pem"
        pub_path = Path(tmpdir) / "pub.pem"

        if alg == "RSA-2048":
            gen_cmd = [openssl_bin, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv_path)]
        elif alg == "RSA-4096":
            gen_cmd = [openssl_bin, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096", "-out", str(priv_path)]
        elif alg == "ECC-P256":
            gen_cmd = [openssl_bin, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv_path)]
        else:
            return None

        start = time.perf_counter()
        res = subprocess.run(gen_cmd, capture_output=True, text=True, check=False)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if res.returncode != 0 or not priv_path.exists():
            return None

        pub_cmd = [openssl_bin, "pkey", "-in", str(priv_path), "-pubout", "-out", str(pub_path)]
        subprocess.run(pub_cmd, capture_output=True, text=True, check=False)

        priv_bytes = priv_path.stat().st_size
        pub_bytes = pub_path.stat().st_size if pub_path.exists() else 0

        return {
            "backend": "openssl_cli",
            "latency_ms": round(elapsed_ms, 2),
            "private_key_bytes": priv_bytes,
            "public_key_bytes": pub_bytes,
        }


def _bench_cryptography_py(alg: str) -> dict[str, Any]:
    """Fallback benchmark using Python cryptography library."""
    start = time.perf_counter()
    if alg == "RSA-2048":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif alg == "RSA-4096":
        key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    elif alg == "ECC-P256":
        key = ec.generate_private_key(ec.SECP256R1())
    else:
        raise ValueError(f"Unsupported algorithm: {alg}")
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    return {
        "backend": "python_cryptography",
        "latency_ms": round(elapsed_ms, 2),
        "private_key_bytes": len(priv_pem),
        "public_key_bytes": len(pub_pem),
    }


def run_benchmark() -> dict[str, Any]:
    """Run RSA-2048, RSA-4096, and ECC P-256 keygen benchmark."""
    specs = [
        {"algorithm": "ECC-P256", "label": "ECC P-256 (prime256v1)", "key_bits": 256, "security_bits": 128},
        {"algorithm": "RSA-2048", "label": "RSA-2048", "key_bits": 2048, "security_bits": 112},
        {"algorithm": "RSA-4096", "label": "RSA-4096", "key_bits": 4096, "security_bits": 128},
    ]

    rows: list[dict[str, Any]] = []
    backend_used = "python_cryptography"

    for spec in specs:
        alg = spec["algorithm"]
        result = _bench_openssl_cli(alg)
        if result is None:
            result = _bench_cryptography_py(alg)
        else:
            backend_used = "openssl_cli"

        rows.append({
            "algorithm": alg,
            "label": spec["label"],
            "key_bits": spec["key_bits"],
            "security_bits": spec["security_bits"],
            "latency_ms": result["latency_ms"],
            "private_key_bytes": result["private_key_bytes"],
            "public_key_bytes": result["public_key_bytes"],
            "backend": result["backend"],
        })

    return {
        "backend": backend_used,
        "rows": rows,
    }
