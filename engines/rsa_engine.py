"""From-scratch RSA key generation, encryption, digital signatures, and factorization attack."""

from __future__ import annotations

import hashlib
import math
import random
import time
from typing import Any


def is_prime(n: int) -> bool:
    """Primality test using 6k +/- 1 trial division."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0 or n % 3 == 0:
        return False
    limit = math.isqrt(n)
    i = 5
    while i <= limit:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    return True


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclidean Algorithm: returns (gcd, x, y) such that a*x + b*y = gcd."""
    if a == 0:
        return b, 0, 1
    g, y, x = egcd(b % a, a)
    return g, x - (b // a) * y, y


def mod_inverse(a: int, m: int) -> int:
    """Compute modular multiplicative inverse of a modulo m."""
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"Modular inverse does not exist for {a} mod {m} (gcd={g}).")
    return x % m


def _pick_random_primes(low: int = 17, high: int = 97) -> tuple[int, int]:
    primes = [num for num in range(low, high + 1) if is_prime(num)]
    if len(primes) < 2:
        raise ValueError("Not enough primes in the requested range.")
    p, q = random.sample(primes, 2)
    return p, q


def _choose_public_exponent(phi: int) -> int:
    """Choose e = 65537 if coprime to phi, else fall back to a small coprime e > 2."""
    if 65537 < phi and math.gcd(65537, phi) == 1:
        return 65537
    for candidate in (3, 5, 17, 257, 65537):
        if 2 < candidate < phi and math.gcd(candidate, phi) == 1:
            return candidate
    for candidate in range(3, phi, 2):
        if math.gcd(candidate, phi) == 1:
            return candidate
    raise ValueError(f"No valid public exponent found for phi={phi}.")


def generate_rsa_keys(p: int | None = None, q: int | None = None) -> dict[str, Any]:
    """Generate RSA keypair from given or random primes."""
    if p is None or q is None:
        p, q = _pick_random_primes(17, 97)
    else:
        if not is_prime(p):
            raise ValueError(f"p={p} is not a prime number.")
        if not is_prime(q):
            raise ValueError(f"q={q} is not a prime number.")
        if p == q:
            raise ValueError("p and q must be distinct primes.")

    n = p * q
    phi = (p - 1) * (q - 1)
    if phi < 3:
        raise ValueError("Primes are too small; phi(n) must be >= 3.")

    e = _choose_public_exponent(phi)
    d = mod_inverse(e, phi)

    return {
        "p": p,
        "q": q,
        "n": n,
        "phi": phi,
        "e": e,
        "d": d,
        "bit_length": n.bit_length(),
    }


def rsa_encrypt_int(m: int, e: int, n: int) -> int:
    if m < 0 or m >= n:
        raise ValueError(f"Message integer m={m} must satisfy 0 <= m < n ({n}).")
    return pow(m, e, n)


def rsa_decrypt_int(c: int, d: int, n: int) -> int:
    if c < 0 or c >= n:
        raise ValueError(f"Ciphertext integer c={c} must satisfy 0 <= c < n ({n}).")
    return pow(c, d, n)


def rsa_encrypt_text(text: str, e: int, n: int) -> list[int]:
    if not text:
        raise ValueError("Plaintext cannot be empty.")
    blocks: list[int] = []
    for ch in text:
        code = ord(ch)
        if code >= n:
            raise ValueError(
                f"Character '{ch}' (ASCII {code}) >= modulus n={n}. Use larger primes so n > 127."
            )
        blocks.append(pow(code, e, n))
    return blocks


def rsa_decrypt_text(cipher_blocks: list[int], d: int, n: int) -> str:
    if not cipher_blocks:
        raise ValueError("Ciphertext blocks cannot be empty.")
    chars: list[str] = []
    for c in cipher_blocks:
        m = pow(c, d, n)
        chars.append(chr(m))
    return "".join(chars)


def _sha256_mod_n(message: str, n: int) -> int:
    digest = hashlib.sha256(message.encode("utf-8")).digest()
    return int.from_bytes(digest, "big") % n


def rsa_sign(message: str, d: int, n: int) -> dict[str, Any]:
    """Sign a message by computing s = (SHA256(message) mod n)^d mod n."""
    digest_hex = hashlib.sha256(message.encode("utf-8")).hexdigest()
    h = int(digest_hex, 16) % n
    signature = pow(h, d, n)
    return {
        "message": message,
        "sha256_hex": digest_hex,
        "digest_int_mod_n": h,
        "signature": signature,
    }


def rsa_verify(message: str, signature: int, e: int, n: int) -> dict[str, Any]:
    """Verify an RSA signature by checking s^e mod n == SHA256(message) mod n."""
    digest_hex = hashlib.sha256(message.encode("utf-8")).hexdigest()
    expected_h = int(digest_hex, 16) % n
    recovered_h = pow(signature, e, n)
    verified = expected_h == recovered_h
    return {
        "verified": verified,
        "status": "Verified OK" if verified else "Verification Failure",
        "expected_h": expected_h,
        "recovered_h": recovered_h,
        "sha256_hex": digest_hex,
    }


def factor_rsa_modulus(
    n: int,
    e: int | None = None,
    cipher_blocks: list[int] | None = None,
) -> dict[str, Any]:
    """Factor a small demo RSA modulus n into p and q, recompute d, and optionally decrypt."""
    if n < 4:
        raise ValueError("Modulus n must be >= 4.")

    start = time.perf_counter()
    p_found = None
    q_found = None

    if n % 2 == 0:
        p_found = 2
        q_found = n // 2
    else:
        limit = math.isqrt(n)
        for factor in range(3, limit + 1, 2):
            if n % factor == 0:
                p_found = factor
                q_found = n // factor
                break

    elapsed_ms = (time.perf_counter() - start) * 1000.0

    if p_found is None or q_found is None:
        raise ValueError(f"n={n} is prime and cannot be factored into two primes.")

    phi = (p_found - 1) * (q_found - 1)
    recovered_d = None
    decrypted_text = None

    if e is not None:
        recovered_d = mod_inverse(e, phi)
        if cipher_blocks:
            decrypted_text = rsa_decrypt_text(cipher_blocks, recovered_d, n)

    return {
        "n": n,
        "p": p_found,
        "q": q_found,
        "phi": phi,
        "recovered_d": recovered_d,
        "decrypted_text": decrypted_text,
        "elapsed_ms": round(elapsed_ms, 4),
    }
