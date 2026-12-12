"""Search-space complexity calculator & timed itertools brute-force engine."""

from __future__ import annotations

import itertools
import string
import time
from typing import Any

CHARSETS: dict[str, str] = {
    "lowercase": string.ascii_lowercase,
    "lowercase_digits": string.ascii_lowercase + string.digits,
    "alphanumeric": string.ascii_letters + string.digits,
    "full_ascii": string.ascii_letters + string.digits + string.punctuation + " ",
}

MAX_ATTEMPTS = 500_000
TIMEOUT_SECONDS = 3.0


def format_duration(seconds: float) -> str:
    """Format seconds into human-readable duration."""
    if seconds < 1e-3:
        return f"{seconds * 1e6:.2f} us"
    if seconds < 1:
        return f"{seconds * 1e3:.2f} ms"
    if seconds < 60:
        return f"{seconds:.2f} s"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.2f} min"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.2f} hr"
    days = hours / 24
    if days < 365.25:
        return f"{days:.2f} days"
    years = days / 365.25
    if years < 1e6:
        return f"{years:,.2f} years"
    return f"{years:.2e} years"


def estimate_search_space(charset_name: str, length: int) -> dict[str, Any]:
    """Calculate exact and cumulative search space and crack times across 10^6, 10^9, 10^11 g/s."""
    if charset_name not in CHARSETS:
        raise ValueError(f"Unknown charset '{charset_name}'. Choose from {list(CHARSETS.keys())}.")
    if length < 1 or length > 32:
        raise ValueError("Password length must be between 1 and 32.")

    charset = CHARSETS[charset_name]
    c_size = len(charset)
    exact_combos = c_size ** length
    cumulative_combos = sum(c_size ** l for l in range(1, length + 1))

    rates = {
        "1e6": 10**6,
        "1e9": 10**9,
        "1e11": 10**11,
    }
    estimates = {
        label: {
            "rate": rate,
            "seconds": exact_combos / rate,
            "formatted": format_duration(exact_combos / rate),
        }
        for label, rate in rates.items()
    }

    curve = []
    for l in range(1, 11):
        combos = c_size ** l
        curve.append({
            "length": l,
            "combinations": combos,
            "time_1e9_sec": combos / 1e9,
            "time_1e9_fmt": format_duration(combos / 1e9),
        })

    return {
        "charset_name": charset_name,
        "charset_size": c_size,
        "length": length,
        "exact_combinations": exact_combos,
        "cumulative_combinations": cumulative_combos,
        "estimates": estimates,
        "growth_curve": curve,
    }


def run_bruteforce_demo(target: str, charset_name: str) -> dict[str, Any]:
    """Run a timed itertools.product brute-force demo with a 500k attempt / 3s safety cap."""
    if not target:
        raise ValueError("Target password cannot be empty.")
    if charset_name not in CHARSETS:
        raise ValueError(f"Unknown charset '{charset_name}'.")

    charset = CHARSETS[charset_name]
    for ch in target:
        if ch not in charset:
            raise ValueError(
                f"Character '{ch}' is not in the selected '{charset_name}' charset."
            )

    length = len(target)
    space_info = estimate_search_space(charset_name, length)
    exact_combos = space_info["exact_combinations"]

    if exact_combos > MAX_ATTEMPTS:
        return {
            "cracked": False,
            "infeasible": True,
            "status": f"Infeasible in live demo (>{MAX_ATTEMPTS:,} combinations)",
            "target_length": length,
            "attempts": 0,
            "elapsed_ms": 0.0,
            "space_info": space_info,
        }

    start = time.perf_counter()
    attempts = 0
    found = False
    for combo in itertools.product(charset, repeat=length):
        attempts += 1
        if "".join(combo) == target:
            found = True
            break
        if attempts >= MAX_ATTEMPTS or (time.perf_counter() - start) >= TIMEOUT_SECONDS:
            break

    elapsed = time.perf_counter() - start
    rate = attempts / elapsed if elapsed > 0 else 0.0

    return {
        "cracked": found,
        "infeasible": not found,
        "status": "Cracked" if found else "Stopped at safety limit",
        "target_length": length,
        "attempts": attempts,
        "elapsed_ms": round(elapsed * 1000.0, 3),
        "guesses_per_sec": round(rate, 1),
        "space_info": space_info,
    }
