"""Classical & Symmetric Ciphers: Caesar and XOR (single/multi-block + cryptanalysis)."""

from __future__ import annotations

import string
from typing import Any

# Standard English letter frequencies (%)
ENGLISH_FREQ: dict[str, float] = {
    "a": 8.167, "b": 1.492, "c": 2.782, "d": 4.253, "e": 12.702,
    "f": 2.228, "g": 2.015, "h": 6.094, "i": 6.966, "j": 0.153,
    "k": 0.772, "l": 4.025, "m": 2.406, "n": 6.749, "o": 7.507,
    "p": 1.929, "q": 0.095, "r": 5.987, "s": 6.327, "t": 9.056,
    "u": 2.758, "v": 0.978, "w": 2.360, "x": 0.150, "y": 1.974,
    "z": 0.074,
}

COMMON_WORDS = {
    "the", "and", "that", "have", "for", "not", "with", "you", "this", "but",
    "his", "from", "they", "say", "her", "she", "will", "one", "all", "would",
    "there", "their", "what", "out", "about", "who", "get", "which", "when",
    "make", "can", "like", "time", "just", "him", "know", "take", "people",
    "into", "year", "your", "good", "some", "could", "them", "see", "other",
    "than", "then", "now", "look", "only", "come", "its", "over", "think",
    "also", "back", "after", "use", "two", "how", "our", "work", "first",
    "well", "way", "even", "new", "want", "because", "any", "these", "give",
    "day", "most", "us", "is", "are", "was", "were", "be", "been", "hello",
    "world", "secret", "key", "attack", "cipher", "crypto", "message", "test",
}


def caesar_encrypt(text: str, shift: int) -> str:
    """Encrypt text using Caesar cipher, preserving case and non-alphabetic characters."""
    shift = shift % 26
    result: list[str] = []
    for ch in text:
        if "A" <= ch <= "Z":
            result.append(chr((ord(ch) - ord("A") + shift) % 26 + ord("A")))
        elif "a" <= ch <= "z":
            result.append(chr((ord(ch) - ord("a") + shift) % 26 + ord("a")))
        else:
            result.append(ch)
    return "".join(result)


def caesar_decrypt(text: str, shift: int) -> str:
    """Decrypt text using Caesar cipher."""
    return caesar_encrypt(text, -shift)


def _score_english(text: str) -> float:
    """Score candidate plaintext using letter frequency correlation and common-word hits."""
    letters = [ch.lower() for ch in text if ch.isalpha()]
    if not letters:
        return 0.0

    total = len(letters)
    counts: dict[str, int] = {}
    for ch in letters:
        counts[ch] = counts.get(ch, 0) + 1

    # Chi-squared-like similarity (higher is better)
    freq_score = 0.0
    for ch, expected_pct in ENGLISH_FREQ.items():
        observed_pct = (counts.get(ch, 0) / total) * 100.0
        freq_score += min(observed_pct, expected_pct)

    words = [w.strip(string.punctuation).lower() for w in text.split()]
    word_hits = sum(1 for w in words if w in COMMON_WORDS)
    word_bonus = word_hits * 15.0

    return round(freq_score + word_bonus, 2)


def caesar_crack(ciphertext: str) -> dict[str, Any]:
    """Exhaustively test all 25 shifts (1..25) and rank candidates."""
    if not ciphertext:
        raise ValueError("Ciphertext cannot be empty.")

    candidates: list[dict[str, Any]] = []
    for shift in range(1, 26):
        plaintext = caesar_decrypt(ciphertext, shift)
        score = _score_english(plaintext)
        candidates.append({
            "shift": shift,
            "plaintext": plaintext,
            "score": score,
        })

    best = max(candidates, key=lambda c: c["score"])
    return {
        "best_shift": best["shift"],
        "best_plaintext": best["plaintext"],
        "best_score": best["score"],
        "candidates": candidates,
    }


def _parse_hex_bytes(hex_str: str, label: str) -> bytes:
    cleaned = hex_str.replace(" ", "").replace("0x", "").strip()
    if not cleaned:
        raise ValueError(f"{label} cannot be empty.")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid hex string for {label}: {exc}") from exc


def xor_process(
    plaintext_or_hex: str,
    key_hex: str,
    input_is_hex: bool = False,
) -> dict[str, Any]:
    """Perform single-block or multi-block sequential XOR and return step-by-step byte trace."""
    if not plaintext_or_hex:
        raise ValueError("Input message cannot be empty.")

    key_bytes = _parse_hex_bytes(key_hex, "key_hex")
    if input_is_hex:
        msg_bytes = _parse_hex_bytes(plaintext_or_hex, "input_hex")
    else:
        msg_bytes = plaintext_or_hex.encode("utf-8")

    out_bytes = bytearray()
    trace: list[dict[str, Any]] = []

    key_len = len(key_bytes)
    for i, m_byte in enumerate(msg_bytes):
        k_byte = key_bytes[i % key_len]
        x_byte = m_byte ^ k_byte
        out_bytes.append(x_byte)

        m_char = chr(m_byte) if 32 <= m_byte <= 126 else "."
        x_char = chr(x_byte) if 32 <= x_byte <= 126 else "."
        trace.append({
            "index": i,
            "block": i // key_len,
            "char": m_char,
            "ascii": m_byte,
            "msg_bin": f"{m_byte:08b}",
            "key_hex": f"{k_byte:02x}",
            "key_bin": f"{k_byte:08b}",
            "xor_bin": f"{x_byte:08b}",
            "xor_hex": f"{x_byte:02x}",
            "xor_char": x_char,
        })

    output_hex = out_bytes.hex()
    output_text = "".join(chr(b) if 32 <= b <= 126 else "." for b in out_bytes)

    return {
        "output_hex": output_hex,
        "output_text": output_text,
        "key_hex": key_bytes.hex(),
        "length": len(msg_bytes),
        "trace": trace,
    }


def xor_crib_drag(
    cipher1_hex: str,
    cipher2_hex: str,
    crib: str = "",
) -> dict[str, Any]:
    """Demonstrate Two-Time Pad key-reuse vulnerability: C1 ^ C2 = M1 ^ M2."""
    c1 = _parse_hex_bytes(cipher1_hex, "cipher1_hex")
    c2 = _parse_hex_bytes(cipher2_hex, "cipher2_hex")

    overlap_len = min(len(c1), len(c2))
    if overlap_len == 0:
        raise ValueError("Both ciphertexts must be non-empty.")

    xored = bytes(c1[i] ^ c2[i] for i in range(overlap_len))
    xored_hex = xored.hex()
    xored_ascii = "".join(chr(b) if 32 <= b <= 126 else "." for b in xored)

    crib_matches: list[dict[str, Any]] = []
    if crib:
        crib_bytes = crib.encode("utf-8")
        if len(crib_bytes) <= overlap_len:
            for offset in range(overlap_len - len(crib_bytes) + 1):
                recovered = bytes(
                    xored[offset + j] ^ crib_bytes[j]
                    for j in range(len(crib_bytes))
                )
                printable_count = sum(1 for b in recovered if 32 <= b <= 126)
                if printable_count == len(recovered):
                    crib_matches.append({
                        "offset": offset,
                        "recovered_text": recovered.decode("ascii", errors="replace"),
                        "recovered_hex": recovered.hex(),
                    })

    return {
        "overlap_length": overlap_len,
        "xored_hex": xored_hex,
        "xored_ascii": xored_ascii,
        "crib": crib,
        "crib_matches": crib_matches,
    }
