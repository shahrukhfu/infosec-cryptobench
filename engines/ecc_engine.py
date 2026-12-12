"""Elliptic Curve Cryptography (ECC) over finite fields: group law, scalar mult, and ECDLP."""

from __future__ import annotations

from typing import Any

from engines.rsa_engine import is_prime, mod_inverse

Point = tuple[int, int] | None  # None represents the point at infinity (O)


def validate_curve(a: int, b: int, p: int) -> None:
    """Validate that p is prime and the curve y^2 = x^3 + ax + b (mod p) is non-singular."""
    if p < 5 or not is_prime(p):
        raise ValueError(f"Field modulus p={p} must be a prime >= 5.")
    discriminant = (4 * pow(a, 3, p) + 27 * pow(b, 2, p)) % p
    if discriminant == 0:
        raise ValueError(
            f"Singular curve: 4a^3 + 27b^2 === 0 (mod {p}). Choose different a, b, or p."
        )


def on_curve(x: int, y: int, a: int, b: int, p: int) -> bool:
    """Check whether (x, y) satisfies y^2 === x^3 + ax + b (mod p)."""
    return (y * y) % p == (pow(x, 3, p) + a * x + b) % p


def point_add_with_slope(
    P: Point, Q: Point, a: int, p: int
) -> tuple[Point, int | None, str]:
    """Add two points P and Q on the elliptic curve, returning (result, slope, operation)."""
    if P is None:
        return Q, None, "identity (O + Q)"
    if Q is None:
        return P, None, "identity (P + O)"

    x1, y1 = P
    x2, y2 = Q

    if x1 == x2 and (y1 + y2) % p == 0:
        return None, None, "inverse (P + (-P) = O)"

    if P == Q:
        if y1 % p == 0:
            return None, None, "vertical tangent (2P = O)"
        numerator = (3 * x1 * x1 + a) % p
        denominator = (2 * y1) % p
        s = (numerator * mod_inverse(denominator, p)) % p
        op = "point doubling"
    else:
        numerator = (y2 - y1) % p
        denominator = (x2 - x1) % p
        s = (numerator * mod_inverse(denominator, p)) % p
        op = "chord addition"

    x3 = (s * s - x1 - x2) % p
    y3 = (s * (x1 - x3) - y1) % p
    return (x3, y3), s, op


def point_add(P: Point, Q: Point, a: int, p: int) -> Point:
    """Add two points P and Q on the elliptic curve."""
    res, _, _ = point_add_with_slope(P, Q, a, p)
    return res


def enumerate_curve_points(a: int, b: int, p: int) -> list[list[int]]:
    """Enumerate all affine points (x, y) on y^2 === x^3 + ax + b (mod p)."""
    if p > 251:
        raise ValueError("Point enumeration is limited to p <= 251 for interactive visualization.")
    points: list[list[int]] = []
    for x in range(p):
        rhs = (pow(x, 3, p) + a * x + b) % p
        for y in range(p):
            if (y * y) % p == rhs:
                points.append([x, y])
    return points


def scalar_mult_trace(
    k: int, G: tuple[int, int], a: int, b: int, p: int
) -> dict[str, Any]:
    """Compute Q = k * G and record every intermediate step (1G, 2G, ..., kG) with slope s."""
    validate_curve(a, b, p)
    gx, gy = G
    if not on_curve(gx, gy, a, b, p):
        raise ValueError(f"Generator G=({gx}, {gy}) is not on the curve y^2 = x^3 + {a}x + {b} (mod {p}).")
    if k < 1:
        raise ValueError("Scalar k must be >= 1.")
    if k > 500:
        raise ValueError("Scalar k is capped at 500 for step-by-step trace visualization.")

    steps: list[dict[str, Any]] = [
        {
            "step": 1,
            "label": "1G",
            "point": [gx, gy],
            "slope": None,
            "operation": "generator",
        }
    ]

    current: Point = (gx, gy)
    for i in range(2, k + 1):
        current, slope, op = point_add_with_slope(current, (gx, gy), a, p)
        steps.append({
            "step": i,
            "label": f"{i}G",
            "point": list(current) if current is not None else None,
            "slope": slope,
            "operation": op,
        })

    all_points = enumerate_curve_points(a, b, p) if p <= 251 else []

    return {
        "a": a,
        "b": b,
        "p": p,
        "G": [gx, gy],
        "k": k,
        "Q": list(current) if current is not None else None,
        "is_infinity": current is None,
        "steps": steps,
        "curve_points": all_points,
        "order_estimate": len(all_points) + 1,
    }


def solve_ecdlp_toy(
    G: tuple[int, int], Q: tuple[int, int], a: int, b: int, p: int
) -> dict[str, Any]:
    """Brute-force the Elliptic Curve Discrete Logarithm Problem on a toy curve."""
    validate_curve(a, b, p)
    if not on_curve(G[0], G[1], a, b, p):
        raise ValueError(f"Generator G={G} is not on the curve.")
    if not on_curve(Q[0], Q[1], a, b, p):
        raise ValueError(f"Target Q={Q} is not on the curve.")

    max_steps = p + 2 * int(p**0.5) + 5  # Hasse's theorem upper bound
    current: Point = G
    for k in range(1, max_steps + 1):
        if current == Q:
            return {
                "found": True,
                "k": k,
                "steps_taken": k,
                "G": list(G),
                "Q": list(Q),
                "explanation": (
                    f"Recovered private scalar k = {k} in {k} point additions. "
                    f"On a 256-bit curve (p ~ 2^256), brute-force requires ~2^128 operations "
                    f"(Pollard's rho), which is computationally infeasible."
                ),
            }
        current = point_add(current, G, a, p)
        if current is None:
            break

    return {
        "found": False,
        "k": None,
        "steps_taken": max_steps,
        "G": list(G),
        "Q": list(Q),
        "explanation": "Q is not in the subgroup generated by G.",
    }
