"""CryptoBench — Flask Web Server & REST API."""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request

from engines.benchmark import run_benchmark
from engines.bruteforce import estimate_search_space, run_bruteforce_demo
from engines.ecc_engine import scalar_mult_trace, solve_ecdlp_toy
from engines.ml_engine import PasswordVulnerabilityModel
from engines.rsa_engine import (
    factor_rsa_modulus,
    generate_rsa_keys,
    rsa_decrypt_int,
    rsa_decrypt_text,
    rsa_encrypt_int,
    rsa_encrypt_text,
    rsa_sign,
    rsa_verify,
)
from engines.symmetric import (
    caesar_crack,
    caesar_decrypt,
    caesar_encrypt,
    xor_crib_drag,
    xor_process,
)

app = Flask(__name__)
ml_model = PasswordVulnerabilityModel()


def _json_error(message: str, status: int = 400):
    return jsonify({"error": message}), status


@app.route("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------------------------------
# 01 // Symmetric Ciphers
# ---------------------------------------------------------------------------
@app.route("/api/symmetric/caesar", methods=["POST"])
def api_caesar():
    data = request.get_json(silent=True) or {}
    action = data.get("action", "encrypt")
    text = data.get("text", "")
    try:
        if action == "crack":
            return jsonify(caesar_crack(text))
        shift = int(data.get("shift", 3))
        if action == "decrypt":
            result = caesar_decrypt(text, shift)
        else:
            result = caesar_encrypt(text, shift)
        return jsonify({"result": result, "shift": shift, "action": action})
    except ValueError as exc:
        return _json_error(str(exc))


@app.route("/api/symmetric/xor", methods=["POST"])
def api_xor():
    data = request.get_json(silent=True) or {}
    action = data.get("action", "process")
    try:
        if action == "crib_drag":
            c1 = data.get("cipher1_hex", "")
            c2 = data.get("cipher2_hex", "")
            crib = data.get("crib", "")
            return jsonify(xor_crib_drag(c1, c2, crib))
        msg = data.get("input", "")
        key_hex = data.get("key_hex", "")
        input_is_hex = bool(data.get("input_is_hex", False))
        return jsonify(xor_process(msg, key_hex, input_is_hex=input_is_hex))
    except ValueError as exc:
        return _json_error(str(exc))


# ---------------------------------------------------------------------------
# 02 // Asymmetric & ECC
# ---------------------------------------------------------------------------
@app.route("/api/rsa/keygen", methods=["POST"])
def api_rsa_keygen():
    data = request.get_json(silent=True) or {}
    p_raw = data.get("p")
    q_raw = data.get("q")
    try:
        p = int(p_raw) if p_raw not in (None, "") else None
        q = int(q_raw) if q_raw not in (None, "") else None
        return jsonify(generate_rsa_keys(p=p, q=q))
    except ValueError as exc:
        return _json_error(str(exc))


@app.route("/api/rsa/process", methods=["POST"])
def api_rsa_process():
    data = request.get_json(silent=True) or {}
    action = data.get("action", "encrypt")
    try:
        n = int(data["n"])
        if action == "encrypt":
            e = int(data["e"])
            mode = data.get("mode", "text")
            if mode == "int":
                m = int(data["message"])
                return jsonify({"ciphertext": rsa_encrypt_int(m, e, n), "mode": "int"})
            blocks = rsa_encrypt_text(str(data.get("message", "")), e, n)
            return jsonify({"ciphertext_blocks": blocks, "mode": "text"})

        if action == "decrypt":
            d = int(data["d"])
            mode = data.get("mode", "text")
            if mode == "int":
                c = int(data["ciphertext"])
                return jsonify({"plaintext": rsa_decrypt_int(c, d, n), "mode": "int"})
            raw_blocks = data.get("ciphertext_blocks", [])
            if isinstance(raw_blocks, str):
                raw_blocks = [int(x.strip()) for x in raw_blocks.split(",") if x.strip()]
            blocks = [int(x) for x in raw_blocks]
            return jsonify({"plaintext": rsa_decrypt_text(blocks, d, n), "mode": "text"})

        if action == "sign":
            d = int(data["d"])
            return jsonify(rsa_sign(str(data.get("message", "")), d, n))

        if action == "verify":
            e = int(data["e"])
            sig = int(data["signature"])
            return jsonify(rsa_verify(str(data.get("message", "")), sig, e, n))

        return _json_error(f"Unknown RSA action: {action}")
    except (KeyError, ValueError, TypeError) as exc:
        return _json_error(str(exc))


@app.route("/api/rsa/factor", methods=["POST"])
def api_rsa_factor():
    data = request.get_json(silent=True) or {}
    try:
        n = int(data["n"])
        e = int(data["e"]) if data.get("e") not in (None, "") else None
        raw_blocks = data.get("ciphertext_blocks")
        blocks = None
        if raw_blocks:
            if isinstance(raw_blocks, str):
                blocks = [int(x.strip()) for x in raw_blocks.split(",") if x.strip()]
            else:
                blocks = [int(x) for x in raw_blocks]
        return jsonify(factor_rsa_modulus(n, e=e, cipher_blocks=blocks))
    except (KeyError, ValueError, TypeError) as exc:
        return _json_error(str(exc))


@app.route("/api/ecc/trace", methods=["POST"])
def api_ecc_trace():
    data = request.get_json(silent=True) or {}
    try:
        a = int(data.get("a", 2))
        b = int(data.get("b", 2))
        p = int(data.get("p", 17))
        gx = int(data.get("gx", 5))
        gy = int(data.get("gy", 1))
        k = int(data.get("k", 5))
        return jsonify(scalar_mult_trace(k=k, G=(gx, gy), a=a, b=b, p=p))
    except (KeyError, ValueError, TypeError) as exc:
        return _json_error(str(exc))


@app.route("/api/ecc/ecdlp", methods=["POST"])
def api_ecc_ecdlp():
    data = request.get_json(silent=True) or {}
    try:
        a = int(data.get("a", 2))
        b = int(data.get("b", 2))
        p = int(data.get("p", 17))
        gx = int(data.get("gx", 5))
        gy = int(data.get("gy", 1))
        qx = int(data["qx"])
        qy = int(data["qy"])
        return jsonify(solve_ecdlp_toy(G=(gx, gy), Q=(qx, qy), a=a, b=b, p=p))
    except (KeyError, ValueError, TypeError) as exc:
        return _json_error(str(exc))


# ---------------------------------------------------------------------------
# 03 // Brute-Force Lab
# ---------------------------------------------------------------------------
@app.route("/api/bruteforce/estimate", methods=["POST"])
def api_bruteforce_estimate():
    data = request.get_json(silent=True) or {}
    try:
        charset_name = data.get("charset", "lowercase")
        password = data.get("password")
        if password not in (None, ""):
            pw_str = str(password)
            length = int(data.get("length", len(pw_str)))
            result = estimate_search_space(charset_name, length)
            result["ml_assessment"] = ml_model.predict(pw_str)
        else:
            length = int(data.get("length", 6))
            result = estimate_search_space(charset_name, length)
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return _json_error(str(exc))


@app.route("/api/bruteforce/run", methods=["POST"])
def api_bruteforce_run():
    data = request.get_json(silent=True) or {}
    try:
        target = str(data.get("target", ""))
        charset_name = data.get("charset", "lowercase")
        result = run_bruteforce_demo(target, charset_name)
        result["ml_assessment"] = ml_model.predict(target)
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return _json_error(str(exc))


@app.route("/api/ml/password-audit", methods=["POST"])
def api_ml_password_audit():
    data = request.get_json(silent=True) or {}
    try:
        password = str(data.get("password", ""))
        return jsonify(ml_model.predict(password))
    except (ValueError, TypeError) as exc:
        return _json_error(str(exc))


# ---------------------------------------------------------------------------
# 04 // OpenSSL Benchmark
# ---------------------------------------------------------------------------
@app.route("/api/benchmark/run", methods=["POST"])
def api_benchmark_run():
    try:
        return jsonify(run_benchmark())
    except Exception as exc:  # pragma: no cover
        return _json_error(str(exc), status=500)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
