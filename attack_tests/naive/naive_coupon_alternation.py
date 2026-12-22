"""VULNERABLE DEMO ONLY (never imported by SecureShop): allows alternating coupon stacking."""

from flask import Flask, jsonify, request

app = Flask(__name__)
APPLIED = []
COUPONS = {"SAVE10": 100, "WELCOME50": 50}


@app.route("/apply-coupon", methods=["POST"])
def vulnerable_apply_coupon():
    """VULNERABLE: only checks against the last applied code, allowing A -> B -> A stacking."""
    code = request.form.get("coupon_code", "").upper()
    if code not in COUPONS:
        return jsonify({"error": "invalid"}), 400
    # VULNERABILITY: comparing only with the last item lets A -> B -> A stack endlessly.
    if APPLIED and APPLIED[-1] == code:
        return jsonify({"error": "duplicate consecutive coupon"}), 400
    APPLIED.append(code)
    total_discount = sum(COUPONS[c] for c in APPLIED)
    return jsonify({"applied": APPLIED, "total_discount": total_discount}), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5093, debug=False)
