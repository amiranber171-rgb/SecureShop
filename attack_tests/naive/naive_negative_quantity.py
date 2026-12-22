"""VULNERABLE DEMO ONLY (never imported by SecureShop): allows negative cart quantity."""

from flask import Flask, jsonify, request

app = Flask(__name__)
USER_CREDIT = 1000


@app.route("/checkout", methods=["POST"])
def vulnerable_negative_qty():
    """VULNERABLE: accepts negative quantity, turning a purchase into free credit."""
    global USER_CREDIT
    qty = int(request.form.get("quantity", "1"))  # VULNERABILITY: no >= 1 validation.
    total = 380 * qty
    USER_CREDIT -= total
    return jsonify({"status": "CONFIRMED", "quantity": qty, "total": total, "new_credit": USER_CREDIT}), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5092, debug=False)
