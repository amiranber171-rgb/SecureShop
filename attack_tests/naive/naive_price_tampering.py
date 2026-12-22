"""VULNERABLE DEMO ONLY (never imported by SecureShop): trusts client-supplied price."""

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/checkout", methods=["POST"])
def vulnerable_checkout():
    """VULNERABLE: calculates total from client-supplied price instead of DB."""
    product_id = request.form.get("product_id", "1")
    qty = int(request.form.get("quantity", "1"))
    # VULNERABILITY: trusting client form field 'price' (1 EGP instead of 1850 EGP).
    price_egp = float(request.form.get("price", "1850"))
    return jsonify({"status": "CONFIRMED", "product_id": product_id, "charged_egp": price_egp * qty}), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5091, debug=False)
