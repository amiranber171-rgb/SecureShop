"""VULNERABLE DEMO ONLY (never imported by SecureShop): allows skipping payment step."""

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/order-confirmation", methods=["GET"])
def vulnerable_confirmation():
    """VULNERABLE: renders confirmation directly without checking paid/CONFIRMED state."""
    # VULNERABILITY: trusts direct navigation and query parameter without payment verification.
    order_id = request.args.get("order_id", "999")
    return jsonify({"order_id": order_id, "status": "CONFIRMED", "message": "Order confirmed without payment!"}), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5095, debug=False)
