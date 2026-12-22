"""VULNERABLE DEMO ONLY (never imported by SecureShop): IDOR on order lookup."""

from flask import Flask, jsonify

app = Flask(__name__)
ORDERS = {
    1: {"id": 1, "owner_id": 1, "owner_email": "user@secureshop.test", "total_egp": 634.0},
    2: {"id": 2, "owner_id": 2, "owner_email": "bob@secureshop.test", "total_egp": 380.0},
}


@app.route("/orders/<int:order_id>", methods=["GET"])
def vulnerable_order_detail(order_id: int):
    """VULNERABLE: looks up order solely by ID without checking owner_id == current user."""
    order = ORDERS.get(order_id)
    if not order:
        return jsonify({"error": "not found"}), 404
    # VULNERABILITY: Bob (user 2) can read Alice's (user 1) order directly.
    return jsonify(order), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5097, debug=False)
