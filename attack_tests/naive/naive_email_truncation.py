"""VULNERABLE DEMO ONLY (never imported by SecureShop): silently truncates long emails."""

from flask import Flask, jsonify, request

app = Flask(__name__)
EXISTING_EMAILS = {"admin@secureshop.test"}


@app.route("/register", methods=["POST"])
def vulnerable_register():
    """VULNERABLE: truncates email at 21 chars so 'admin@secureshop.test   x' collides."""
    raw_email = request.form.get("email", "")
    # VULNERABILITY: silent truncation instead of rejecting >254-char inputs.
    truncated = raw_email[:21].strip().lower()
    collided = truncated in EXISTING_EMAILS
    return jsonify({"raw_len": len(raw_email), "stored_email": truncated, "collided_with_admin": collided}), 201


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5094, debug=False)
