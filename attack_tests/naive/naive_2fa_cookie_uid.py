"""VULNERABLE DEMO ONLY (never imported by SecureShop): reads 2FA user_id from client cookie."""

from flask import Flask, jsonify, request

app = Flask(__name__)
VALID_OTPS = {"1": "111111", "2": "222222"}


@app.route("/2fa", methods=["POST"])
def vulnerable_2fa():
    """VULNERABLE: authenticates whichever user_id the client puts in a cookie/form."""
    # VULNERABILITY: trusting client-controlled cookie/form user_id instead of server session.
    target_uid = request.cookies.get("pending_user_id") or request.form.get("user_id", "")
    otp = request.form.get("otp_code", "")
    if target_uid in VALID_OTPS and otp == VALID_OTPS["2"]:
        return jsonify({"authenticated_as_user_id": target_uid, "bypass": True}), 200
    return jsonify({"error": "invalid"}), 401


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5096, debug=False)
