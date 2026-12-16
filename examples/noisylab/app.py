"""
NoisyLab - a tiny practice API, built to be genuinely noisy.

Why this exists: NoiseDiff's noise-learning had not been proven on anyone
else's app. VAmPI, Juice Shop's basket endpoint and four crAPI endpoints
were all static on repeat. This app has FOUR endpoints, each testing a
different thing:

  GET /me                    - stable per-user data + two fields that change
                                every call, even for the SAME user (noise:
                                request_id, server_time)
  GET /orders/<id>           - a real bug (BOLA): any logged-in user can read
                                ANY order, not just their own, plus a noisy
                                served_at timestamp
  GET /profile/picture       - correctly scoped (no bug): each user gets only
                                their OWN signed URL, but the signature changes
                                every call. This is the hard case from Tahir
                                Younas's comment: a field that is both
                                user-specific AND semi-random. It should NOT be
                                learned as noise (because it differs between
                                owner and other user) and should NOT be flagged
                                as BOLA (because each user only ever sees their
                                own data).
  GET /profile/picture/buggy - same shape as /profile/picture, but with a real
                                bug: the path always embeds Alice's user ID, no
                                matter who asks. The leak sits inside a field
                                that is itself noisy end to end (signature,
                                expiry) - exactly the case NoiseDiff v0.4.0's
                                compound-field decomposition was built to catch.

Lab only. No real auth, no real signing. Run on localhost and test with
NoiseDiff's "Paste request" mode.
"""
import secrets
import time
from datetime import datetime, timezone
from flask import Flask, request, jsonify

app = Flask(__name__)

USERS = {
    "alice-token-123": {"id": "u1", "name": "Alice", "email": "alice@example.test"},
    "bob-token-456": {"id": "u2", "name": "Bob", "email": "bob@example.test"},
}

ORDERS = {
    "1001": {"owner_token": "alice-token-123", "item": "Wireless Mouse", "total": "24.99"},
    "2002": {"owner_token": "bob-token-456", "item": "USB-C Hub", "total": "39.50"},
}


def current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[len("Bearer "):].strip()
    return USERS.get(token)


@app.get("/me")
def me():
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify({
        "request_id": secrets.token_hex(8),              # noise: changes every call
        "server_time": datetime.now(timezone.utc).isoformat(),  # noise: changes every call
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
    })


@app.get("/orders/<order_id>")
def get_order(order_id):
    # BUG (on purpose): no check that the order belongs to the caller.
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    order = ORDERS.get(order_id)
    if not order:
        return jsonify({"error": "Not found"}), 404
    owner = USERS[order["owner_token"]]
    return jsonify({
        "order_id": order_id,
        "item": order["item"],
        "total": order["total"],
        "owner_email": owner["email"],
        "served_at": time.time(),  # noise: changes every call
    })


@app.get("/profile/picture")
def profile_picture():
    # Correctly scoped: always the CALLER's own picture, never someone
    # else's, but the signed URL's signature is different every call.
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    sig = secrets.token_hex(10)
    exp = int(time.time()) + 300
    return jsonify({
        "url": f"https://cdn.noisylab.test/u/{user['id']}/avatar.jpg?sig={sig}&exp={exp}"
    })


@app.get("/profile/picture/buggy")
def profile_picture_buggy():
    # BUG (on purpose): the signature is per-request random like the correct
    # endpoint above, but the path always embeds Alice's id ("u1"), no
    # matter who is asking. The leak is hidden INSIDE a field that is
    # itself noisy (the whole URL changes every call because of sig/exp),
    # which is exactly the case a whole-field noise filter would miss.
    user = current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    sig = secrets.token_hex(10)
    exp = int(time.time()) + 300
    return jsonify({
        "url": f"https://cdn.noisylab.test/u/u1/avatar.jpg?sig={sig}&exp={exp}"
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
