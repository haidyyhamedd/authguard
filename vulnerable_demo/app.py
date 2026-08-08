"""
AuthGuard demo target — a small, DELIBERATELY vulnerable Flask app.

This exists only so AuthGuard has something to scan locally in a demo /
CI environment. It reproduces two classroom vulnerability classes:

  1. Username enumeration via authentication response-timing differences
     (valid usernames take a measurably different code path than invalid
     ones, e.g. because password hashing only runs when the user exists).

  2. Broken URL-based access control / IDOR — any authenticated user can
     read any other user's order by simply changing the numeric ID in
     the URL, with no ownership check.

DO NOT deploy this app anywhere reachable by the internet. It is for
local, authorized testing only.
"""
import time
import hashlib
from flask import Flask, request, jsonify, session

app = Flask(__name__)
app.secret_key = "demo-only-not-for-production"

# --- fake "database" ------------------------------------------------------
USERS = {
    "haidy": {"password_hash": hashlib.sha256(b"correct-horse").hexdigest(), "id": 1},
    "admin": {"password_hash": hashlib.sha256(b"another-pass").hexdigest(), "id": 2},
}

ORDERS = {
    1: {"owner": "haidy", "item": "Laptop stand", "total": 25.00},
    2: {"owner": "admin", "item": "Confidential invoice", "total": 999.00},
    3: {"owner": "haidy", "item": "Notebook", "total": 4.50},
}


# --- Vulnerability #1: username enumeration via timing --------------------
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    username = data.get("username", "")
    password = data.get("password", "")

    user = USERS.get(username)
    if user is None:
        # BUG: short-circuits immediately -> fast response for unknown users
        return jsonify({"error": "invalid credentials"}), 401

    # BUG: password hashing (an expensive operation) only runs when the
    # username exists, so valid usernames are measurably slower.
    submitted_hash = hashlib.sha256(password.encode()).hexdigest()
    for _ in range(50_000):
        submitted_hash = hashlib.sha256(submitted_hash.encode()).hexdigest()

    if submitted_hash[:8] == user["password_hash"][:8]:
        session["user"] = username
        return jsonify({"status": "ok"})
    return jsonify({"error": "invalid credentials"}), 401


# --- Vulnerability #2: broken access control / IDOR ------------------------
@app.route("/api/orders/<int:order_id>", methods=["GET"])
def get_order(order_id):
    # BUG: no check that the logged-in user owns this order_id.
    order = ORDERS.get(order_id)
    if order is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(order)


if __name__ == "__main__":
    app.run(port=5000)
