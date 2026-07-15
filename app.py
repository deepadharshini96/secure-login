"""
Secure Login System (Mini Project)
--------------------------------------
A Flask web app demonstrating secure authentication practices:

  - User registration & login with bcrypt password hashing
  - Input validation + parameterized SQL queries (prevents SQL injection)
  - Session management with logout
  - Optional Two-Factor Authentication (TOTP, compatible with Google
    Authenticator / Authy)

Run:
    pip install flask bcrypt pyotp qrcode
    python app.py
Then open http://127.0.0.1:5000
"""

import sqlite3
import re
import os
import bcrypt
import pyotp
import qrcode
import io
import base64
from flask import Flask, render_template, request, redirect, url_for, session, flash

app = Flask(__name__)
app.secret_key = os.urandom(32)  # random session signing key each run
app.config["SESSION_COOKIE_HTTPONLY"] = True   # JS can't read the cookie
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"  # CSRF mitigation

DB_FILE = "users.db"


# ---------------------------------------------------------
# 1. Database setup (parameterized queries throughout = no SQL injection)
# ---------------------------------------------------------

def init_db():
    conn = sqlite3.connect(DB_FILE)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            totp_enabled INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()


def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


# ---------------------------------------------------------
# 2. Input validation
# ---------------------------------------------------------

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,20}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_registration(username, email, password):
    errors = []
    if not USERNAME_RE.match(username or ""):
        errors.append("Username must be 3-20 characters (letters, numbers, underscore only).")
    if not EMAIL_RE.match(email or ""):
        errors.append("Please enter a valid email address.")
    if len(password or "") < 8:
        errors.append("Password must be at least 8 characters.")
    if password and not re.search(r"[A-Z]", password):
        errors.append("Password must contain at least one uppercase letter.")
    if password and not re.search(r"\d", password):
        errors.append("Password must contain at least one number.")
    return errors


# ---------------------------------------------------------
# 3. Password hashing (bcrypt — salted, slow-by-design)
# ---------------------------------------------------------

def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password, password_hash):
    return bcrypt.checkpw(password.encode(), password_hash.encode())


# ---------------------------------------------------------
# 4. Routes
# ---------------------------------------------------------

@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        errors = validate_registration(username, email, password)
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html")

        db = get_db()
        try:
            # Parameterized query -- username/email/password are never
            # concatenated into the SQL string, so SQL injection payloads
            # (e.g. ' OR '1'='1) are treated as inert data, not SQL.
            db.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                (username, email, hash_password(password)),
            )
            db.commit()
            flash("Registration successful! Please log in.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("That username or email is already registered.", "error")
        finally:
            db.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()
        # Parameterized query prevents SQL injection via the username field
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        db.close()

        if user is None or not verify_password(password, user["password_hash"]):
            flash("Invalid username or password.", "error")
            return render_template("login.html")

        if user["totp_enabled"]:
            # Don't fully log in yet -- require the 2FA code first
            session["pending_2fa_user_id"] = user["id"]
            return redirect(url_for("verify_2fa"))

        session["user_id"] = user["id"]
        session["username"] = user["username"]
        flash("Logged in successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    pending_id = session.get("pending_2fa_user_id")
    if not pending_id:
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE id = ?", (pending_id,)).fetchone()
        db.close()

        totp = pyotp.TOTP(user["totp_secret"])
        if totp.verify(code, valid_window=1):
            session.pop("pending_2fa_user_id", None)
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid authentication code.", "error")

    return render_template("verify_2fa.html")


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        flash("Please log in to continue.", "error")
        return redirect(url_for("login"))

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    db.close()

    return render_template("dashboard.html", username=session["username"],
                            totp_enabled=bool(user["totp_enabled"]))


@app.route("/enable-2fa", methods=["GET", "POST"])
def enable_2fa():
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        totp = pyotp.TOTP(user["totp_secret"])
        if totp.verify(code, valid_window=1):
            db.execute("UPDATE users SET totp_enabled = 1 WHERE id = ?", (user["id"],))
            db.commit()
            db.close()
            flash("Two-factor authentication enabled!", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid code. Try again.", "error")

    # Generate a secret the first time this page is visited
    if not user["totp_secret"]:
        secret = pyotp.random_base32()
        db.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (secret, user["id"]))
        db.commit()
    else:
        secret = user["totp_secret"]
    db.close()

    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(name=session["username"], issuer_name="SecureLoginApp")

    qr = qrcode.make(provisioning_uri)
    buf = io.BytesIO()
    qr.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode()

    return render_template("enable_2fa.html", qr_b64=qr_b64, secret=secret)


@app.route("/logout")
def logout():
    session.clear()  # destroys the session server-side reference too
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(debug=False, port=5000)
