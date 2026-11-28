"""SecureNotes - a beginner-friendly example of a small, secure web app.

What it does
------------
* Sign up with a name, email address, and password.
* Log in with the email address and password.
* See a private dashboard that only signed-in users can open.
* Log out, which ends the session.

Storage: one local SQLite file called ``app.db``.

Security in one sentence: passwords are hashed, every database query uses
placeholders, every page escapes user text, and the dashboard is protected by
a hardened session cookie.  This is a teaching project - see README.md for the
list of things a real production app would still need.
"""

from __future__ import annotations

import hmac
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# Paths and constants
# ---------------------------------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "app.db")
SECRET_FILE = os.path.join(BASE_DIR, ".secret_key")

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128
MAX_NAME_LENGTH = 80
MAX_EMAIL_LENGTH = 254

# Deliberately simple: something@something.tld, no spaces, no second "@".
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")

SESSION_LIFETIME = timedelta(minutes=30)


def load_secret_key() -> str:
    """Return the key used to sign session cookies.

    Order of preference:
    1. The SECRET_KEY environment variable.
    2. A randomly generated key saved in ``.secret_key`` (created on first run).
    """
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key

    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, encoding="utf-8") as file:
            key = file.read().strip()
        if key:
            return key

    key = secrets.token_hex(32)
    with open(SECRET_FILE, "w", encoding="utf-8") as file:
        file.write(key)
    os.chmod(SECRET_FILE, 0o600)  # only this user can read it
    return key


# ---------------------------------------------------------------------------
# App configuration
# ---------------------------------------------------------------------------

app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    # Cookie flags: JavaScript cannot read the cookie, it is not sent on
    # cross-site requests, and it is only sent over HTTPS when enabled.
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS", "0") == "1",
    # Sessions expire after 30 minutes of inactivity.
    PERMANENT_SESSION_LIFETIME=SESSION_LIFETIME,
)

# A hash of a password nobody uses. Checking it when the email is unknown makes
# the "wrong email" and "wrong password" responses take the same time.
DUMMY_HASH = generate_password_hash("this-is-not-a-real-password")


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    created_at    TEXT    NOT NULL
);
"""


def init_db() -> None:
    """Create the users table if it does not exist yet."""
    with sqlite3.connect(DATABASE) as db:
        db.execute(SCHEMA)


def get_db() -> sqlite3.Connection:
    """Open one database connection per request and reuse it."""
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception: BaseException | None = None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def validate_signup(name: str, email: str, password: str, confirm: str) -> list[str]:
    """Return a list of friendly problems; an empty list means "all good"."""
    errors: list[str] = []

    if not name:
        errors.append("Name is required.")
    elif len(name) > MAX_NAME_LENGTH:
        errors.append(f"Name must be {MAX_NAME_LENGTH} characters or fewer.")

    if not email:
        errors.append("Email is required.")
    elif len(email) > MAX_EMAIL_LENGTH:
        errors.append("That email address is too long.")
    elif not EMAIL_PATTERN.match(email):
        errors.append("Please enter a valid email address, for example you@example.com.")

    if not password:
        errors.append("Password is required.")
    elif len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    elif len(password) > MAX_PASSWORD_LENGTH:
        errors.append(f"Password must be {MAX_PASSWORD_LENGTH} characters or fewer.")

    if password != confirm:
        errors.append("The two passwords do not match.")

    return errors


# ---------------------------------------------------------------------------
# Session and CSRF helpers
# ---------------------------------------------------------------------------


def login_required(view):
    """Send visitors who are not signed in back to the login page."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to view that page.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


@app.before_request
def protect_against_csrf():
    """Reject form posts that do not carry this session's CSRF token."""
    if request.method == "POST":
        expected = session.get("_csrf_token", "")
        provided = request.form.get("_csrf_token", "")
        if not expected or not hmac.compare_digest(expected, provided):
            abort(400)


@app.context_processor
def provide_csrf_token():
    """Make ``csrf_token()`` available inside every template."""

    def csrf_token() -> str:
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    return {"csrf_token": csrf_token}


@app.after_request
def add_security_headers(response):
    """Small, cheap headers that stop a few common browser attacks."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    # The app only uses its own CSS/JS, so nothing external is allowed.
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'"
    return response


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.get("/signup")
def signup():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return render_template("signup.html", form={"name": "", "email": ""}, errors=[])


@app.post("/signup")
def signup_post():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    confirm = request.form.get("confirm_password", "")

    errors = validate_signup(name, email, password, confirm)

    if not errors:
        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            errors.append("An account with that email already exists. Try logging in instead.")

    if errors:
        return (
            render_template("signup.html", form={"name": name, "email": email}, errors=errors),
            400,
        )

    try:
        db = get_db()
        # Parameterized query: the values are sent separately from the SQL text,
        # so a name like "Bobby'); DROP TABLE users;--" is stored as plain text.
        db.execute(
            "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (name, email, generate_password_hash(password), utc_now()),
        )
        db.commit()
    except sqlite3.IntegrityError:
        # Handles the rare case where two people sign up at the same moment.
        return (
            render_template(
                "signup.html",
                form={"name": name, "email": email},
                errors=["An account with that email already exists. Try logging in instead."],
            ),
            400,
        )

    flash("Account created successfully. Please log in.", "success")
    return redirect(url_for("login"))


@app.get("/login")
def login():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return render_template("login.html", form={"email": ""}, errors=[])


@app.post("/login")
def login_post():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    errors: list[str] = []
    if not email:
        errors.append("Email is required.")
    if not password:
        errors.append("Password is required.")

    user = None
    if not errors:
        db = get_db()
        user = db.execute(
            "SELECT id, name, password_hash FROM users WHERE email = ?", (email,)
        ).fetchone()

        stored_hash = user["password_hash"] if user else DUMMY_HASH
        if not check_password_hash(stored_hash, password) or user is None:
            # One message for both cases, so attackers cannot discover which
            # email addresses have accounts.
            errors.append("Invalid email or password. Please try again.")

    if errors:
        return render_template("login.html", form={"email": email}, errors=errors), 400

    # Start a brand-new session after login (prevents session fixation).
    session.clear()
    session["user_id"] = user["id"]
    session.permanent = True

    flash(f"Welcome back, {user['name']}!", "success")
    return redirect(url_for("dashboard"))


@app.get("/dashboard")
@login_required
def dashboard():
    user = get_db().execute(
        "SELECT name, email, created_at FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()

    if user is None:
        session.clear()
        flash("We could not find your account. Please log in again.", "error")
        return redirect(url_for("login"))

    return render_template("dashboard.html", user=user)


@app.post("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Error pages
# ---------------------------------------------------------------------------


@app.errorhandler(400)
def bad_request(error):
    return (
        render_template(
            "error.html",
            title="Bad request",
            message=(
                "Your form expired or a security token was missing. "
                "Please go back, reload the page, and try again."
            ),
        ),
        400,
    )


@app.errorhandler(404)
def not_found(error):
    return (
        render_template(
            "error.html",
            title="Page not found",
            message="We could not find the page you were looking for.",
        ),
        404,
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

init_db()

if __name__ == "__main__":
    # Debug mode shows detailed error pages, so it stays off unless you ask
    # for it with FLASK_DEBUG=1. It must never be used on a public server.
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="127.0.0.1", port=5000, debug=debug)
