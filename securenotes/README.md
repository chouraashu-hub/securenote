# SecureNotes 🔒

A small, beginner-friendly web app with **sign-up**, **login**, a **private
dashboard**, and **logout** — built to show what basic web security looks like
in real code.

> **This is a teaching project, not production software.**
> It is deliberately small and is missing several things a real product needs
> (see [What is intentionally missing](#what-is-intentionally-missing)).
> Run it on your own machine only.

---

## Chosen language and framework

| Part | Choice |
| --- | --- |
| Language | **Python 3.9+** |
| Web framework | **Flask 3** (small, readable, ideal for learning) |
| Database | **SQLite** via Python's built-in `sqlite3` module |
| Templates | **Jinja2** (comes with Flask) |
| Password hashing | **Werkzeug** `generate_password_hash` / `check_password_hash` |
| Front end | Plain HTML + one CSS file. **No JavaScript at all.** |

Everything runs in a single process and stores data in one local file
(`app.db`), so there is nothing to install besides Python and Flask.

---

## Features

- Sign-up page with **name, email, password, and confirm password**.
- Login page for registered users.
- **Private dashboard** that only signed-in users can open.
- **Logout** button that ends the session.
- Server-side validation with clear, friendly error messages.
- Passwords stored as **salted hashes**, never as plain text.
- **Parameterized SQL queries** everywhere.
- User text is **escaped** before it is shown in a page.
- Hardened session cookie and protected routes.
- Success and error messages after every important action.

---

## Project structure

```text
.
├── app.py                  # the whole application (routes, validation, DB)
├── requirements.txt        # the one dependency: Flask
├── templates/
│   ├── base.html           # shared layout, flash messages, nav bar
│   ├── signup.html
│   ├── login.html
│   ├── dashboard.html
│   └── error.html          # friendly 400 / 404 pages
├── static/
│   └── style.css
├── tests/
│   └── test_app.py         # 15 automated checks (optional)
├── app.db                  # created on first run (git-ignored)
├── .secret_key             # created on first run (git-ignored)
└── README.md
```

---

## Run it locally

### 1. Go to the project folder

```bash
cd "Default Project"
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate          # macOS / Linux
# .venv\Scripts\activate           # Windows
```

> If `python3` is not installed, get Python 3.9 or newer from
> <https://www.python.org/downloads/>.

### 3. Install Flask

```bash
pip install -r requirements.txt
```

### 4. Start the app

```bash
python app.py
```

### 5. Open it in a browser

<http://127.0.0.1:5000>

The first run creates `app.db` (the database) and `.secret_key` (the key that
signs session cookies). Both are git-ignored.

**Optional:** for auto-reload while editing, run `FLASK_DEBUG=1 python app.py`.
Debug mode must never be used on a public server.

**If this folder already contains a `.venv/`:** the environment is ready, so you
only need step 4, using `.venv/bin/python app.py`.

---

## How the app works

1. **Sign up** (`/signup`) → the server validates the fields, hashes the
   password, and inserts the user with a parameterized `INSERT`.
2. **Log in** (`/login`) → the server looks the email up, compares the password
   against the stored hash, and starts a fresh session.
3. **Dashboard** (`/dashboard`) → the `login_required` decorator checks the
   session before the page is rendered.
4. **Log out** (`POST /logout`) → the session is cleared and the browser is sent
   back to the login page.

---

## Security features explained

### 1. Passwords are hashed, never stored in plain text

```python
generate_password_hash(password)      # on sign-up
check_password_hash(stored, password) # on login
```

Werkzeug uses **scrypt** with a random salt. Hashing is one-way: even someone who
reads the database cannot see the password. A salt means two users with the same
password get different hashes, so pre-computed "rainbow tables" do not work.

### 2. Parameterized queries stop SQL injection

```python
db.execute("SELECT id FROM users WHERE email = ?", (email,))
```

The `?` placeholder sends the value separately from the SQL text, so input such
as `' OR 1=1 --` is treated as a literal email address instead of SQL code.
**Never** build queries with f-strings or `+`.

### 3. Output is escaped to stop XSS

Jinja2 auto-escapes every `{{ ... }}` in `.html` templates. If a user signs up
with the name `<script>alert(1)</script>`, the dashboard shows it as text, not as
executing code. The app never uses the `|safe` filter.

### 4. Secure session settings

In `app.py`:

| Setting | Value | Why |
| --- | --- | --- |
| `SESSION_COOKIE_HTTPONLY` | `True` | JavaScript cannot read the cookie, so XSS cannot steal it. |
| `SESSION_COOKIE_SAMESITE` | `"Lax"` | The cookie is not sent on cross-site requests, which blocks most CSRF. |
| `SESSION_COOKIE_SECURE` | `HTTPS=1` | Sends the cookie only over HTTPS when the app is served over HTTPS. |
| `PERMANENT_SESSION_LIFETIME` | 30 minutes | An idle session expires. |
| `SECRET_KEY` | random, per install | Cookies are signed, so users cannot edit their own session. |

The key comes from the `SECRET_KEY` environment variable, or from a randomly
generated `.secret_key` file with `0600` permissions. It is never hard-coded.

### 5. Protected routes

```python
@app.get("/dashboard")
@login_required
def dashboard():
    ...
```

`login_required` redirects visitors without a session to the login page. The
dashboard also re-checks that the user still exists.

### 6. Server-side validation

`validate_signup()` checks, on the server (the browser's checks are only a
convenience):

- name required, at most 80 characters;
- email required, at most 254 characters, matches an email pattern;
- password required, **at least 8 characters**, at most 128;
- both password fields match.

Email addresses are trimmed and lowercased, and `UNIQUE` on the `email` column
stops duplicate accounts.

### 7. Login errors do not leak which emails exist

Wrong password and unknown email both return the same message
("Invalid email or password"). When the email is unknown, the app still checks a
dummy hash, so both cases take a similar amount of time.

### 8. A new session on login (anti session-fixation)

```python
session.clear()
session["user_id"] = user["id"]
```

Clearing the session first means an attacker cannot plant a session ID and then
take over the logged-in session.

### 9. CSRF tokens on every form (extra)

Each form includes a random token stored in the session. A POST without a
matching token is rejected with a 400 page. This stops other websites from
submitting forms as the logged-in user.

### 10. Security headers (extra)

`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: same-origin`, and a strict
`Content-Security-Policy: default-src 'self'` are added to every response.

---

## Manual demo checklist

Start the app and walk through these in a browser. The "expected" column is what
you should see.

| # | Action | Expected result |
| --- | --- | --- |
| 1 | Open <http://127.0.0.1:5000> | Redirected to **/login**. |
| 2 | Go to **Sign up**, submit an empty form | "Name is required", "Email is required", "Password is required". |
| 3 | Enter email `hello` | "Please enter a valid email address…". |
| 4 | Enter password `short` | "Password must be at least 8 characters long". |
| 5 | Enter two different passwords | "The two passwords do not match". |
| 6 | Fill everything correctly and submit | Green "Account created successfully. Please log in." |
| 7 | Sign up again with the same email | "An account with that email already exists." |
| 8 | Log in with the wrong password | "Invalid email or password." |
| 9 | Log in with the correct password | Green "Welcome back, …" and the dashboard. |
| 10 | While logged out, open `/dashboard` directly | Redirected to login with "Please log in to view that page." |
| 11 | Log in, then click **Log out** | "You have been logged out." and the login page. |
| 12 | After logging out, press the browser Back button / open `/dashboard` | You cannot see the dashboard; you are sent to login. |
| 13 | Sign up with the name `<script>alert('xss')</script>`, then log in | The dashboard shows the text literally; no alert box appears. |
| 14 | Log in with email `' OR 1=1 --` | "Invalid email or password." (SQL injection does not work.) |
| 15 | Open browser DevTools → Application → Cookies | The `session` cookie is **HttpOnly**, **SameSite=Lax**, and does not contain your name, email, or password. |
| 16 | Inspect the database: `sqlite3 app.db "SELECT email, password_hash FROM users;"` | `password_hash` starts with `scrypt:` — no readable passwords. |
| 17 | Remove the hidden `_csrf_token` field in DevTools and submit | "Bad request" page (the form is rejected). |

Reset everything by deleting `app.db` (all accounts) or `.secret_key` (logs
everyone out).

---

## Automated tests (optional)

```bash
python -m unittest discover -s tests -v
```

15 checks cover validation, duplicate emails, hashing, login, route protection,
logout, XSS escaping, SQL injection, and CSRF. All should pass.

---

## What is intentionally missing

This app is **not production-ready**. A real deployment would also need:

- **HTTPS** everywhere (then set `HTTPS=1` so the session cookie is `Secure`).
- A production WSGI server (Gunicorn/Waitress) behind a reverse proxy instead of
  Flask's built-in development server.
- **Rate limiting / account lockout** to slow down password guessing.
- Email verification and a password-reset flow.
- Stronger password policy (length is the only rule here) and a breached-password
  check.
- Logging, monitoring, backups, and a way to delete accounts (privacy).
- Protection against username enumeration through sign-up errors (this app does
  tell you when an email is already registered).
- CSRF tokens rotated per request, and a Content-Security-Policy tuned per page.
- For larger data or many users, a server database such as PostgreSQL instead of
  a single SQLite file.

Use this project to learn the basics, then treat the list above as your next
steps.
