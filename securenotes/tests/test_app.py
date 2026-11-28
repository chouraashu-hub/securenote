"""Automated checks for the main flows.

Run with:  python -m unittest discover -s tests -v
(These are optional - the README also has a manual demo checklist.)
"""

import os
import re
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402

GOOD = {
    "name": "Ada Lovelace",
    "email": "ada@example.com",
    "password": "correct horse battery",
    "confirm_password": "correct horse battery",
}


class SecureNotesTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        app_module.DATABASE = os.path.join(self.tmpdir.name, "test.db")
        app_module.init_db()
        app_module.app.config.update(TESTING=True, SECRET_KEY="test-key")
        self.client = app_module.app.test_client()

    def tearDown(self):
        self.tmpdir.cleanup()

    # -- helpers ---------------------------------------------------------

    def csrf_token(self, path):
        html = self.client.get(path).get_data(as_text=True)
        match = re.search(r'name="_csrf_token" value="([^"]+)"', html)
        self.assertIsNotNone(match, f"no CSRF token found on {path}")
        return match.group(1)

    def post(self, path, data, token_from=None):
        payload = dict(data)
        payload["_csrf_token"] = self.csrf_token(token_from or path)
        return self.client.post(path, data=payload)

    def sign_up(self, **overrides):
        data = dict(GOOD)
        data.update(overrides)
        return self.post("/signup", data)

    def log_in(self, email=GOOD["email"], password=GOOD["password"]):
        return self.post("/login", {"email": email, "password": password})

    # -- sign-up ---------------------------------------------------------

    def test_signup_page_loads(self):
        response = self.client.get("/signup")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Create your account", response.data)

    def test_signup_requires_all_fields(self):
        response = self.post("/signup", {})
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Name is required.", response.data)
        self.assertIn(b"Email is required.", response.data)
        self.assertIn(b"Password is required.", response.data)

    def test_signup_rejects_invalid_email(self):
        response = self.sign_up(email="not-an-email")
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"valid email address", response.data)

    def test_signup_rejects_short_password(self):
        response = self.sign_up(password="short", confirm_password="short")
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"at least 8 characters", response.data)

    def test_signup_rejects_password_mismatch(self):
        response = self.sign_up(confirm_password="something else")
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"do not match", response.data)

    def test_signup_stores_a_hash_not_the_password(self):
        self.sign_up()
        with sqlite3.connect(app_module.DATABASE) as db:
            stored = db.execute("SELECT password_hash FROM users").fetchone()[0]
        self.assertNotEqual(stored, GOOD["password"])
        self.assertNotIn(GOOD["password"], stored)
        self.assertTrue(stored.startswith(("scrypt:", "pbkdf2:")))

    def test_signup_rejects_duplicate_email(self):
        self.sign_up()
        response = self.sign_up()
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"already exists", response.data)

    # -- login -----------------------------------------------------------

    def test_login_rejects_wrong_password(self):
        self.sign_up()
        response = self.log_in(password="wrong password")
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Invalid email or password", response.data)

    def test_login_rejects_unknown_email(self):
        response = self.log_in(email="nobody@example.com")
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Invalid email or password", response.data)

    def test_login_sql_injection_attempt_fails(self):
        self.sign_up()
        response = self.log_in(email="' OR 1=1 --", password="anything")
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Invalid email or password", response.data)

    def test_login_then_dashboard(self):
        self.sign_up()
        response = self.log_in()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/dashboard")

        dashboard = self.client.get("/dashboard")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"Ada Lovelace", dashboard.data)
        self.assertIn(b"ada@example.com", dashboard.data)

    # -- route protection and logout -------------------------------------

    def test_dashboard_requires_login(self):
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_logout_ends_the_session(self):
        self.sign_up()
        self.log_in()
        token = self.csrf_token("/dashboard")
        self.client.post("/logout", data={"_csrf_token": token})
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    # -- XSS and CSRF ----------------------------------------------------

    def test_user_content_is_escaped(self):
        payload = "<script>alert('xss')</script>"
        self.sign_up(name=payload)
        self.log_in()
        html = self.client.get("/dashboard").get_data(as_text=True)
        self.assertNotIn("<script>alert('xss')</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_post_without_csrf_token_is_rejected(self):
        response = self.client.post("/login", data={"email": "a@b.com", "password": "x"})
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
