from contextlib import closing
from datetime import timedelta
from io import BytesIO
from http.cookies import SimpleCookie
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode
import re
import unittest

from clubhouse import LOGIN_COOKIE, SESSION_COOKIE, add_member, connect, make_app, now, write_demo


class Client:
    def __init__(self, app):
        self.app = app
        self.cookies = SimpleCookie()

    def request(self, path, data=None):
        body = urlencode(data or {}).encode()
        env = {"REQUEST_METHOD": "GET" if data is None else "POST", "PATH_INFO": path,
               "CONTENT_TYPE": "application/x-www-form-urlencoded", "CONTENT_LENGTH": str(len(body)),
               "HTTP_COOKIE": "; ".join(x.OutputString().split(";")[0] for x in self.cookies.values()),
               "wsgi.input": BytesIO(body)}
        response = []
        html = b"".join(self.app(env, lambda status, headers: response.extend([status, headers]))).decode()
        for name, value in response[1]:
            if name == "Set-Cookie":
                self.cookies.load(value)
        return response[0], html

    def token(self, html):
        return re.search(r'name="csrf" value="([a-f0-9]+)"', html).group(1)

    def login(self, email, password):
        _, html = self.request("/login")
        return self.request("/login", {"csrf": self.token(html), "email": email, "password": password})

    def post(self, path, **data):
        _, html = self.request("/")
        return self.request(path, {"csrf": self.token(html), **data})


class ClubhouseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "test.sqlite3"
        self.app = make_app(self.path, secure=True)
        self.password = "sample test password"
        with closing(connect(self.path)) as db:
            self.member, self.second, self.officer = [
                add_member(db, name + "@example.test", name, self.password, role)
                for name, role in [("member", False), ("second", False), ("officer", True)]
            ]
        self.client = Client(self.app)

    def test_wrong_password_then_success_and_logout(self):
        self.assertEqual(self.client.login("member@example.test", "wrong")[0], "401 Unauthorized")
        self.assertEqual(self.client.login("member@example.test", self.password)[0], "303 See Other")
        self.assertTrue(self.client.cookies[SESSION_COOKIE]["secure"])
        self.assertEqual(self.client.cookies[LOGIN_COOKIE]["max-age"], "0")
        self.assertIn("Welcome, member", self.client.request("/")[1])
        self.client.post("/logout")
        self.assertNotIn("Welcome, member", self.client.request("/")[1])

    def test_login_and_write_require_csrf(self):
        self.assertEqual(self.client.request("/login", {"email": "member@example.test"})[0], "403 Forbidden")
        self.client.login("member@example.test", self.password)
        self.assertEqual(self.client.request("/projects", {"csrf": "bad", "title": "Test"})[0], "403 Forbidden")

    def test_capacity_cancellation_and_permissions(self):
        officer = Client(self.app)
        officer.login("officer@example.test", self.password)
        start = (now() + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M")
        self.assertEqual(officer.post("/events", title="Git lab", location="Lab", starts=start, capacity=1)[0],
                         "303 See Other")
        self.client.login("member@example.test", self.password)
        self.assertEqual(self.client.request("/officer")[0], "403 Forbidden")
        self.assertEqual(self.client.post("/events", title="Blocked")[0], "403 Forbidden")
        self.assertEqual(self.client.post("/rsvp/1", intent="join")[0], "303 See Other")
        self.assertEqual(self.client.post("/rsvp/1", intent="join")[0], "303 See Other")
        second = Client(self.app)
        second.login("second@example.test", self.password)
        self.assertIn("full", second.post("/rsvp/1", intent="join")[1])
        self.assertEqual(self.client.post("/rsvp/1", intent="cancel")[0], "303 See Other")
        self.assertEqual(second.post("/rsvp/1", intent="join")[0], "303 See Other")

    def test_project_is_visible_only_after_officer_approval(self):
        self.client.login("member@example.test", self.password)
        self.client.post("/projects", title="Test <script>", description="A sample app")
        self.assertNotIn("Test &lt;script&gt;", self.client.request("/")[1])
        self.assertEqual(self.client.post("/publish/1")[0], "403 Forbidden")
        officer = Client(self.app)
        officer.login("officer@example.test", self.password)
        self.assertIn("Test &lt;script&gt;", officer.request("/officer")[1])
        self.assertEqual(officer.post("/publish/1")[0], "303 See Other")
        html = Client(self.app).request("/")[1]
        self.assertIn("Test &lt;script&gt;", html)
        self.assertNotIn("Test <script>", html)

    def test_public_demo_is_read_only(self):
        path = Path(self.tmp.name) / "index.html"
        write_demo(path)
        html = path.read_text()
        self.assertIn("Read-only demo", html)
        self.assertNotIn("<form", html)
        self.assertNotIn("example.test", html)


if __name__ == "__main__":
    unittest.main()
