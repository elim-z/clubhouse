"""Clubhouse, an event and project portal for a student-run computing club."""
import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
from getpass import getpass
from hashlib import pbkdf2_hmac, sha256
from hmac import compare_digest
from html import escape
from http.cookies import SimpleCookie, CookieError
from pathlib import Path
from secrets import token_hex
import os
import re
import sqlite3
import sys
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server

SCHEMA = """
CREATE TABLE IF NOT EXISTS members(
    id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
    password TEXT NOT NULL, officer INTEGER NOT NULL CHECK(officer IN (0, 1))
);
CREATE TABLE IF NOT EXISTS sessions(
    digest TEXT PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    expires TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY, title TEXT NOT NULL, starts TEXT NOT NULL,
    location TEXT NOT NULL, capacity INTEGER NOT NULL CHECK(capacity BETWEEN 1 AND 500)
);
CREATE TABLE IF NOT EXISTS rsvps(
    event_id INTEGER REFERENCES events(id) ON DELETE CASCADE,
    member_id INTEGER REFERENCES members(id) ON DELETE CASCADE,
    PRIMARY KEY(event_id, member_id)
);
CREATE TABLE IF NOT EXISTS projects(
    id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id),
    title TEXT NOT NULL, description TEXT NOT NULL, published INTEGER NOT NULL DEFAULT 0
);
"""
STYLE = Path(__file__).with_name("style.css").read_text(encoding="utf-8")
SESSION_COOKIE = "clubhouse_session"
LOGIN_COOKIE = "clubhouse_login"
TOKEN = re.compile(r"[a-f0-9]{64}\Z")
DUMMY_SALT = "00" * 16
DUMMY_DIGEST = "00" * 32


def connect(path):
    db = sqlite3.connect(path, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def init(path):
    with closing(connect(path)) as db:
        db.executescript(SCHEMA)


def now():
    return datetime.now(timezone.utc)


def digest(value):
    return sha256(value.encode()).hexdigest()


def password_digest(password, salt):
    return pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 600000).hex()


def add_member(db, email, name, password, officer=False):
    email = email.strip().lower()
    name = name.strip()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
        raise ValueError("Enter a valid email address.")
    if not 1 <= len(name) <= 80 or not 12 <= len(password) <= 256:
        raise ValueError("Enter a name and a password between 12 and 256 characters.")
    salt = token_hex(16)
    with db:
        return db.execute("INSERT INTO members(email,name,password,officer) VALUES(?,?,?,?)",
                          (email, name, salt + "$" + password_digest(password, salt), int(officer))).lastrowid


def get_session(db, secret):
    if not TOKEN.fullmatch(secret):
        return None
    return db.execute("""
        SELECT members.* FROM sessions JOIN members ON members.id = sessions.member_id
        WHERE digest=? AND expires>?
    """, (digest(secret), now().isoformat())).fetchone()


def cookie(name, value, max_age, secure):
    options = "; Secure" if secure else ""
    return ("Set-Cookie", f"{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{options}")


def hidden(token):
    return f'<input type="hidden" name="csrf" value="{escape(token)}">'


def layout(title, body, user=None, token="", demo=False):
    sign_in = '<a href="/login">Sign in</a>'
    if user:
        officer_link = '<a href="/officer">Officer panel</a>' if user["officer"] else ""
        sign_in = f'{officer_link}<form method="post" action="/logout">{hidden(token)}<button class="plain">Sign out</button></form>'
    if demo:
        sign_in = "<span>Read-only demo</span>"
    navigation = '<a href="/" class="brand">Clubhouse</a>' if not demo else '<span class="brand">Clubhouse</span>'
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} | Clubhouse</title><style>{STYLE}</style></head><body>
<header class="top"><div class="wrap nav">{navigation}{sign_in}</div></header>
<main class="wrap">{body}</main>
<footer class="wrap">Student club portal</footer></body></html>"""


def respond(start, body, status="200 OK", extra=()):
    data = body.encode("utf-8")
    headers = [
        ("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(data))),
        ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "same-origin"),
        ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
         "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    ]
    start(status, headers + list(extra))
    return [data]


def redirect(start, location, extra=()):
    return respond(start, "", "303 See Other", [("Location", location), *extra])


def home(db, user=None, token="", demo=False):
    member_id = user["id"] if user else 0
    events = db.execute("""
        SELECT events.*, COUNT(rsvps.member_id) AS total,
        COALESCE(MAX(rsvps.member_id=?), 0) AS attending
        FROM events LEFT JOIN rsvps ON rsvps.event_id=events.id
        WHERE events.starts>=?
        GROUP BY events.id ORDER BY events.starts
    """, (member_id, "" if demo else now().isoformat())).fetchall()
    projects = db.execute("""
        SELECT projects.*, members.name FROM projects JOIN members ON members.id=projects.member_id
        WHERE published=1 ORDER BY projects.id DESC
    """).fetchall()
    event_cards = []
    for event in events:
        date = datetime.fromisoformat(event["starts"]).strftime("%b %d, %Y · %H:%M UTC")
        seats = event["capacity"] - event["total"]
        action = '<a href="/login">Sign in to RSVP</a>' if not demo else ""
        if user:
            label = "Cancel RSVP" if event["attending"] else "RSVP"
            disabled = ' disabled' if seats <= 0 and not event["attending"] else ""
            intent = "cancel" if event["attending"] else "join"
            action = (f'<form method="post" action="/rsvp/{event["id"]}">{hidden(token)}'
                      f'<button name="intent" value="{intent}"{disabled}>{label}</button></form>')
        event_cards.append(f"""<article><h3>{escape(event["title"])}</h3>
<p>{date}<br>{escape(event["location"])}</p><p class="seats">{seats} of {event["capacity"]} seats open</p>{action}</article>""")
    project_cards = [f"""<article><h3>{escape(p["title"])}</h3><p class="byline">{escape(p["name"])}</p>
<p>{escape(p["description"])}</p></article>""" for p in projects]
    proposal = ""
    if user:
        proposal = f"""<details><summary>Submit a project</summary><form method="post" action="/projects">
{hidden(token)}<label>Project name<input name="title" required maxlength="100"></label>
<label>Description<textarea name="description" required maxlength="600"></textarea></label>
<button>Send for review</button></form></details>"""
    greeting = f"Welcome, {escape(user['name'])}." if user else "Workshops, meetups, and projects from the club."
    if demo:
        greeting = "Sample workshops and projects from a fictional student club."
    return layout("Events and projects", f"""<div class="hero"><h1>Computing club</h1><p>{greeting}</p></div>
<section><h2>Upcoming events</h2><div class="grid">{''.join(event_cards) or '<p>No upcoming events.</p>'}</div></section>
<section><h2>Project showcase</h2>{proposal}<div class="grid">{''.join(project_cards) or '<p>No published projects yet.</p>'}</div></section>""", user, token, demo)


def login_page(user, token, failure=False):
    notice = '<p role="alert">Email or password was incorrect.</p>' if failure else ""
    return layout("Sign in", f"""<section class="narrow"><h1>Member sign-in</h1>{notice}
<form method="post" action="/login">{hidden(token)}
<label>Email<input name="email" type="email" required maxlength="254" autocomplete="username"></label>
<label>Password<input name="password" type="password" required maxlength="256" autocomplete="current-password"></label>
<button>Sign in</button></form></section>""", user, token)


def officers(db, user, token):
    queue = db.execute("""
        SELECT projects.*, members.name FROM projects JOIN members ON members.id=projects.member_id
        WHERE published=0 ORDER BY projects.id
    """).fetchall()
    pending = "".join(f"""<article><h3>{escape(p["title"])}</h3><p class="byline">{escape(p["name"])}</p>
<p>{escape(p["description"])}</p><form method="post" action="/publish/{p["id"]}">
{hidden(token)}<button>Publish project</button></form></article>""" for p in queue)
    form = f"""<form method="post" action="/events">{hidden(token)}
<label>Title<input name="title" required maxlength="100"></label>
<label>Starts in UTC<input name="starts" type="datetime-local" required></label>
<label>Location<input name="location" required maxlength="100"></label>
<label>Capacity<input name="capacity" type="number" min="1" max="500" required></label>
<button>Create event</button></form>"""
    return layout("Officer panel", f"""<div class="hero"><h1>Officer panel</h1></div>
<section class="narrow"><h2>Create an event</h2>{form}</section>
<section><h2>Projects awaiting review</h2><div class="grid">{pending or '<p>Nothing to review.</p>'}</div></section>""", user, token)


def parse_form(env):
    try:
        length = int(env.get("CONTENT_LENGTH") or "0")
        if not 0 < length <= 8192 or env.get("CONTENT_TYPE", "").split(";")[0] != "application/x-www-form-urlencoded":
            raise ValueError
        form = parse_qs(env["wsgi.input"].read(length).decode("utf-8"),
                        max_num_fields=12, keep_blank_values=True)
        if any(len(values) != 1 for values in form.values()):
            raise ValueError
        return {name: values[0] for name, values in form.items()}
    except (ValueError, UnicodeDecodeError):
        raise ValueError("Invalid form submission.")


def field(form, name, limit):
    value = form.get(name, "").strip()
    if not 1 <= len(value) <= limit:
        raise ValueError(f"Enter a valid {name}.")
    return value


def change_rsvp(db, event_id, member_id, intent):
    if intent not in ("join", "cancel"):
        raise ValueError("Choose an RSVP action.")
    with db:
        db.execute("BEGIN IMMEDIATE")
        event = db.execute("SELECT * FROM events WHERE id=? AND starts>=?",
                           (event_id, now().isoformat())).fetchone()
        if not event:
            raise ValueError("That event is no longer available.")
        if intent == "cancel":
            db.execute("DELETE FROM rsvps WHERE event_id=? AND member_id=?", (event_id, member_id))
            return
        if db.execute("SELECT 1 FROM rsvps WHERE event_id=? AND member_id=?", (event_id, member_id)).fetchone():
            return
        reserved = db.execute("SELECT COUNT(*) FROM rsvps WHERE event_id=?", (event_id,)).fetchone()[0]
        if reserved >= event["capacity"]:
            raise ValueError("That event is full.")
        db.execute("INSERT INTO rsvps VALUES (?,?)", (event_id, member_id))


def create_event(db, form):
    title, location = field(form, "title", 100), field(form, "location", 100)
    try:
        starts = datetime.strptime(form.get("starts", ""), "%Y-%m-%dT%H:%M").replace(tzinfo=timezone.utc)
        capacity = int(form.get("capacity", ""))
    except ValueError:
        raise ValueError("Enter a valid date, time, and capacity.")
    if starts <= now() or not 1 <= capacity <= 500:
        raise ValueError("Choose a future time and a capacity from 1 to 500.")
    with db:
        db.execute("INSERT INTO events(title,starts,location,capacity) VALUES(?,?,?,?)",
                   (title, starts.isoformat(), location, capacity))


def route(env, start, db, secure):
    jar = SimpleCookie()
    try:
        jar.load(env.get("HTTP_COOKIE", ""))
    except CookieError:
        jar = SimpleCookie()
    session = jar[SESSION_COOKIE].value if SESSION_COOKIE in jar else ""
    login_token = jar[LOGIN_COOKIE].value if LOGIN_COOKIE in jar else ""
    user = get_session(db, session)
    token = digest("form:" + session) if user else ""
    path = env["PATH_INFO"]
    method = env["REQUEST_METHOD"]

    def error(message, status="400 Bad Request"):
        page = f'<section class="narrow"><h1>{escape(status)}</h1><p>{escape(message)}</p><a href="/">Back to events</a></section>'
        return respond(start, layout("Clubhouse", page, user, token), status)

    if method == "GET":
        if path == "/":
            return respond(start, home(db, user, token))
        if path == "/login":
            if user:
                return redirect(start, "/")
            login_token = token_hex(32)
            return respond(start, login_page(None, digest("login:" + login_token)),
                           extra=[cookie(LOGIN_COOKIE, login_token, 600, secure)])
        if path == "/officer":
            if not user:
                return redirect(start, "/login")
            if user["officer"]:
                return respond(start, officers(db, user, token))
            return error("Officer access is required.", "403 Forbidden")
        return error("That page does not exist.", "404 Not Found")
    if method != "POST":
        return respond(start, "", "405 Method Not Allowed", [("Allow", "GET, POST")])

    try:
        form = parse_form(env)
        csrf = form.get("csrf", "")
        if path == "/login":
            if not TOKEN.fullmatch(login_token) or not TOKEN.fullmatch(csrf) or not compare_digest(csrf, digest("login:" + login_token)):
                return error("Reload the sign-in page and try again.", "403 Forbidden")
            email = form.get("email", "").strip().lower()
            secret = form.get("password", "")
            account = db.execute("SELECT * FROM members WHERE email=?", (email,)).fetchone()
            salt, expected = account["password"].split("$") if account else (DUMMY_SALT, DUMMY_DIGEST)
            valid = compare_digest(password_digest(secret[:256], salt), expected)
            if not account or len(secret) > 256 or not valid:
                return respond(start, login_page(None, csrf, True), "401 Unauthorized")
            session = token_hex(32)
            with db:
                db.execute("DELETE FROM sessions WHERE expires<=?", (now().isoformat(),))
                db.execute("INSERT INTO sessions VALUES (?,?,?)",
                           (digest(session), account["id"], (now() + timedelta(hours=12)).isoformat()))
            return redirect(start, "/", [cookie(SESSION_COOKIE, session, 43200, secure),
                                         cookie(LOGIN_COOKIE, "", 0, secure)])
        if not user:
            return redirect(start, "/login")
        if not TOKEN.fullmatch(csrf) or not compare_digest(csrf, token):
            return error("Reload the form and try again.", "403 Forbidden")
        if path == "/logout":
            with db:
                db.execute("DELETE FROM sessions WHERE digest=?", (digest(session),))
            return redirect(start, "/", [cookie(SESSION_COOKIE, "", 0, secure)])
        rsvp = re.fullmatch(r"/rsvp/([0-9]{1,9})", path)
        publish = re.fullmatch(r"/publish/([0-9]{1,9})", path)
        if rsvp:
            change_rsvp(db, int(rsvp[1]), user["id"], form.get("intent"))
            return redirect(start, "/")
        if path == "/projects":
            with db:
                db.execute("INSERT INTO projects(member_id,title,description) VALUES(?,?,?)",
                           (user["id"], field(form, "title", 100), field(form, "description", 600)))
            return redirect(start, "/")
        if path == "/events" or publish:
            if not user["officer"]:
                return error("Officer access is required.", "403 Forbidden")
            if publish:
                with db:
                    db.execute("UPDATE projects SET published=1 WHERE id=?", (int(publish[1]),))
            else:
                create_event(db, form)
            return redirect(start, "/officer")
        return error("That page does not exist.", "404 Not Found")
    except ValueError as exc:
        return error(str(exc))
    except sqlite3.OperationalError as exc:
        if "locked" not in str(exc):
            raise
        return error("The club database is busy. Please try again.", "503 Service Unavailable")


def make_app(path, secure=False):
    init(path)
    def app(env, start):
        with closing(connect(path)) as db:
            return route(env, start, db, secure)
    return app


def write_demo(path):
    with closing(connect(":memory:")) as db:
        db.executescript(SCHEMA)
        with db:
            member = db.execute("INSERT INTO members(email,name,password,officer) VALUES(?,?,?,?)",
                                ("sample@example.test", "Sample team", "", 0)).lastrowid
            db.executemany("INSERT INTO events(title,starts,location,capacity) VALUES(?,?,?,?)", [
                ("Git for group projects", "2027-01-19T23:00:00+00:00", "Computing lab", 20),
                ("Algorithm practice night", "2027-02-03T01:00:00+00:00", "Online meeting", 16),
                ("Student project showcase", "2027-02-14T00:00:00+00:00", "Student center", 36),
            ])
            db.execute("INSERT INTO rsvps VALUES (?,?)", (1, member))
            db.executemany("INSERT INTO projects(member_id,title,description,published) VALUES(?,?,?,1)", [
                (member, "Campus transit visualizer", "A small dashboard that charts fictional shuttle arrivals."),
                (member, "Sorting playground", "Step through sorting algorithms with a visual array."),
            ])
        path.write_text(home(db, demo=True), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=os.environ.get("CLUBHOUSE_DB", "clubhouse.sqlite3"))
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--port", type=int, default=8000)
    member = commands.add_parser("add-member")
    member.add_argument("email")
    member.add_argument("name")
    member.add_argument("--officer", action="store_true")
    demo = commands.add_parser("demo")
    demo.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "demo":
            write_demo(args.output)
        elif args.command == "add-member":
            init(args.db)
            with closing(connect(args.db)) as db:
                password = getpass("Password (12 or more characters): ")
                if password != getpass("Confirm password: "):
                    raise ValueError("Passwords did not match.")
                try:
                    add_member(db, args.email, args.name, password, args.officer)
                except sqlite3.IntegrityError:
                    raise ValueError("That email already exists.")
            print("Member added.")
        else:
            app = make_app(args.db)
            print(f"Clubhouse is open at http://127.0.0.1:{args.port}")
            with make_server("127.0.0.1", args.port, app) as server:
                server.serve_forever()
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
