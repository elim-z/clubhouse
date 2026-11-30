"""Gunicorn entry point."""
import os
from clubhouse import make_app

app = make_app(os.environ.get("CLUBHOUSE_DB", "clubhouse.sqlite3"),
               secure=os.environ.get("CLUBHOUSE_SECURE", "1") != "0")
