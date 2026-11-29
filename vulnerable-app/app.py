import json
import operator
import re
import socket
import sqlite3
from contextlib import closing
from html import escape
from pathlib import Path

from flask import Flask, Response, request

app = Flask(__name__)
app.config["DEBUG"] = False

DB_PATH = Path(__file__).with_name("app.db")
PUBLIC_DOCS = {
    "help": "Use /search?q=... or /calc?expr=2*3.",
    "about": "AppSec training application.",
}
OPERATIONS = {
    "+": operator.add, "-": operator.sub,
    "*": operator.mul, "/": operator.truediv,
}
EXPRESSION = re.compile(r"\s*(-?[0-9]{1,9})\s*([+*/-])\s*(-?[0-9]{1,9})\s*")


@app.route("/")
def index():
    return "AppSec training application"


@app.route("/user")
def get_user():
    name = request.args.get("name", "")
    try:
        with closing(sqlite3.connect(DB_PATH.as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute(
                "SELECT id, name, email FROM users WHERE name = ?", (name,)
            ).fetchall()
    except sqlite3.OperationalError:
        return {"error": "User database unavailable"}, 503
    return {"result": rows}


@app.route("/search")
def search():
    return f"<h1>Results for: {escape(request.args.get('q', ''))}</h1>"


@app.route("/ping")
def ping():
    # This is a TCP check of this application, not a general-purpose ICMP service.
    if request.args.get("host", "127.0.0.1") not in {"127.0.0.1", "localhost"}:
        return {"error": "Only the local service can be checked"}, 400
    try:
        with socket.create_connection(("127.0.0.1", 8080), timeout=1):
            return {"service": "local", "tcp": "reachable"}
    except OSError:
        return {"service": "local", "tcp": "unavailable"}, 503


@app.route("/read")
def read_file():
    key = request.args.get("path", "help")
    if key not in PUBLIC_DOCS:
        return {"error": "Unknown document"}, 404
    return Response(PUBLIC_DOCS[key], mimetype="text/plain")


@app.route("/load")
def load():
    raw = request.args.get("data", "")
    if len(raw) > 512:
        return {"error": "Document too large"}, 413
    try:
        obj = json.loads(raw)
    except (ValueError, RecursionError):
        return {"error": "Invalid JSON"}, 400
    if not isinstance(obj, dict) or set(obj) != {"name"}:
        return {"error": "Expected a JSON object with a name"}, 400
    if not isinstance(obj["name"], str) or not 1 <= len(obj["name"]) <= 80:
        return {"error": "Name must be a string of 1 to 80 characters"}, 400
    return {"loaded": obj}


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    match = EXPRESSION.fullmatch(expr) if len(expr) <= 64 else None
    if match is None:
        return {"error": "Expected two integers and one of + - * /"}, 400
    left, operation, right = match.groups()
    a, b = int(left), int(right)
    if operation == "/" and b == 0:
        return {"error": "Division by zero"}, 400
    return str(OPERATIONS[operation](a, b))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
