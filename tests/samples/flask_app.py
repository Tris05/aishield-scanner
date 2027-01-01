"""Planted flaws. A line that ends in "expect: CWE-n" must be reported; a function named safe_* must not be."""
import hashlib
import os
import pickle
import sqlite3
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import httpx
import requests
from flask import Flask, abort, redirect, request, send_file, send_from_directory, url_for
from werkzeug.utils import secure_filename

app = Flask(__name__)
db = sqlite3.connect("app.db")
FOLDER = Path("/srv/files")
ALLOWED_HOSTS = {"api.example.com"}


@app.route("/user")
def user():
    name = request.args.get("name")
    return str(db.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall())  # expect: CWE-89


@app.route("/ping")
def ping():
    return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)  # expect: CWE-78


@app.route("/download")
def download():
    name = request.args["name"]
    return send_file(os.path.join("/srv/files", name))  # expect: CWE-22


@app.route("/read")
def read():
    with open("/srv/files/" + request.args["name"]) as handle:  # expect: CWE-22
        return handle.read()


@app.route("/read2")
def read_path():
    target = FOLDER / request.args["name"]
    return target.read_text()  # expect: CWE-22


@app.route("/fetch")
def fetch():
    return requests.get(request.args["url"], timeout=5).text  # expect: CWE-918


@app.route("/fetch2")
def fetch_httpx():
    address = request.json["url"]
    return httpx.get(address).text  # expect: CWE-918


@app.route("/go")
def go():
    return redirect(request.args.get("next"))  # expect: CWE-601


@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))  # expect: CWE-502


@app.route("/hash")
def weak_hash():
    return hashlib.md5(request.args["password"].encode()).hexdigest()  # expect: CWE-327


@app.route("/hello")
def hello():
    return "<h1>Hello " + request.args["name"] + "</h1>"  # expect: CWE-79


@app.route("/safe/user")
def safe_user():
    return str(db.execute("SELECT * FROM users WHERE name = ?", (request.args["name"],)).fetchall())


@app.route("/safe/ping")
def safe_ping():
    return {"ok": subprocess.run(["uptime"], check=False, timeout=5).returncode == 0}


@app.route("/safe/download")
def safe_download():
    return send_from_directory("/srv/files", request.args["name"])


@app.route("/safe/read")
def safe_read():
    with open(os.path.join("/srv/files", secure_filename(request.args["name"])), encoding="utf-8") as handle:
        return {"text": handle.read()}


@app.route("/safe/item")
def safe_item():
    number = int(request.args["id"])
    return requests.get(f"https://api.example.com/items/{number}", timeout=5).json()


@app.route("/safe/fetch")
def safe_fetch():
    address = request.args["url"]
    if urlparse(address).hostname not in ALLOWED_HOSTS:
        abort(400)
    return {"configured": bool(requests.get("https://api.example.com/health", timeout=5).ok)}


@app.route("/safe/go")
def safe_go():
    return redirect(url_for("user", name=request.args["name"]))
