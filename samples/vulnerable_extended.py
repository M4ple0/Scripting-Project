"""Deliberately insecure extended demo app covering web, auth/JWT, XXE, NoSQL, ReDoS, and system rules."""
import hashlib
import importlib
import logging
import re
import tarfile
import xml.etree.ElementTree as ET

import jwt
import requests
from flask import Flask, make_response, redirect, request

app = Flask(__name__)
app.secret_key = "super-weak-flask-session-secret"
logger = logging.getLogger(__name__)

JWT_SECRET = "hardcoded-jwt-signing-secret"
STATIC_IV = b"0123456789abcdef"


@app.route("/login")
def login():
    token = request.headers.get("X-Token", "")
    # JWT signature bypass & 'none' algorithm
    claims = jwt.decode(token, options={"verify_signature": False}, algorithms=["none"])
    password = request.args.get("password", "")
    logger.info("Login attempt with password=%s", password)
    # Fast unsalted hash on password & low PBKDF2 iterations
    digest = hashlib.sha256(password.encode()).hexdigest()
    derived = hashlib.pbkdf2_hmac("sha256", password.encode(), b"static_salt_1234", 1000)
    resp = make_response(str(claims) + digest + str(len(derived)))
    resp.set_cookie("sid", "abc", httponly=False, secure=False)
    return resp


@app.route("/go")
def open_redirect():
    target = request.args.get("next", "/")
    return redirect(target)


@app.route("/proxy")
def ssrf():
    url = request.args.get("url", "http://169.254.169.254/latest/meta-data/")
    return requests.get(url).text


@app.route("/xml", methods=["POST"])
def parse_xml():
    body = request.data
    root = ET.fromstring(body)
    return root.tag


@app.route("/search")
def regex_search():
    pattern = request.args.get("q", "(a+)+$")
    return str(bool(re.search(pattern, "aaaaab")))


@app.route("/plugin")
def load_plugin():
    mod_name = request.args.get("mod", "math")
    mod = importlib.import_module(mod_name)
    return str(mod)


@app.route("/extract")
def extract_archive():
    with tarfile.open("upload.tar") as tar:
        tar.extractall("/tmp/out")
    return "extracted"
