"""Shared stdlib-only HTTP helper for localhost (127.0.0.1) SecureShop attack verification."""

import http.cookiejar
import os
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = os.environ.get("SECURESHOP_URL", "http://127.0.0.1:5000").rstrip("/")
assert BASE_URL.startswith("http://127.0.0.1:"), "Attack scripts may target ONLY 127.0.0.1"

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(REPO_ROOT, "instance", "secureshop.db")
SERVER_LOG_PATH = os.environ.get("SECURESHOP_LOG", "")


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Capture 302 redirects explicitly instead of auto-following."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class LocalClient:
    """Minimal cookie-aware HTTP client built strictly on Python stdlib urllib."""

    def __init__(self, follow_redirects: bool = True):
        self.jar = http.cookiejar.CookieJar()
        handlers = [urllib.request.HTTPCookieProcessor(self.jar)]
        if not follow_redirects:
            handlers.append(NoRedirectHandler())
        self.opener = urllib.request.build_opener(*handlers)

    def request(self, method: str, path: str, data: dict | None = None, headers: dict | None = None):
        """Send an HTTP request to 127.0.0.1 and return (status, headers_dict, body_text)."""
        url = f"{BASE_URL}{path}"
        encoded = urllib.parse.urlencode(data).encode("utf-8") if data is not None else None
        req = urllib.request.Request(url, data=encoded, method=method)
        for key, val in (headers or {}).items():
            req.add_header(key, val)
        try:
            with self.opener.open(req, timeout=10) as resp:
                return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers.items()), err.read().decode("utf-8", errors="replace")

    def get(self, path: str, headers: dict | None = None):
        return self.request("GET", path, headers=headers)

    def post(self, path: str, data: dict | None = None, headers: dict | None = None):
        return self.request("POST", path, data=data or {}, headers=headers)

    def get_cookie(self, name: str) -> str | None:
        for cookie in self.jar:
            if cookie.name == name:
                return cookie.value
        return None


def extract_csrf(html: str) -> str:
    """Extract hidden csrf_token value from an HTML page."""
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    if not match:
        raise RuntimeError("No csrf_token found in HTML response")
    return match.group(1)


def extract_checkout_token(html: str) -> str:
    """Extract hidden checkout_token value from /checkout HTML."""
    match = re.search(r'name="checkout_token"\s+value="([^"]+)"', html)
    if not match:
        raise RuntimeError("No checkout_token found in HTML response")
    return match.group(1)


def read_latest_otp_for(email: str, min_offset: int = 0) -> str:
    """Read the newest 6-digit OTP written to the server log after min_offset."""
    if not SERVER_LOG_PATH or not os.path.exists(SERVER_LOG_PATH):
        raise RuntimeError("Set SECURESHOP_LOG env var to the running server log path")
    for _ in range(30):
        with open(SERVER_LOG_PATH, "rb") as fh:
            fh.seek(min_offset)
            text = fh.read().decode("utf-8", errors="replace")
        blocks = text.split("--- SIMULATED EMAIL ---")
        for block in reversed(blocks):
            if f"To: {email}" in block:
                match = re.search(r"\b(\d{6})\b", block)
                if match:
                    return match.group(1)
        time.sleep(0.1)
    raise RuntimeError(f"Could not find fresh OTP for {email} in server log")


def sign_in(client: LocalClient, email: str, password: str) -> tuple[int, str]:
    """Perform real 2-step login + 2FA against the running local server."""
    _s1, _h1, html = client.get("/login")
    csrf1 = extract_csrf(html)
    offset = os.path.getsize(SERVER_LOG_PATH) if SERVER_LOG_PATH and os.path.exists(SERVER_LOG_PATH) else 0
    client.post("/login", {"csrf_token": csrf1, "email": email, "password": password})
    otp = read_latest_otp_for(email, min_offset=offset)
    _s2, _h2, html2 = client.get("/2fa")
    csrf2 = extract_csrf(html2)
    status3, _h3, body3 = client.post("/2fa", {"csrf_token": csrf2, "otp_code": otp})
    if status3 != 200:
        raise RuntimeError(f"2FA sign-in failed for {email}: status={status3}")
    return status3, body3


def query_db(sql: str, params: tuple = ()):
    """Read-only inspection query against the local SecureShop SQLite database."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()
