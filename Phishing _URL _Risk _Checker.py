"""Phishing URL Risk Checker — single-file, beginner-friendly project.

Uses only Python's standard library. It inspects URL text only and never opens
the URL. Run from PowerShell:

    python phishing_detector.py https://example.com
    python phishing_detector.py http://192.0.2.1/login --json
    python phishing_detector.py --web

Then visit http://127.0.0.1:8000 for the optional local web page.
"""

import argparse
import html
import ipaddress
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit


SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "tiny.cc",
    "rb.gy", "ow.ly", "buff.ly", "rebrand.ly",
}

SUSPICIOUS_WORDS = {
    "account", "authenticate", "billing", "confirm", "free", "login",
    "password", "secure", "signin", "support", "update", "verify", "wallet",
}

RISKY_TLDS = {".zip", ".mov", ".country", ".click", ".top", ".gq", ".work"}


def _normalize_url(raw_url):
    """Validate a URL string and add HTTPS when its scheme is omitted."""
    url = raw_url.strip()
    if not url:
        raise ValueError("Please enter a URL.")
    if any(ord(char) < 32 for char in url):
        raise ValueError("The URL contains a control character.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    parts = urlsplit(url)
    if parts.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not parts.hostname:
        raise ValueError("The URL must contain a hostname.")
    try:
        parts.port  # Accessing this property detects malformed ports.
    except ValueError as error:
        raise ValueError("The URL contains an invalid port.") from error
    return url


def analyze_url(raw_url):
    """Return a transparent heuristic risk score from 0 to 100.

    The score is not a probability or a verdict. No network requests are made.
    """
    url = _normalize_url(raw_url)
    parts = urlsplit(url)
    hostname = (parts.hostname or "").lower().rstrip(".")
    decoded_url = unquote(url)
    reasons = []

    def add_signal(points, feature, detail):
        reasons.append({"points": points, "feature": feature, "detail": detail})

    if parts.scheme.lower() == "http":
        add_signal(10, "Unencrypted HTTP", "The connection does not use HTTPS.")
    if "@" in parts.netloc:
        add_signal(20, "At sign in URL authority",
                   "Text before @ can disguise the actual hostname.")
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        add_signal(25, "IP address hostname",
                   "The host is an IP address instead of a domain name.")
    except ValueError:
        pass
    if hostname.startswith("xn--") or ".xn--" in hostname:
        add_signal(20, "Punycode hostname",
                   "The domain uses an encoded internationalized label.")
    if len(hostname) > 45:
        add_signal(10, "Long hostname", "The hostname is unusually long.")
    if hostname.count("-") >= 3:
        add_signal(10, "Many hyphens", "The hostname contains three or more hyphens.")
    if len(hostname.split(".")) >= 5:
        add_signal(10, "Many subdomains",
                   "The hostname has four or more dot-separated labels.")
    if hostname in SHORTENER_DOMAINS:
        add_signal(20, "URL shortener", "Shortened links hide their final destination.")
    if any(word in decoded_url.lower() for word in SUSPICIOUS_WORDS):
        add_signal(10, "Sensitive-action wording",
                   "The URL includes words often used in credential or payment lures.")
    if len(url) > 120:
        add_signal(10, "Very long URL", "Long URLs can make the destination harder to inspect.")
    if url.count("%") >= 3:
        add_signal(10, "Repeated encoding",
                   "The URL contains several percent-encoded characters.")
    tld = "." + hostname.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        add_signal(10, "Uncommon high-risk TLD",
                   "This top-level domain is sometimes abused; this alone does not prove harm.")

    score = min(100, sum(reason["points"] for reason in reasons))
    level = "Low" if score <= 19 else "Moderate" if score <= 49 else "High"
    return {
        "input": raw_url,
        "normalized_url": url,
        "hostname": hostname,
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
        "notice": "Heuristic estimate only; not a probability or proof. The URL was not opened.",
    }


def print_result(result):
    """Print a readable analysis in the terminal."""
    print("\nRisk score: {}/100 ({})".format(result["risk_score"], result["risk_level"]))
    print("Host: {}".format(result["hostname"]))
    if result["reasons"]:
        print("Signals found:")
        for reason in result["reasons"]:
            print("  +{}: {} — {}".format(
                reason["points"], reason["feature"], reason["detail"]
            ))
    else:
        print("No configured warning signals were found.")
    print("\nNote: {}".format(result["notice"]))


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Phishing URL Risk Checker</title>
<style>
body {{ font: 16px system-ui; max-width: 760px; margin: 3rem auto; padding: 0 1rem; color: #172033; }}
input {{ width: min(95%, 38rem); padding: .8rem; font: inherit; }}
button {{ padding: .8rem 1rem; font: inherit; cursor: pointer; }}
section {{ margin-top: 1.5rem; padding: 1rem; background: #f2f5f9; border-radius: 12px; }}
small {{ color: #4a5568; }}
</style></head><body>
<h1>Phishing URL Risk Checker</h1>
<p>Inspect URL features without opening the link.</p>
<form method="post"><label for="url">URL</label><br>
<input id="url" name="url" placeholder="https://example.com" required value="{value}">
<button>Analyze</button></form>{result}
<p><small>Heuristic teaching demo only. A low score does not guarantee safety.</small></p>
</body></html>"""


class WebHandler(BaseHTTPRequestHandler):
    """Handler for the optional local-only web interface."""

    def respond(self, page, status=200):
        data = page.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.respond(PAGE.format(value="", result=""))

    def do_POST(self):
        length = min(int(self.headers.get("Content-Length", "0")), 10000)
        form = parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"))
        url = form.get("url", [""])[0]
        try:
            result = analyze_url(url)
            items = "".join(
                "<li>+{}: {} — {}</li>".format(
                    reason["points"], html.escape(reason["feature"]),
                    html.escape(reason["detail"]),
                ) for reason in result["reasons"]
            ) or "<li>No configured warning signals found.</li>"
            output = (
                "<section><h2>{}/100 — {} risk</h2><p>Host: {}</p>"
                "<ul>{}</ul><small>{}</small></section>"
            ).format(result["risk_score"], result["risk_level"],
                     html.escape(result["hostname"]), items,
                     html.escape(result["notice"]))
            self.respond(PAGE.format(value=html.escape(url, quote=True), result=output))
        except ValueError as error:
            output = "<section><strong>{}</strong></section>".format(html.escape(str(error)))
            self.respond(PAGE.format(value=html.escape(url, quote=True), result=output), 400)

    def log_message(self, message_format, *args):
        print("[local server] " + message_format % args)


def run_web_app():
    server = HTTPServer(("127.0.0.1", 8000), WebHandler)
    print("Open http://127.0.0.1:8000 in your browser. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


def main():
    parser = argparse.ArgumentParser(
        description="Explainable phishing URL risk checker (no network requests)."
    )
    parser.add_argument("url", nargs="?", help="URL to inspect")
    parser.add_argument("--json", action="store_true", help="Print result as JSON")
    parser.add_argument("--web", action="store_true", help="Start the local web page")
    args = parser.parse_args()

    if args.web:
        run_web_app()
        return

    url = args.url or input("Enter a URL to check: ").strip()
    try:
        result = analyze_url(url)
    except ValueError as error:
        parser.error(str(error))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_result(result)


if __name__ == "__main__":
    main()
