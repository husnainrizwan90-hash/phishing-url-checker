# Phishing URL Risk Checker

A Python tool that scores how suspicious a URL looks (0-100) and explains why.
It only reads the URL text and never opens the link. It uses only Python's standard library.

## How to run
python phishing_detector.py https://example.com
python phishing_detector.py "http://192.0.2.1/login-verify-account"
python phishing_detector.py --web   (then open http://127.0.0.1:8000)

## What it checks
HTTP instead of HTTPS, IP address hosts, "@" tricks, punycode domains,
URL shorteners, very long or hyphen-heavy domains, and words like login or verify.

## Screenshot
![Result](screenshot.png)

Note: This is a heuristic demo, not a guarantee of safety.
