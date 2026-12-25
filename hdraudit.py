#!/usr/bin/env python3
"""
hdraudit - HTTP security header auditor.

Fetches a URL once and grades the response headers: transport security, CSP,
clickjacking, MIME sniffing, referrer and permission policy, cookie flags,
and information leaks. Produces a weighted score, a letter grade, and a list
of concrete fixes.

No third-party dependencies: Python 3.8+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request

UA = "hdraudit/1.0 (+authorised security testing)"

# (key, weight, label)
CHECKS = [
    ("hsts", 15, "Strict-Transport-Security"),
    ("csp", 20, "Content-Security-Policy"),
    ("frame", 10, "X-Frame-Options / CSP frame-ancestors"),
    ("nosniff", 10, "X-Content-Type-Options"),
    ("referrer", 8, "Referrer-Policy"),
    ("permissions", 8, "Permissions-Policy"),
    ("coop", 5, "Cross-Origin-Opener-Policy"),
    ("corp", 4, "Cross-Origin-Resource-Policy"),
    ("cookies", 10, "Cookie flags (Secure/HttpOnly/SameSite)"),
    ("leaks", 10, "No server/version disclosure"),
]


def fetch(url: str, timeout: float) -> tuple[str, dict[str, str], list[str], int, str]:
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            cookies = resp.headers.get_all("Set-Cookie") or []
            return resp.geturl(), headers, cookies, resp.status, ""
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        cookies = exc.headers.get_all("Set-Cookie") if exc.headers else []
        return url, headers, cookies or [], exc.code, f"HTTP {exc.code}"


def audit(url: str, timeout: float) -> dict:
    final_url, h, cookies, status, note = fetch(url, timeout)
    results: list[dict] = []

    def add(key: str, ok: bool, detail: str, fix: str) -> None:
        weight = next(w for k, w, _ in CHECKS if k == key)
        label = next(lbl for k, _, lbl in CHECKS if k == key)
        results.append({
            "check": label,
            "pass": ok,
            "points": weight if ok else 0,
            "max": weight,
            "detail": detail,
            "fix": "" if ok else fix,
        })

    hsts = h.get("strict-transport-security", "")
    max_age = 0
    if "max-age=" in hsts:
        try:
            max_age = int(hsts.split("max-age=")[1].split(";")[0].strip())
        except ValueError:
            max_age = 0
    add("hsts", final_url.startswith("https") and max_age >= 15552000,
        hsts or "header absent",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains")

    csp = h.get("content-security-policy", "")
    directives = {}
    for part in csp.split(";"):
        bits = part.strip().split()
        if bits:
            directives[bits[0].lower()] = [b.lower() for b in bits[1:]]
    script_src = directives.get("script-src", directives.get("default-src", []))
    weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'", "*") if t in script_src]
    add("csp", bool(csp) and not weak,
        (csp[:150] + ("..." if len(csp) > 150 else "")) if csp else "header absent",
        "Add a Content-Security-Policy with default-src 'self' and a script-src free of unsafe-inline/unsafe-eval")

    xfo = h.get("x-frame-options", "")
    add("frame", bool(xfo) or "frame-ancestors" in csp,
        xfo or ("frame-ancestors in CSP" if "frame-ancestors" in csp else "absent"),
        "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none')")

    nosniff = h.get("x-content-type-options", "").lower()
    add("nosniff", nosniff == "nosniff", nosniff or "header absent",
        "Send X-Content-Type-Options: nosniff")

    ref = h.get("referrer-policy", "")
    add("referrer", bool(ref) and ref.lower() not in ("unsafe-url", "no-referrer-when-downgrade"),
        ref or "header absent", "Send Referrer-Policy: strict-origin-when-cross-origin")

    perm = h.get("permissions-policy", "")
    add("permissions", bool(perm), perm[:120] or "header absent",
        "Send Permissions-Policy: geolocation=(), camera=(), microphone=()")

    coop = h.get("cross-origin-opener-policy", "")
    add("coop", coop.lower() in ("same-origin", "same-origin-allow-popups"), coop or "header absent",
        "Send Cross-Origin-Opener-Policy: same-origin")

    corp = h.get("cross-origin-resource-policy", "")
    add("corp", bool(corp), corp or "header absent",
        "Send Cross-Origin-Resource-Policy: same-origin")

    bad_cookies = []
    for raw in cookies:
        name = raw.split("=")[0].strip()
        low = raw.lower()
        problems = []
        if "secure" not in low and final_url.startswith("https"):
            problems.append("no Secure")
        if "httponly" not in low:
            problems.append("no HttpOnly")
        if "samesite" not in low:
            problems.append("no SameSite")
        if problems:
            bad_cookies.append(f"{name} ({', '.join(problems)})")
    add("cookies", not bad_cookies,
        "; ".join(bad_cookies) if bad_cookies else (f"{len(cookies)} cookie(s) OK" if cookies else "no cookies set"),
        "Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies")

    leaks = []
    server = h.get("server", "")
    if any(ch.isdigit() for ch in server):
        leaks.append(f"server: {server}")
    for key in ("x-powered-by", "x-aspnet-version", "x-generator"):
        if key in h:
            leaks.append(f"{key}: {h[key]}")
    add("leaks", not leaks, "; ".join(leaks) if leaks else "no version disclosure",
        "Remove or genericise Server and X-Powered-By headers")

    score = sum(r["points"] for r in results)
    total = sum(r["max"] for r in results)
    pct = round(100 * score / total)
    grade = "A" if pct >= 90 else "B" if pct >= 80 else "C" if pct >= 70 else "D" if pct >= 60 else "E" if pct >= 40 else "F"
    return {
        "url": url,
        "final_url": final_url,
        "status": status,
        "note": note,
        "score": score,
        "max_score": total,
        "percent": pct,
        "grade": grade,
        "checks": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit HTTP security headers and grade the result.")
    parser.add_argument("-u", "--url", required=True, help="target URL, e.g. https://example.com")
    parser.add_argument("--timeout", type=float, default=15.0, help="request timeout in seconds")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args()

    report = audit(args.url, args.timeout)

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"Target : {report['final_url']}  (HTTP {report['status']})")
    print(f"Grade  : {report['grade']}  {report['score']}/{report['max_score']} ({report['percent']}%)")
    print("-" * 78)
    for r in report["checks"]:
        mark = "PASS" if r["pass"] else "FAIL"
        print(f"[{mark}] {r['check']:<42} {r['points']:>2}/{r['max']:<2}")
        print(f"       {r['detail']}")
        if r["fix"]:
            print(f"       fix: {r['fix']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
