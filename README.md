# hdraudit

HTTP security header auditor: fetches a URL once, grades ten header checks, and prints the fix for each failure. Python standard library only.

## What it does

Scores a response against the headers that actually stop classes of attack:

| Check | Weight | Why it matters |
| --- | --- | --- |
| `Strict-Transport-Security` | 15 | stops SSL-strip and cookie theft on first plaintext request |
| `Content-Security-Policy` | 20 | the main defence against XSS; fails on `unsafe-inline`/`unsafe-eval`/`*` in `script-src` |
| `X-Frame-Options` / `frame-ancestors` | 10 | clickjacking |
| `X-Content-Type-Options` | 10 | MIME sniffing turning an upload into script |
| `Referrer-Policy` | 8 | leaks URLs and tokens to third parties |
| `Permissions-Policy` | 8 | switches off camera, microphone, geolocation |
| `Cross-Origin-Opener-Policy` | 5 | cross-window attacks (XS-Leaks) |
| `Cross-Origin-Resource-Policy` | 4 | cross-origin reads of your resources |
| Cookie flags | 10 | `Secure`, `HttpOnly`, `SameSite` on every `Set-Cookie` |
| Version disclosure | 10 | `Server` with a version, `X-Powered-By` |

Total 100, graded A (90+) to F (below 40). `--json` gives the same report as data for a pipeline.

## Requirements

Python 3.8 or newer. No third-party packages.

```bash
git clone https://github.com/Abdullahmamdouh17/hdraudit.git
cd hdraudit
python3 hdraudit.py --help
```

## Usage

```bash
python3 hdraudit.py -u https://example.com
python3 hdraudit.py -u https://example.com --json | jq '.grade, .checks[] | select(.pass == false)'
```

## Example run

Real output, 25 December 2026:

```console
$ python3 hdraudit.py -u https://github.com
Target : https://github.com  (HTTP 200)
Grade  : C  73/100 (73%)
------------------------------------------------------------------------------
[PASS] Strict-Transport-Security                  15/15
       max-age=31536000; includeSubdomains; preload
[PASS] Content-Security-Policy                    20/20
       default-src 'none'; base-uri 'self'; child-src github.githubassets.com github.com/assets-cdn/worker/ github.com/assets/ gist.github.com/assets-cdn/wor...
[PASS] X-Frame-Options / CSP frame-ancestors      10/10
       deny
[PASS] X-Content-Type-Options                     10/10
       nosniff
[PASS] Referrer-Policy                             8/8 
       origin-when-cross-origin, strict-origin-when-cross-origin
[FAIL] Permissions-Policy                          0/8 
       header absent
       fix: Send Permissions-Policy: geolocation=(), camera=(), microphone=()
[FAIL] Cross-Origin-Opener-Policy                  0/5 
       header absent
       fix: Send Cross-Origin-Opener-Policy: same-origin
[FAIL] Cross-Origin-Resource-Policy                0/4 
       header absent
       fix: Send Cross-Origin-Resource-Policy: same-origin
[FAIL] Cookie flags (Secure/HttpOnly/SameSite)     0/10
       _octo (no HttpOnly)
       fix: Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies
[PASS] No server/version disclosure               10/10
       no version disclosure
```

And a site with almost nothing set:

```console
$ python3 hdraudit.py -u https://example.com
Target : https://example.com  (HTTP 200)
Grade  : F  20/100 (20%)
------------------------------------------------------------------------------
[FAIL] Strict-Transport-Security                   0/15
       header absent
       fix: Send Strict-Transport-Security: max-age=31536000; includeSubDomains
[FAIL] Content-Security-Policy                     0/20
       header absent
       fix: Add a Content-Security-Policy with default-src 'self' and a script-src free of unsafe-inline/unsafe-eval
[FAIL] X-Frame-Options / CSP frame-ancestors       0/10
       absent
       fix: Send X-Frame-Options: DENY (or CSP frame-ancestors 'none')
[FAIL] X-Content-Type-Options                      0/10
       header absent
       fix: Send X-Content-Type-Options: nosniff
[FAIL] Referrer-Policy                             0/8 
       header absent
       fix: Send Referrer-Policy: strict-origin-when-cross-origin
[FAIL] Permissions-Policy                          0/8 
       header absent
       fix: Send Permissions-Policy: geolocation=(), camera=(), microphone=()
[FAIL] Cross-Origin-Opener-Policy                  0/5 
       header absent
       fix: Send Cross-Origin-Opener-Policy: same-origin
[FAIL] Cross-Origin-Resource-Policy                0/4 
       header absent
       fix: Send Cross-Origin-Resource-Policy: same-origin
[PASS] Cookie flags (Secure/HttpOnly/SameSite)    10/10
       no cookies set
[PASS] No server/version disclosure               10/10
       no version disclosure
```

## How it works

One GET with redirects followed, headers lowercased into a dict, each check scored by its weight, `Set-Cookie` parsed for flags, and the CSP parsed into directives so only `script-src` (or `default-src`) is judged for `unsafe-inline`/`unsafe-eval` instead of the whole header.

## Limits

A header audit is a floor, not a verdict. It says nothing about whether the app is actually vulnerable, and a strict CSP can still be bypassed by a JSONP endpoint on an allowlisted domain.

## Legal

Only audit systems you own or are authorised to test. Fetching headers is the same request a browser makes, but doing it at scale against someone else's site is still their call, not yours.

## Licence

MIT, see [LICENSE](LICENSE).
