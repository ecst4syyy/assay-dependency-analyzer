# Threat model

Kept current as routes are added.

## Assets
- User accounts and password hashes
- Users' scan history (reveals which dependencies a user or team is evaluating)
- Users' private allow-lists (reveals internal package names)
- JWT signing key, session secret, refresh tokens
- Availability of upstream APIs (abuse of them through Assay harms the project's standing)

## Trust boundaries
1. Browser ↔ Flask app (sessions, CSRF, CSP)
2. API client ↔ `/api/v1` (JWT bearer)
3. Flask app ↔ MySQL (least-privilege user, internal network only)
4. Flask app ↔ registries and vulnerability APIs (**all responses untrusted**)

## Routes and threats

| Route | Access | Main threats | Controls |
|---|---|---|---|
| `GET /health` | public | Information disclosure | Returns only status, db flag and version; no stack trace |
| `GET /`, `GET /learn` | public | — | Static content |
| `GET,POST /auth/register` | public | Account enumeration, weak passwords, mass sign-up | Same message whether or not the email exists; 12-char minimum + common-password list; 10/hour per IP; CSRF |
| `GET,POST /auth/login` | public | Credential stuffing, brute force, session fixation, user enumeration via timing, open redirect via `next` | 5/min per IP; lockout after 5 failures in 15 min; dummy Argon2 verify for unknown emails; identical error for every failure; session cleared on login; `next` must be a same-site relative path |
| `GET /scan/new` | user | — | Login required |
| `POST /scan/new` | user | CSRF, SSRF through package names, oversized input, using the app to flood registries, hostile registry text in the install command | CSRF token; names validated and hosts on an allow-list; 256 KB and 200 packages at most; 10 scans per minute per user and 45 s for lookups; command is shell-quoted and escaped; raw input is never stored |
| `GET /scan/<id>` | owner or admin | IDOR, stored XSS from registry text | Owner filter in the query, 404 for anyone else; admin views audited; autoescaping, 500-character limit |
| `GET /scan/history` | user | Seeing other users' scans | Owner filter in the query |
| `POST /auth/logout` | user | Logout CSRF | POST-only with CSRF token |

## Cross-cutting controls
- **Headers (Talisman):** CSP `default-src 'self'` with no `unsafe-inline`,
  `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, a strict
  Referrer-Policy and a Permissions-Policy. Authenticated pages are sent
  `Cache-Control: no-store`.
- **Cookies:** Secure, HttpOnly, SameSite=Lax. The 60-minute idle timeout is
  enforced server-side: Flask rejects a signed session cookie older than
  `PERMANENT_SESSION_LIFETIME`, and every request refreshes it.

## Known residual risks
- **R-01: client-side sessions survive logout.** Flask's default session is
  a signed cookie. Logout clears it in the browser, but a copy captured
  earlier (with Burp, say) stays valid until the 60-minute idle timeout.
  Fix if required: store a per-user session version and check it in
  `user_loader`. That needs a schema change, so it is deferred. It is a good
  candidate finding for the Slice 9 Burp exercise.
- **R-02: shared source IP behind Docker port publishing.** All clients
  can appear to come from the Docker gateway, so per-IP rate limits are
  effectively global on the local demo. Acceptable for a single-user demo.
  Behind a real reverse proxy, use `ProxyFix` with an explicit hop count.

## Outbound requests (Slice 4)
Registries are a trust boundary in the other direction: Assay sends requests
built from user input, and reads responses written by package publishers.

| Threat | Control | Test |
|---|---|---|
| Package name changes the request host or path (SSRF) | Strict name validation, then `quote(name, safe="")` into a fixed URL template | `test_ssrf.py`: 16 crafted names refused, scoped names fully encoded |
| Request to a host off the allow-list | `check_url` on every request: https only, host in `ALLOWED_HOSTS`, no userinfo, port 443 | 12 URL forms, including `pypi.org@evil`, `pypi.org.evil` and the metadata IP |
| Redirect to an internal or attacker host | Every redirect resolved and re-checked; max 3 hops | Absolute, scheme-relative, http-downgrade and metadata-IP redirects |
| Proxy or netrc from the environment | `trust_env = False` | `test_environment_proxies_and_netrc_are_ignored` |
| Hostile metadata (XSS via repo link or summary) | Summary collapsed and cut to 500 characters; repo URL kept only if plain http(s) | `javascript:`, `data:`, CRLF and credential URLs dropped |
| Registry outage misread as "safe" | Anything but 200/404 → UNKNOWN; malformed JSON → UNKNOWN | 5xx, 403, 418, timeouts, connection errors, bad JSON |
| Slow or huge responses tie up workers | 5 s connect / 10 s read timeouts; 2 retries; Retry-After not obeyed literally (D-21) | — |

## Vulnerability data (Slice 6)

| Threat | Control | Test |
|---|---|---|
| Failed or partial lookup shown as "no vulnerabilities" | Results carry `complete`; unchecked CVEs are listed separately; `last_synced()` shows a KEV list that was never loaded | `test_osv.py`, `test_epss.py`, `test_kev.py`: 5xx, timeouts, bad JSON, partial failures |
| Outdated "all clear" served from the cache | 1-hour cache, expired answers never reused | `test_expired_answers_are_never_reused_during_an_outage` |
| Truncated or altered KEV feed wipes the local list | Count checked before anything is changed; old data kept on any error | `test_a_bad_feed_fails_loudly_and_keeps_the_old_data` |
| Advisory ID from a response changes the next request | Strict ID pattern before it goes into a URL; host allow-list still applies | `../../evil` as an ID |
| Hostile advisory text | Collapsed, cut to 500 characters, wrong types ignored | `test_hostile_or_odd_fields_do_not_break_parsing` |
