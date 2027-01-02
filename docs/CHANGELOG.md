# Changelog

Dated entries per slice: what was built, what was decided, what was deferred.

## 2026-10-07 — Slice 0: Orientation
- Reviewed SPEC.md and schema.sql.
- Raised 14 questions: unapproved but necessary libraries, test database,
  limiter storage, scoped npm names, scoring ambiguities, schema/spec
  mismatches. All resolved in docs/DECISIONS.md (D-01 to D-14).

## 2026-10-07 — Slice 1: Skeleton and database
- **Built:** the `create_app()` factory; Dev/Test/Prod configs (Prod refuses to
  start with missing, short or shared secrets); `ALLOWED_HOSTS`; extensions;
  six registered blueprints; SQLAlchemy models for all 11 tables; the initial
  Flask-Migrate migration (generated against MySQL 8.0, `flask db check`
  clean); `/health`; HTML/JSON error handlers; base layout and CSS with no
  inline script or style (CSP-ready).
- **Docker:** the app runs under gunicorn as a non-root user. MySQL 8.0 is not
  published to the host. An init script creates `assay_app` (DML only) and
  `assay_migrate` (DDL), and migrations connect through `MIGRATE_DATABASE_URL`.
  The app is published on `127.0.0.1:5000` only.
- **Decided:** D-01, D-02, D-04, D-06, D-07, D-08.
- **Verified:** `docker compose up` → migration applied, `/health` 200 with
  `db: ok`; `SHOW GRANTS` confirms the least-privilege app user; 11 tests pass.
- **Deferred:** the auth routes, scan, allow-list and admin pages are 404 stubs
  so the layout renders; they are filled in by later slices.

## 2026-10-07 — Slice 2: Authentication and security baseline
- **Built:** registration, login and logout with Flask-Login and Argon2id;
  a 12-character minimum, a 128-character maximum and a 95-entry common-password
  list (`data/common_passwords.txt`); account lockout after 5 failures in 15
  minutes, measured from `audit_log` so the window is exact without a schema
  change; session cleared on login; Secure/HttpOnly/SameSite=Lax cookies with
  a 60-minute idle timeout; Talisman with a strict CSP; Flask-Limiter at
  5/min on login and 10/hour on register; audit events LOGIN_OK, LOGIN_FAIL,
  LOGIN_LOCKED, LOGIN_INACTIVE, ACCOUNT_LOCKED, REGISTER, REGISTER_DUPLICATE,
  LOGOUT, RATE_LIMIT and AUTHZ_DENY; an `admin_required` decorator.
- **Extra hardening not in the spec:** a timing-equalising dummy hash for
  unknown emails; registration that does not reveal existing accounts; an
  open-redirect guard on `next`; `no-store` on authenticated pages; Argon2
  rehash on login when parameters change.
- **Tests:** `tests/security/test_auth.py` (22 tests) covers lockout, lock
  expiry, the window, session regeneration, cookie flags, CSRF rejection and
  acceptance, the rate limit and its audit, headers, enumeration and open
  redirects.
- **Decided:** D-03 (no email-validator), D-12 (Secure cookies on localhost).
- **Deferred:** R-01, server-side session invalidation on logout (see
  threat-model.md).

## 2026-10-12 — Slice 3: Input parser
- **Built:** `app/services/parser.py`. It handles pasted text, uploads and
  single-package lookups.
  - Install commands: pip, pip3, `python -m pip`, uv, poetry, pdm, pipenv,
    npm, yarn, pnpm and bun.
  - Code: Python `import`/`from`; JS `require`, `import ... from`, bare and
    dynamic `import()`.
  - Files: requirements.txt (continuations, comments, markers, `--hash`,
    options) and package.json (`dependencies` and `devDependencies`).
  - Names are PEP 503-normalised. Standard-library and Node built-in modules
    are dropped, and relative imports are skipped.
  - Exact versions are kept (`==` for PyPI, plain semver for npm) so later
    slices can query OSV for a specific release. Ranges become "no version".
  - Results are capped at 200 packages. The parser also reports how many
    entries it rejected and whether it truncated, so the UI can say so.
- **Uploads:** only `.txt` and `.json`, at most 256 KB. Binary content (NUL
  bytes) and non-UTF-8 files are refused, and the content decides the format:
  a `.txt` containing JSON is read as package.json.
  JSON nesting is checked before `json.loads`, so deep nesting can't crash it.
- **Name safety:** the SPEC regex, plus a leading letter or digit (so `..`,
  `.env` and `-rf` are rejected) and scoped npm names (D-09). Paths, URLs,
  `git+`, `file:` and archives are rejected and counted.
- **Bugs found while testing:**
  - prose produced fake packages (D-15);
  - `google.cloud` imports mapped to the wrong package (D-16);
  - `"lodash": "~4.17.21"` in package.json was rejected because `~` looked
    like a home directory;
  - one huge command line took a second to parse (D-18).
- **Alias table:** `data/aliases.json` has the 13 SPEC import aliases plus 22
  more and the dotted namespace table.
- **Tests:** `tests/unit/test_parser.py` has 132 cases, including:
  - 48 paste fixtures, plus a realistic chat answer, a requirements.txt and a
    package.json in `tests/fixtures/`;
  - upload rejections and 22 hostile names (path traversal, `@evil.com`,
    CRLF injection, a Unicode homoglyph, 215-character names);
  - timing tests on pathological input.

  The full suite is at 165 passing, offline.
- **Deferred:** local-module false positives (D-17). Nothing calls the parser
  yet; the scan form wires it up in Slice 7.

## 2026-11-03 — Slice 4: Registry clients
- **Built:** `app/services/http.py`, the one shared session every outbound
  call uses.
  - Timeouts are 5 s connect and 10 s read.
  - Up to 2 retries with backoff, on 429 and 5xx only.
  - It sends the project User-Agent.
  - requests-cache keeps 200 responses for 24 h (D-19), and stale answers are
    used when a registry is down (D-20).
  - Every URL and every redirect is checked against `ALLOWED_HOSTS` (D-22).
- **Built:** `app/services/registries.py`. `fetch_pypi()` and `fetch_npm()`
  return a `PackageInfo` with `exists`, first and latest publish dates, the
  latest version, the release count, the repo URL and the summary.
  - A 404 means the package doesn't exist; everything else that goes wrong
    means unknown.
  - It also flags npm security-holder placeholders (D-23) and fully
    unpublished npm packages.
- **Checked against the real APIs first:**
  - PyPI still returns the deprecated `releases` key, so it is used, with a
    fallback to `urls` if it ever goes.
  - `info.downloads` is still all `-1`.
  - npm accepts a fully encoded scoped name (`%40types%2Fnode`).
  - npm's full document for `typescript` is about 16 MB uncompressed. It
    parses in about 2 s once, then comes from the cache.
- **Fixtures:** `tests/fixtures/registry/` holds trimmed copies of the real
  PyPI `requests` and npm `left-pad`/`crossenv` documents, so tests run
  against the actual response shapes, not invented ones.
- **Bugs found:**
  - a scheme-relative redirect (`//evil.example`) slipped past the first
    version of the redirect check;
  - a blocked redirect raised instead of returning UNKNOWN;
  - the "repository" for flask-sqlalchemy was its issue tracker (D-24).
- **Tests:**
  - `tests/unit/test_registries.py`: found, 404, 5xx/403/418, retry counts,
    429 recovery, timeouts, connection errors, malformed and wrongly shaped
    JSON, summary truncation, hostile repo URLs, npm repository shapes,
    caching and the User-Agent;
  - `tests/security/test_ssrf.py`: crafted names, the URL guard, redirects,
    redirect loops and `trust_env`.

  Full suite: 268 passing, offline. A live run against PyPI and npm (7
  lookups) matched expectations.
- **Deferred:** nothing calls the clients yet; the scanner wires them up in
  Slice 7. Download counts come in Slice 5.

## 2026-11-04 — Slice 5: Reputation signals
- **Built:** `app/services/downloads.py`.
  - Monthly downloads come from pypistats (`/recent`) and npm
    (`/downloads/point/last-month`), through the shared session (24 h cache,
    two retries on 429).
  - A 404, an error or an odd body returns None, so LOW_DOWNLOADS is skipped
    rather than guessed (D-25).
  - Checked live first: pypistats only knows PEP 503 names, and npm accepts
    encoded scoped names.
- **Built:** `app/services/typosquat.py`.
  - `find_typosquat()` uses RapidFuzz OSA distance against the popular
    list, flagging distance 1–2 and never an exact match. OSA is Levenshtein
    plus transposition, so `reqeusts` counts as one edit. There are minimum
    name lengths (D-26), and ties go to the more popular target.
  - The thresholds were picked by measurement, against 2000 real PyPI
    packages and 32 historical malicious names. False positives went from
    4.5% to 2.4% while recall rose from 23 to 24.
  - `llm_patterns()` implements the three SPEC regexes, each documented in
    the code. Popular names are exempt, scoped names are checked without the
    scope, and the `-py`/`-js` rule only fires when the base is popular
    (D-27).
- **Built:** `flask sync-top-packages` in `app/cli.py`. It loads
  `data/top_packages.json`, normalises and validates every name, and
  updates ranks, adds and removes rows so the table matches the file. It's
  safe to re-run, and already called from the Docker entrypoint.
- **Data:** `data/top_packages.json` has 1000 PyPI and 1105 npm names, with the
  sources and snapshot dates in its `_about` block. How the npm half was put
  together is in D-28. Keyword search alone missed some of npm's biggest
  packages (`inherits`, `brace-expansion`, `iconv-lite`), so dependencies of
  the top results were followed too. The pure download ranking still left
  out hand-installed favourites (`cross-env` was #1597; `nodemon`, `mongoose`
  and `bcrypt` were absent), so 105 of them, each checked at over 5M
  downloads/month, were added after rank 1000.
- **Tests:**
  - `tests/unit/test_downloads.py`: counts, scoped names, 0 vs None, 404,
    429 retry and recovery, 5xx, timeouts, odd bodies, caching and invalid
    names.
  - `tests/unit/test_typosquat.py`: popular packages never flag themselves;
    real past typosquats (`colourama`, `python3-dateutil`, `jeIlyfish`,
    `crossenv`); length rules; tie-breaking; each pattern, matching and not.
  - `tests/integration/test_top_packages.py`: the sync command (normalising,
    idempotence, rank updates, removals, invalid names, bad files) and checks
    against the real committed list. No package in it flags itself, and the
    known typosquats match the right target.

  Full suite: 383 passing, offline.
- **Deferred:** these functions return data, not scored signals. Turning
  them into signals with weights is Slice 7. The list is refreshed by hand;
  there's no scheduled job yet.

## 2026-11-04 — Visual design system
- **Built:** a redesigned `app/static/css/app.css` with tokens, light and dark
  themes, and components for everything later slices need:
  - trust cards with signal lists and advisories;
  - verdict badges with icon, text and colour;
  - the scan summary bar, the clean-install-command block and filter chips;
  - tabs, a drag-and-drop upload zone, dashboard stat tiles and an SVG bar
    chart;
  - tables, pagination, empty states and flash messages.
- **Built:** `app/static/js/theme.js` and `app/static/js/app.js` (theme
  toggle, tabs with arrow keys, copy button, drop zone, result filtering),
  plus a hand-drawn SVG logo.
- **Restyled:** the base layout (skip link, sticky header, active nav state,
  theme toggle, footer), the landing page (hero with an example trust card,
  "what gets checked" grid) and the login/register pages. The form macro now
  marks invalid fields with `aria-invalid`.
- **Style guide:** `docs/design/preview.html` with demo data, and
  `docs/design/DESIGN.md` describing the tokens and components (D-29).
- **Checked in Chrome:** light and dark at 1280px, the narrow layout at
  500px, and the real Flask pages under the real CSP with no violations.
- **Fixed while reviewing:**
  - the theme button turned solid blue on hover;
  - the nav "Create account" button had blue text on blue;
  - nav links wrapped mid-word on phones;
  - result filters didn't apply to a form state the browser restored on
    reload;
  - the landing-page example claimed a typosquat match the algorithm
    wouldn't actually make.
- **Deferred:** the scan, results, history, dashboard and allow-list pages
  themselves come in Slices 7–8 and will reuse these components.

## 2027-01-01 — Slice 6: Vulnerability layer
- **Built:** `app/services/osv.py`.
  - `build_query()` picks the version to check (D-30).
  - `check_packages()` batches the lookups, follows pages, and fetches each
    advisory once, eight at a time.
  - GHSA and PYSEC records for the same issue are merged, withdrawn ones are
    dropped, and malware is flagged (D-32).
  - Every result says whether it is complete, so a failed lookup can't pass
    for a clean one.
- **Built:** `app/services/cvss.py` (v3 base score, D-31),
  `app/services/epss.py` (D-34) and `app/services/kev.py` with
  `flask sync-kev` (D-35). The sync also runs when the container starts; a
  failure there is only a warning. Scans read the local table.
- **Changed:** `app/services/http.py` has a second guarded session with a
  1-hour cache for vulnerability data (D-33).
- **Spec updated:** §6 (versions, paging, EPSS row limit, caching) and §7.2
  (`MALICIOUS`, `VULN_SEVERE`, `VULN_MINOR`, which version is checked).
- **Checked against the real APIs:** current django and chalk are clean;
  django 3.2.0 has 44 advisories; chalk 5.6.1, crossenv and event-stream 3.3.6
  are flagged as malicious; 1883 KEV entries load.
- **Found while testing:**
  - fetching about 90 advisories one at a time took 29 s, hence the small
    thread pool (60 now take about 3 s);
  - OSV sometimes stalls on a single request until the 10 s timeout. The
    result is then marked incomplete.
- **Tests:** `test_osv.py`, `test_epss.py`, `test_cvss.py` and
  `tests/integration/test_kev.py`, including empty batches, partial failures,
  bad feeds and outages with an expired cache.
- **Deferred:** nothing calls these yet; scoring and the scanner are Slice 7.
  A daily cron entry for `flask sync-kev` still has to be set up on the host.

## 2027-01-01 — Catch-up before Slice 7
- **Parser:** reads `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `uvx`,
  `uv tool run/install` and `pipx run/install` (D-37), and Markdown lists of
  names (D-38). Found while testing: a URL in a list was read as a package
  called `https`.
- **Parser limit:** at most 2000 requirement lines are parsed. A file of 120,000
  one-letter lines used to take about a second; now the result is marked
  truncated instead.
- **MySQL 8.4 LTS** replaces 8.0, which is out of support (D-36).
- **CI:** tests, linters, bandit, pip-audit, a migration check on real MySQL,
  CodeQL and Dependabot (D-39).
- **README** written: setup, rules, limitations.
- **Deferred:** `npm create` and `npm init` names.

## 2027-01-01 — Minimal frontend
- **Rebuilt:** stylesheet, scripts, base layout, landing, login, register and
  error pages (D-40).
- **Built:** the scan form, results and history pages. Results and history read
  real data, filtered by owner in the query. Admins can open any scan, and that
  is recorded as `ADMIN_VIEW_SCAN` (D-11).
- **Built:** `flask seed-demo`, brought forward from Slice 10 so the pages can
  be seen before the scanner exists.
- **Fixed:** logging in led to a 404 page, as did three navigation links. A test
  now follows every link in the navigation.
- **Also:** foreign keys enforced on SQLite (D-41); at most 2000 install
  commands of each kind are parsed.
- **Checked in Chrome:** light and dark themes, desktop and phone width,
  keyboard use of the tabs, form errors.
- **Deferred:** the scan button is disabled until the scanner exists (Slice 7).
  Export, the clean install command and the dashboard are not in the new design
  yet.

## 2027-01-02 — Slice 7: scans work
- **Built:** the scoring engine (`app/services/scoring.py`), the scanner
  (`app/services/scanner.py`) and the form behind "Check packages", for pasted
  text, uploads and single packages. It also works without JavaScript.
- **Results page:** shows the version checked, the package's description, "Did
  you mean ...?" for lookalikes, and an install command for the safe packages
  (D-44).
- **Limits:** 10 scans per minute per user; 45 s for registry lookups (D-43).
- **Schema:** `findings.checked_version` and `findings.suggestion` added. Both
  are nullable, so no data is lost. The migration was run up and down on MySQL
  8.4 and compared with `schema.sql`.
- **Spec updated:** `INCOMPLETE` and `VERSION_NOT_FOUND` in §7.2 and §7.3 (D-42).
- **Found while testing:**
  - a version that doesn't exist was rated Safe (fixed, D-42);
  - the test fixtures shared the signed-in user between two test clients, which
    could have hidden access-control bugs. Each request now starts clean.
- **Checked live** on the Docker setup: chalk 5.6.1, crossenv, event-stream
  3.3.6 and lodahs are Danger; django 3.2.0 and lodash 4.17.20 are Caution;
  200 popular PyPI packages gave 199 Safe and 1 Caution.
- **Tests:** `test_scoring.py`, `test_scanner.py`, `test_scan_flow.py` and
  `test_scan_security.py`.
- **Deferred:** export, re-scan with a diff, and the page for managing the
  allow-list (the scanner already applies it).

## 2027-01-02 — Accuracy
- **Ranges** in requirements and `package.json` are checked at the newest version
  they allow (D-45). npm aliases are checked under their real name.
- **Fewer false alarms:** established packages are no longer judged by name, and
  slightly more typos are caught (D-46). Legitimate packages not rated Safe fell
  from 5.0% to 2.2% in a sample of 600.
- **Clearer results:** the fixed version for each advisory, the product CISA
  lists, and what Assay can't see (D-48).
- **Schema:** `advisories.fixed_version` added, nullable. Checked on MySQL 8.4.
- **Found while measuring:** `LLM_PATTERN` may not be useful (D-47).
- **Deferred:** `package-lock.json`, and marking a finding as not affected.
