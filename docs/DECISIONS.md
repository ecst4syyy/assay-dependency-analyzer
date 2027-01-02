# Design decisions

Non-obvious choices, with the alternatives considered. Raised during the
planning review and resolved on 2026-10-07.

## D-01 — gunicorn as the production WSGI server
**Decision:** add `gunicorn` (not in SPEC §5).
**Why:** the Flask development server must not run in a container that is
scanned with Nmap/ZAP. SPEC §5 lists no server at all, so one was required.
**Alternatives:** `waitress` (equally fine, less common in Docker examples);
Flask's built-in server (explicitly unsafe for production).

## D-02 — `cryptography` for PyMySQL
**Decision:** add `cryptography`.
**Why:** MySQL 8 defaults to `caching_sha2_password`; PyMySQL needs
`cryptography` to complete that handshake over a non-TLS connection.
**Alternatives:** switch MySQL to `mysql_native_password` (deprecated, weaker).

## D-03 — No `email-validator`; email checked with a regex
**Decision:** WTForms' `Email()` validator needs the `email-validator`
package, which is not approved. Registration uses a conservative `Regexp`
plus a length limit instead.
**Trade-off:** no DNS/deliverability checks, which the project does not need.

## D-04 — Tests run on SQLite in memory; Docker runs MySQL 8
**Decision:** the offline test suite uses `sqlite://`. Column types use
`with_variant()` so the same models emit exact MySQL types (`BIGINT UNSIGNED`,
`ENUM`, `utf8mb4`). The migration was generated against a real MySQL 8.0 and
`flask db check` reports no drift.
**Alternatives:** a MySQL service container for tests (more faithful, but
tests would no longer run offline in a second, and need Docker in CI).
**Risk accepted:** MySQL-only behaviour (strict-mode truncation, ENUM
rejection) is not exercised by pytest. Mitigated by validating lengths and
enum values in application code before insert.

## D-05 — `requests-cache` with a SQLite file; `api_cache` table unused
**Decision:** `requests-cache` has no MySQL backend, so it caches to
`instance/http_cache.sqlite` (memory backend in tests). The `api_cache` model
is kept so the schema still matches `schema.sql`, but nothing writes to it.
**Alternatives:** a custom cache on the `api_cache` table (duplicates
requests-cache's TTL and header handling); Redis (not approved).

## D-06 — Flask-Limiter in-memory storage, one gunicorn worker
**Decision:** `memory://` storage with `--workers 1 --threads 8`.
**Why:** memory storage is per-process. With several worker processes, each
would keep its own counters, and the 5/min login limit would become 5×N/min.
One worker with threads keeps a single counter and is plenty for a
single-server coursework deployment.
**Alternatives:** Redis (not approved; would be the right call for scale-out).

## D-07 — Timestamps added to schema.sql
**Decision:** the coding standards require `created_at` on every model and
`updated_at` on mutable ones, which `schema.sql` did not have. Added
`created_at` to `signals` and `advisories` and `updated_at` to `scans` (its
`status` changes). Tables whose rows are only inserted and deleted
(`findings`, `allowlist_entries`, `audit_log`) or that already carry their own
timestamp (`refresh_tokens.revoked_at`, `kev_entries.synced_at`,
`top_packages.synced_at`, `api_cache.fetched_at`) were left alone.
`schema.sql` was updated so the models still match it exactly.

## D-08 — Spec-table vs schema.sql column names
**Decision:** `schema.sql` wins (SPEC §8 says the models must match it). So
it is `vendor_project`, `rank_pos` and `requested_version`, not the shorter
names in the SPEC §8 summary table.

## D-09 — Scoped npm package names are supported
**Decision:** the SPEC regex `^[A-Za-z0-9._-]{1,214}$` rejects every scoped
npm name (`@types/node`, `@angular/core`), which is a large share of real
npm usage. For npm only, a second strict pattern accepts `@scope/name`, where
both parts match `[a-z0-9][a-z0-9._~-]*`. In URLs the whole name is
percent-encoded with `quote(name, safe="")`, so `@` and `/` become `%40` and
`%2F` and can never change the host or path. The SSRF test covers
`@evil.com`, `@evil.com/x` and similar.
**Alternative:** list scoped packages as a limitation.

## D-10 — Scoring-rule interpretations (SPEC §7.2–7.3 left these open)
- `AGE_VERY_NEW` and `AGE_NEW` are mutually exclusive; the stronger applies.
- `VULN_SEVERE` fires once per package if any advisory has CVSS ≥ 7.0.
  `VULN_MINOR` fires once, only if there is no severe advisory. Stacking one
  signal per advisory would let one old, well-maintained package with ten
  minor CVEs outscore a non-existent one.
- `KEV_LISTED`, `EPSS_HIGH` and `MALICIOUS` each fire at most once per package.
- `NOT_FOUND` skips the metadata signals (`AGE_*`, `SINGLE_RELEASE`,
  `NO_REPO`, `LOW_DOWNLOADS`), which are meaningless for a package with no
  metadata. Name-based signals (`TYPOSQUAT`, `LLM_PATTERN`) still apply.
- If the downloads API fails, `LOW_DOWNLOADS` is not applied. Missing data is
  never treated as evidence either way.
- **Precedence:** if the registry is unreachable the verdict is `UNKNOWN`,
  *unless* the package is allow-listed (`SAFE`) or OSV has a `MAL-` record
  (`DANGER`). A positive malicious report is decisive even without registry
  metadata. (Since D-30 this needs a pinned version: with the registry down
  and no version given, OSV isn't asked.)
- `ALLOWLISTED` (−1000) is a plain sum, so the result is always `SAFE`.

## D-11 — Admin access to `/scan/<id>`
**Decision:** the owner filter is still applied *in the query*. Admins get
a query without the filter; everyone else gets
`filter_by(id=..., user_id=current_user.id)`. Both paths go through one
helper, `get_scan_for_viewer()`, which has its own tests. Admin views are
recorded in `audit_log`.

## D-12 — Secure cookies over plain HTTP on 127.0.0.1
**Decision:** keep `SESSION_COOKIE_SECURE=True` by default. Current
Chrome, Firefox and Safari treat `http://localhost` and `http://127.0.0.1`
as secure contexts and accept Secure cookies there, so the local demo and the
Burp/ZAP exercises still work. Talisman's `force_https` defaults to off
(env `FORCE_HTTPS`) because the stack has no TLS terminator. Turn it on when
deploying behind TLS.

## D-13 — Project name left as "Assay"
"assay" is already taken on PyPI, npm and GitHub (checked 2026-10-07).
Assay is never published as a package, so there is no collision risk, but
SPEC §0 asks for a free name. Renaming is the owner's branding call. The name
lives in `app/config.py` (`APP_NAME`), the templates and the docs, so it is a
find-and-replace.

## D-14 — `pip-audit` in requirements-dev.txt
`pip-audit` is used for dependency auditing but is not in SPEC §5. It is a
development tool only and is not installed in the image.

## D-15 — Install commands only count where a command can start
Early versions matched `pip install X` anywhere, so a chat answer ending with
"then pip install the remaining packages" produced packages called `the` and
`remaining`. Now the command has to start a line, or come after a backtick,
`$`, `!`, `%`, `&&`, `;`, `||` or a Dockerfile `RUN`. That still catches every
command I could find in real assistant output, since they're nearly always in
code blocks or inline code.
**Trade-off:** a command written mid-sentence without backticks is missed.
That seemed better than inventing package names out of English.

## D-16 — Namespace packages mapped from the dotted import path
Mapping `from google.cloud import storage` by its top-level name gives
`google`, which is a real but unrelated PyPI package, so it would come back
SAFE. For `google`, `google.cloud`, `azure` and a few sub-namespaces the parser
looks at what is imported (`google-cloud-storage`), and `data/aliases.json` has a
small `pypi_dotted` table for cases like `google.protobuf` → `protobuf`.
**Alternative:** ignore namespace imports entirely. Rejected because the
google-cloud packages are exactly what assistants suggest most.

## D-17 — Local modules in pasted code are not filtered
`from utils import helper` could be the user's own file or the `utils`
package on PyPI, and the pasted text alone can't tell them apart. The parser
reports it, and the user can allow-list it. This is listed as a limitation and
should show up in the evaluation as a source of false positives.

## D-18 — Arguments per install command capped at 2,000 characters
`shlex` is pure Python and handles input one character at a time, so one
pathological 256 KB "command" took about a second. No real install line is
anywhere near 2,000 characters. With the cap, the worst input in the test
suite parses in about 0.1 s.

## D-19 — Only 200 responses are cached
requests-cache stores successful answers for 24 hours. A 404 is never
cached, so a missing package is checked again on every scan. The case Assay
cares about most is a hallucinated name that somebody registers after we
first saw it, and a cached 404 would hide that for a day.
**Cost:** repeat lookups of invented names always hit the registry. They're
cheap (a 404 body is about 20 bytes).

## D-20 — A stale cached answer is used when the registry is down
`stale_if_error=True`: if PyPI or npm fails and we have a cached answer
(even an expired one), we use it rather than reporting UNKNOWN. This mostly
matters for the demo, where conference Wi-Fi may block a registry.
**Trade-off:** that answer can be more than 24 hours old. Package metadata
rarely changes in ways that move the verdict. Vulnerability data has its own
cache, where this is switched off (D-33).

## D-21 — Retry-After is not obeyed literally
Retries happen twice, only on 429 and 5xx, with exponential backoff. A
`Retry-After: 120` header is ignored, because honouring it would hold a
request thread for two minutes. After the second retry the package is
reported as UNKNOWN. Combined with the cache, this is still polite to the
registries.

## D-22 — Redirects are checked against the allow-list too
`requests` follows redirects automatically, which turns any open redirect
on an allowed host into an SSRF. Every redirect target is resolved against
the current URL and re-checked, so `//evil.example/x` (scheme-relative) and
`http://pypi.org/...` (downgrade) are both refused. That ends the lookup
as UNKNOWN, and at most 3 redirects are followed. `trust_env` is off, so
`HTTP(S)_PROXY` and `~/.netrc` from the environment can't redirect traffic or
add credentials.
The SSRF tests were checked by switching each guard off in turn: every
time, at least one test failed.

## D-23 — npm security placeholders are detected
When npm takes down a malicious package it often republishes the name as a
"security holding package" (for example `crossenv`, version `0.0.2-security`).
Going by age and release count, that looks like a boring old package. The
client flags it (`security_holder`) when the latest version ends in
`-security`, the repo is `npm/security-holder`, or the description says so.
How it is scored is decided in Slice 7.

## D-24 — Repository link: source label first, trimmed to the repo root
PyPI's `project_urls` is free-form. Taking the first GitHub link gave
flask-sqlalchemy's issue tracker as its repository. The order is now:
1. a source-labelled link on a known code host;
2. any code-host link;
3. a source-labelled link elsewhere.

Forge links are trimmed to the repository root (GitLab is cut at `/-/`
because of nested groups). Only plain http(s) URLs without credentials are
kept, because the UI will render them as links.

## D-25 — A 404 from a downloads API means "no data", not zero
pypistats only picks up a package a day or so after its first upload, and it
answers 404 until then. Treating that as "0 downloads" would turn a gap in
their data into evidence against the package. So any 404, error or odd body
returns None, and LOW_DOWNLOADS is skipped (same rule as D-10). A real `0` from
npm is kept as 0.

## D-26 — Typosquat distance: OSA, with minimum name lengths
The spec says "Levenshtein distance 1–2 from a top-1000 package". Applied
literally, that has two problems:
- **Short names all look alike.** `ms`, `qs`, `mz` and `sx` are real
  packages within two edits of each other.
- **Distance 2 on long names catches siblings, not typos.**
  `mypy-boto3-sqs` vs `mypy-boto3-s3`, `jaxlib` vs `joblib`.

Instead of guessing, the options were measured against two sets:
- **False positives:** PyPI packages ranked 1001–3000. They are all real,
  so any flag is wrong.
- **Recall:** 32 historical malicious typosquat names from public incident
  reports, such as the 2017 PyPI batch, `colourama`, `python3-dateutil` and
  the 2017 npm "hacktask" batch with `crossenv` and `mongose`.

| Distance | Min length d1 / d2 | False positives | Recall |
|---|---|---|---|
| Levenshtein | 4 / 6 | 89 / 2000 (4.5%) | 23 / 32 |
| Levenshtein | 4 / 9 | 48 / 2000 (2.4%) | 18 / 32 |
| **OSA** | **4 / 9** | **48 / 2000 (2.4%)** | **24 / 32** |
| OSA | 4 / off | 29 / 2000 (1.4%) | 23 / 32 |

**Decision:** OSA distance, which is Levenshtein plus adjacent
transposition, so `reqeusts` and `djnago` are one edit. Distance 1 needs a
4+ character name and distance 2 a 9+ character one. Compared with the
literal reading, this halves false positives and slightly improves recall.
When two popular packages are equally close, the more popular one wins.
**Still missed:** suffix variants like `jquery.js` and `nodemailer.js`.
LLM_PATTERN's language-suffix rule covers those when the base is popular.
**Known false positives:** real siblings one edit apart, like `pypdf2`/`pypdf`,
`markdown2`/`markdown` and `motor`/`moto`. That's what the allow-list is for,
and they belong in the evaluation's error discussion.

## D-27 — Popular packages are exempt from LLM_PATTERN
`aws-sdk`, `python-utils` and `google-api-core` match the "generic suffix"
pattern, but they're real and heavily used. Flagging them would mostly teach
users to ignore the signal, so any name on the popular list is skipped.
Scoped npm names are matched on the part after the scope, so
`@acme/smart-logger` is checked as `smart-logger`. The `-py`/`-js`/`-node`
pattern only fires when the base name is itself popular (as the spec says).

## D-28 — How the top-packages list was built
- **PyPI:** the first 1000 rows of Hugo van Kemenade's top-pypi-packages
  dataset (30-day downloads from PyPI's public BigQuery tables; the copy used
  was updated 2026-11-01).
- **npm:** there is no equivalent public ranking, so the list was built from
  npm's own APIs:
  1. Query the registry search API (which reports monthly downloads) across
     about 150 broad keywords.
  2. Keyword search misses packages nobody searches for but everybody
     installs (`inherits`, `brace-expansion`), so the dependency lists of the
     top results were followed and their counts fetched from
     `api.npmjs.org/downloads`.
  3. Repeat until the top 1000 stopped changing much. Round one added 116
     names, round two 34, and rank 1000 sits at about 205 million
     downloads a month.
  4. Add a supplement. A ranking by downloads is dominated by transitive
     dependencies: `cross-env` came out at #1597, and `nodemon`, `mongoose`
     and `bcrypt` weren't in it at all. Those are exactly the names people
     type, and so the names squatters copy. 109 commonly hand-installed
     packages were checked against `api.npmjs.org/downloads`, and the 105
     above 5 million downloads a month were appended after rank 1000.

  Ranks near 1000 are approximate, but every name in the list is genuinely
  popular, which is all a typosquat check needs.

The file records its sources and date. It's committed so the app and tests
work offline (SPEC §7.4). Refreshing it is a manual job; the app itself
never fetches it.

## D-29 — Visual design built for the strict CSP
The CSP from Slice 2 (`default-src 'self'`, no `unsafe-inline`) rules out:
- inline `style` attributes;
- inline scripts;
- Google Fonts and CDNs;
- Tailwind's runtime.

The design system therefore follows these rules:
- **Plain CSS with custom-property tokens** in one file. No new
  dependency, no build step.
- **Bars and meters are SVGs** sized with `width` attributes, which CSP
  allows, instead of inline `style="width:…"`.
- **System font stacks**, so there's no font download and no third-party
  request.
- **Dark mode** through `prefers-color-scheme`, with a manual toggle stored
  in localStorage. A tiny `theme.js` runs in `<head>` before first paint so
  a dark-mode user doesn't get a white flash. It's a separate file, because
  an inline script would be blocked.

**Alternative:** Tailwind with a build step. It would mean adding Node
tooling to a Python project and a dependency that isn't approved, for no
user-visible gain.

## D-30 — Vulnerabilities are checked for one version, not the whole history
The spec didn't say what to ask OSV when the user gives no version. Asking
without one returns every advisory ever filed (checked 2027-01-01):

| Package | No version | Latest version |
|---|---|---|
| django | 341 | 0 |
| next | 84 | 0 |
| requests | 16 | 0 |

`chalk` would even be reported as malicious, because of one compromised
release in 2025. **Decision:**
- A pinned version is checked as given.
- Otherwise the latest release is checked, since that is what an install
  command would fetch.
- A package that doesn't exist, or that npm replaced with a security
  placeholder, is checked without a version. Nothing installable is left, so
  the useful question is whether the name was ever malware.
- With the registry down and no version given, nothing is asked and the
  result is marked incomplete.

**Limitation:** a range such as `django>=3.2` is checked at the latest
release, though an old lock file may hold something older.

## D-31 — Severity: the advisory's label first, then a computed v3 score
OSV gives CVSS vector strings, not scores, and some records have only v4.
GitHub advisories also carry a LOW/MODERATE/HIGH/CRITICAL label, which covers
both, so the label decides. When it is missing, the v3 base score is computed
in `app/services/cvss.py` (about 30 lines, from the public formula) and mapped
to the same labels. A record with neither counts as minor.
**Alternative:** the `cvss` library. Not on the approved list, and only needed
for v4-only records, which GitHub labels anyway.

## D-32 — CWE-506 and npm placeholders count as malicious
The `MAL-` prefix alone misses older malware: `crossenv` and `event-stream`
have only GitHub advisories. Both are tagged CWE-506 (embedded malicious
code), so that tag counts too. So does npm's security placeholder, which
settles the scoring question left open in D-23.

## D-33 — Vulnerability data has its own, stricter cache
OSV answers are kept for 1 hour instead of 24, and an expired answer is never
reused when OSV is down. A stale "no known vulnerabilities" is exactly the
false reassurance this tool should not give. The KEV feed is never cached.
EPSS is republished daily and stays in the normal 24-hour cache.

## D-34 — EPSS batches are limited by rows as well as length
The API returns at most 100 rows by default, while 2000 characters fit about
130 CVE IDs. Batching on length alone would have dropped scores with no error,
so a batch holds at most 100 CVEs.

## D-35 — KEV sync replaces the whole table, but only from a sane feed
The sync also deletes entries CISA has withdrawn. Because that could wipe the
table if the download were cut short, a feed that is empty or whose `count`
doesn't match its contents is refused and the old data is kept.
`last_synced()` lets the UI tell "not listed" from "never synced".

## D-36 — MySQL 8.4 LTS instead of 8.0
MySQL 8.0 reached end of life in April 2026 and gets no more security fixes.
The migration applies unchanged on 8.4, `flask db check` finds no drift, and a
data volume created by 8.0 was upgraded in place without losing rows.
**Alternative:** stay on 8.0 as first specified. Hard to defend in a project
about vulnerable dependencies.

## D-37 — `npx`, `uvx` and `pipx run` count as install commands
They download a package and run it at once, so an invented name does the most
harm there. Only the first argument is a package (or what `--package`, `--from`
or `--spec` names); the rest belongs to the program. Sentences such as "npx lets
you..." are filtered with a short word list.
**Not covered:** `npm create X` and `npm init X`, which rewrite the name to
`create-X`.

## D-38 — Markdown lists are read only when there is nothing better
Bulleted names (`- requests`, `1. **Flask**: web framework`) are read only if
the text has no commands, imports or requires. Most chat answers also contain
bullets like "**Performance**: ...", and reading those next to a real command
would invent packages out of headings, the problem D-15 solved.
**Trade-off:** a list of headings pasted alone is still read as names. A list
doesn't say which registry it means, so the chosen ecosystem decides.

## D-39 — CI actions pinned to commits, updates delayed a week
GitHub Actions are pinned by commit hash because tags can be moved. Dependabot
waits 7 days before proposing a Python or Actions release, since hijacked
releases are usually found within days; security updates are not delayed.
CI also runs the migration on real MySQL, which the SQLite test suite can't
cover (the risk accepted in D-04).

## D-40 — Frontend cut down to what a scan needs
The first design had dashboard tiles, charts, cards, chips, meters and eight
type sizes before there was anything to show in them, and its navigation led to
404 pages. It is replaced by single-column pages, a neutral palette where only
verdicts have colour, and a much smaller set of tokens. The
stylesheet went from 1637 lines to under 700.
- **Results are rows, not cards.** With up to 200 packages, a list sorted worst
  first is quicker to scan. Each row is a `<details>` element, so it opens
  without JavaScript.
- **Verdict counts and the filter are one control**, not two.
- **`light-dark()`** replaces three copies of each theme. It needs a browser
  from mid-2024 or later.
- **The display name field is gone** from registration, because nothing used
  it. The column stays.
- **The static style guide is gone.** It copied markup by hand and would have
  drifted; `flask seed-demo` shows the real pages instead.

**Alternative:** restyle the existing components. That would have kept the
parts nobody needs yet.

## D-41 — SQLite enforces foreign keys
SQLite ignores foreign keys, and so `ON DELETE CASCADE`, unless told otherwise.
They are now switched on for every SQLite connection, so tests and local
development delete related rows the way MySQL does.

## D-42 — What we couldn't check is never "Safe"
Two reasons worth 0 points were added to SPEC §7.2. They don't change a score,
but turn a `SAFE` verdict into `UNKNOWN`:
- `INCOMPLETE`: an OSV, EPSS or KEV lookup that mattered for the package failed,
  or the KEV list was never synced.
- `VERSION_NOT_FOUND`: the package exists, but not in the requested version.
  Found in a live test: `requests==99.0.0` was rated Safe, because no advisory
  mentions a version that was never released.

A package that already scores `CAUTION` or `DANGER` keeps that verdict.
Unknown results show the 0-point reason first, since it explains the verdict.
**Alternative:** give a missing version points of its own. Rejected until the
evaluation shows what weight it deserves.

## D-43 — Scans run inside the request, with a time limit
Registry and download lookups use 8 threads; the worker threads make HTTP calls
only and never touch the database. 200 popular packages take 13 to 20 s. If a
registry hangs, no new lookups start after 45 s and the remaining packages are
`UNKNOWN`. Without that limit, 200 timeouts would hold the request for over
four minutes.
**Alternative:** a job queue. It needs another service and a dependency outside
SPEC §5.

## D-44 — The install command contains only what was checked
It lists packages rated Safe, pinned to the version that was checked and
shell-quoted, because the version text comes from the registry. Packages on the
user's allow-list are left out: a public package with the same name as an
internal one belongs to somebody else (dependency confusion).

## D-45 — Version ranges are checked at the version an install would pick
`datasets>=2.14,<3.0` used to be checked at the latest release, 5.2.0, which the
range forbids. Of 250 ranges with an upper limit, taken from popular PyPI
packages, the latest release was outside 27 (11%). The vulnerability result
differed for 1 of those 27, so this matters for correctness more often than it
changes a verdict.
- PyPI ranges use `packaging`; yanked releases are skipped, as pip does.
- npm ranges use a small parser in `app/services/versions.py`, because no semver
  library is on the approved list. It gave the same answer as npm's own `semver`
  on 6000 random ranges.
- An npm tag such as `next` still falls back to the latest release.

## D-46 — Established packages are not judged by their name
Name similarity alone raises many false alarms. Published work filters them with
package metadata: ConfuGuard reports its false positive rate falling from 80% to
28% that way (arXiv:2502.20528). Here, `TYPOSQUAT` and `LLM_PATTERN` are skipped
for packages at least 365 days old with at least 50,000 downloads a month.

| | Before | After |
|---|---|---|
| Popular legitimate PyPI packages not rated Safe (600, not used for tuning) | 5.0% | 2.2% |
| Confirmed typosquats not rated Safe (129) | 127 | 128 |

- **Both conditions are needed, and the download limit is high on purpose.** At
  10,000 downloads, `loadsh`, a confirmed fake of `lodash` with 36,000 a month,
  would have been trusted.
- **Two-letter typos are now caught from 8 characters, not 9.** That finds 62 of
  72 confirmed typosquats of listed packages instead of 58, and flags 0.75% of
  random PyPI names instead of 0.59%. Going down to 6 finds 3 more but flags 1.75%.

**Limits of this measurement:** the legitimate sample is ranked 1,001 to 15,000 by
downloads, so small legitimate packages are not represented. The limits were
chosen using the same typosquats they are reported on. Most of those packages
have been removed, so they are Danger for not existing. Vulnerability lookups
were left out.

**Sources:** top-pypi-packages (hugovk) and ecosyste-ms/typosquatting-dataset.

## D-47 — `LLM_PATTERN` is under review
It matches 11 of the 206 missing names collected so far (5.3%) and 4.9% of random
PyPI names, so it may not tell invented names from real ones. The collected names
are not labelled yet. The signal keeps its weight for packages that are not
established, and will be decided in the evaluation.

## D-48 — What a CISA or EPSS match does and doesn't say
`pyarrow` 22.0.0 was reported as exploited because it bundles Brotli, which CISA
lists. The finding is correct, but it read as if `pyarrow` itself had been
attacked. The reason now names the product CISA lists, each advisory shows the
version that fixes it, and the results page says that Assay can't tell whether a
package is installed or its affected code is used.
**Known gap:** OSV lists CVE-2026-25087 for `pyarrow` although the advisory text
says the Python package is not affected. Assay repeats what OSV lists.
