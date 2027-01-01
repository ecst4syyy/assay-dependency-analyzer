# Assay

[![CI](https://github.com/ecst4syyy/assay-dependency-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/ecst4syyy/assay-dependency-analyzer/actions/workflows/ci.yml)

AI assistants sometimes suggest packages that don't exist. If someone registers
one of those names, the next person to copy the install command runs their code.
This is called *slopsquatting*. It is a measured and plausible risk rather than
a confirmed wave of attacks.

Assay is a Flask web app that takes pasted code, a `requirements.txt` or a
`package.json`, and checks every PyPI and npm package in it:

- **Does it exist?** Looked up on the real registry.
- **Does the name look off?** One or two letters from a popular package, or
  shaped like a name an AI model would invent.
- **Is it trustworthy?** Age, number of releases, downloads, public source.
- **Is it vulnerable?** Advisories and malware reports from OSV, exploit
  likelihood from EPSS, and CISA's known-exploited list.

Every verdict lists the signals behind it and their weights. There is no hidden
scoring.

## Status

In development. Accounts, the parser, the registry clients, the name checks and
the vulnerability lookups are built and tested. The results and history pages
work with sample data. The scanner that connects it all, the REST API, the
allow-list and the admin pages are not finished yet, so **you can't run a scan
from the browser at the moment**. Progress is in [docs/CHANGELOG.md](docs/CHANGELOG.md).

## Run it

You need Docker with Compose.

```sh
cp .env.example .env
# Replace every value in .env. This prints a suitable secret:
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up --build
```

Open <http://127.0.0.1:5000>. Migrations, the popular-package list and the CISA
list load at startup. MySQL is not reachable from outside the containers.

To look around with sample data, create a demo login:

```sh
docker compose exec app flask seed-demo
```

Refresh the CISA list once a day, for example from the host's crontab:

```
15 6 * * * cd /path/to/assay && docker compose exec -T app flask sync-kev
```

**Upgrading from MySQL 8.0:** the 8.4 container upgrades an existing data volume
the first time it starts, and this can't be undone. Back it up first if you need
the data.

## Develop

Python 3.11 or newer. The tests need no network and no MySQL.

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/black --check . && .venv/bin/bandit -r app
```

| Path | What's there |
|---|---|
| `app/services/` | Parser, registry clients, name checks, OSV, EPSS and KEV |
| `app/blueprints/` | Pages and API routes |
| `tests/` | `unit`, `integration` and `security` suites |
| `docs/DECISIONS.md` | Why things are the way they are |
| `docs/threat-model.md` | Threats, controls and the tests that cover them |
| `SPEC.md` | Full specification |

## Rules this project keeps

- It reads metadata only. It never downloads, installs, unpacks or runs a
  package.
- It never registers a package name on any registry, not even as a placeholder.
- Security testing is only done against a local copy of Assay.
- Hallucinated names found during evaluation are not published, because a list
  of them would help attackers choose what to register.
- Upstream APIs are cached, retried sparingly and sent an identifying
  User-Agent.

## Limitations

- **A SAFE verdict is not a guarantee.** It means none of the checks found a
  problem.
- Only PyPI and npm are covered, and only the packages you list, not their
  dependencies.
- Package source code is not analysed.
- A private company package looks the same as an invented one. The planned
  allow-list is for that.
- Without an exact version, vulnerabilities are checked for the latest release.
