# Assay: Checking AI-Suggested Software Packages

[![CI](https://github.com/ecst4syyy/assay-dependency-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/ecst4syyy/assay-dependency-analyzer/actions/workflows/ci.yml)

## Abstract

AI coding assistants sometimes recommend packages that don't exist. An attacker
can register one of those names and wait for someone to install it, an attack
known as *slopsquatting*. Assay is a Flask web application that checks PyPI and
npm packages before they are installed. For each package it looks at whether it
exists, whether its name resembles a popular package, how established it is, and
whether it has known vulnerabilities. Every verdict is shown with the reasons
and scores behind it.

This is a student coursework project and is still in development.

## 1. Background

Spracklen et al. [1] generated 576,000 code samples with 16 language models. On
average, at least 5.2% of the packages suggested by commercial models and 21.7%
of those suggested by open-source models did not exist. This project treats
slopsquatting as a plausible risk, not as a confirmed wave of attacks.

Packages that do exist can also be unsafe. They may be malicious, abandoned, or
affected by a vulnerability that attackers already use.

## 2. Objectives

1. Extract package names from AI answers, source code and dependency files.
2. Detect packages that don't exist, imitate popular names or are reported as
   malicious.
3. Report known vulnerabilities and how likely they are to be exploited.
4. Explain each verdict so that the user can judge it.
5. Measure how accurate the verdicts are on a labelled set of packages.

## 3. Method

The user pastes text, uploads a `requirements.txt` or `package.json`, or enters
a single package. Assay then collects evidence from public sources:

| Check | Source |
|---|---|
| Existence, age, releases, source repository | PyPI and npm registries |
| Monthly downloads | pypistats and npm |
| Similarity to popular names | Local list of popular packages |
| Vulnerabilities and malware reports | OSV [2] |
| Likelihood of exploitation | EPSS [3] |
| Known exploitation | CISA KEV catalogue [4] |

Each warning sign adds a fixed number of points. A package that doesn't exist
scores 100, for example, and one with fewer than 1,000 downloads a month scores
20. The total gives the verdict:

| Score | Verdict |
|---|---|
| 0 to 24 | Safe |
| 25 to 59 | Caution |
| 60 or more | Danger |

If a check fails and nothing else raises a warning, the verdict is Unknown, never
Safe. All weights are listed in section 7.2 of the [specification](SPEC.md).

## 4. Implementation

Assay uses Python, Flask, SQLAlchemy and MySQL 8.4, and runs in Docker. Pages are
rendered on the server with Jinja2.

| Path | Contents |
|---|---|
| `app/services/` | Parser, registry clients, name checks, scoring and scanner |
| `app/blueprints/` | Web pages and routes |
| `app/models/` | Database models |
| `tests/` | Unit, integration and security tests |
| `docs/` | [Design decisions](docs/DECISIONS.md), [threat model](docs/threat-model.md) and [changelog](docs/CHANGELOG.md) |

**Current state:** user accounts, scanning, results and scan history work. The
REST API, allow-list page, admin pages and evaluation are not finished.

## 5. Installation

Docker with Compose is required.

```sh
cp .env.example .env
# Replace every value in .env. This prints a suitable secret:
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up --build
```

Open <http://127.0.0.1:5000> and create an account. For a demo account with
sample scans, run:

```sh
docker compose exec app flask seed-demo
```

The CISA list is loaded at startup. To refresh it, run
`docker compose exec app flask sync-kev`, ideally once a day.

If you have a data volume from MySQL 8.0, back it up first. Version 8.4 upgrades
it on first start, and this can't be undone.

## 6. Testing

The tests need Python 3.11 or newer. They use simulated responses, so they run
without a network connection or MySQL.

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest
```

The security tests cover access control, cross-site request forgery, script
injection, rate limiting and requests to unapproved hosts.

## 7. Evaluation

The evaluation is planned. It will use about 100 labelled packages: 50
well-known, 25 risky or deprecated, and 25 that AI assistants invented.
Precision, recall and F1 will be reported for the Danger verdict, along with a
confusion matrix.

## 8. Ethics

- Assay reads metadata only. It never downloads, installs or runs a package.
- No invented package name is registered on any registry.
- Security testing is limited to a local copy of Assay.
- Invented names collected for the evaluation are not published, because
  attackers could register them.

## 9. Limitations

- A Safe verdict means that no check found a problem. It is not a guarantee.
- Only PyPI and npm are supported.
- Dependencies of the listed packages are not checked, and source code is not
  analysed.
- A private company package looks the same as an invented one unless the user
  has marked it as internal. The page for doing that is not finished.

## References

1. J. Spracklen, R. Wijewickrama, A. H. M. N. Sakib, A. Maiti, B. Viswanath and
   M. Jadliwala, "We Have a Package for You! A Comprehensive Analysis of Package
   Hallucinations by Code Generating LLMs," USENIX Security Symposium, 2025.
   [arXiv:2406.10279](https://arxiv.org/abs/2406.10279)
2. OSV, Open Source Vulnerabilities database. <https://osv.dev>
3. FIRST, Exploit Prediction Scoring System. <https://www.first.org/epss/>
4. CISA, Known Exploited Vulnerabilities Catalog.
   <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
