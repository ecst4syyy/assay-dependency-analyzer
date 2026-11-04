"""Monthly download counts: pypistats for PyPI, npm's downloads API for npm.

PyPI's own JSON API reports -1 for downloads, so it is no use here.

A missing count is returned as None and the LOW_DOWNLOADS signal is skipped
(DECISIONS D-10). That includes 404s: pypistats only learns about a package
a day or so after its first upload, so "not found" there tells us nothing
about popularity. Both APIs rate-limit by IP; the shared session retries
twice and caches successful answers for 24 hours.
"""

import logging

import requests

from app.services.http import DisallowedHostError, get_session
from app.services.registries import build_url

log = logging.getLogger(__name__)

PYPISTATS_URL = "https://pypistats.org/api/packages/{name}/recent"
NPM_DOWNLOADS_URL = "https://api.npmjs.org/downloads/point/last-month/{name}"


def monthly_downloads(ecosystem, name):
    if ecosystem == "pypi":
        return _get_count(PYPISTATS_URL, ecosystem, name, _pypistats_count)
    if ecosystem == "npm":
        return _get_count(NPM_DOWNLOADS_URL, ecosystem, name, _npm_count)
    raise ValueError(f"unknown ecosystem {ecosystem!r}")


def _get_count(template, ecosystem, name, extract):
    # pypistats only knows PEP 503 names ("flask-sqlalchemy", not
    # "Flask_SQLAlchemy"). Names from the parser are already normalised.
    url = build_url(template, ecosystem, name)
    try:
        response = get_session().get(url)
    except (requests.RequestException, DisallowedHostError) as exc:
        log.warning("Download count for %s/%s failed: %s", ecosystem, name, type(exc).__name__)
        return None
    if response.status_code != 200:
        if response.status_code != 404:
            log.warning("Download count for %s/%s: HTTP %s", ecosystem, name, response.status_code)
        return None
    try:
        return extract(response.json())
    except (ValueError, TypeError, KeyError, AttributeError):
        log.warning("Download count for %s/%s: unexpected response", ecosystem, name)
        return None


def _pypistats_count(body):
    # {"data": {"last_day": 1, "last_month": 30, "last_week": 7}, "package": "x", ...}
    return _non_negative_int(body["data"]["last_month"])


def _npm_count(body):
    # {"downloads": 123, "start": "...", "end": "...", "package": "x"}
    return _non_negative_int(body["downloads"])


def _non_negative_int(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value
