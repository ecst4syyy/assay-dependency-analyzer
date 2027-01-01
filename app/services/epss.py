"""EPSS: how likely a CVE is to be exploited in the next 30 days (0 to 1).

The API has two limits. The cve parameter may hold at most 2000 characters,
and a response holds at most 100 rows unless asked otherwise. 2000 characters
fit about 130 CVE IDs, so batching on length alone would quietly lose scores.
"""

import logging
from dataclasses import dataclass, field

import requests

from app.services.http import DisallowedHostError, get_session
from app.services.osv import CVE_RE

log = logging.getLogger(__name__)

EPSS_URL = "https://api.first.org/data/v1/epss"
MAX_PARAM_LENGTH = 2000
MAX_ROWS = 100


@dataclass(frozen=True)
class EpssScore:
    score: float
    percentile: float | None


@dataclass
class EpssLookup:
    scores: dict[str, EpssScore] = field(default_factory=dict)
    # CVEs we failed to ask about. Not the same as having no score: a CVE that
    # is in neither place simply hasn't been scored by FIRST yet.
    unchecked: set[str] = field(default_factory=set)


def fetch_scores(cve_ids):
    result = EpssLookup()
    wanted = sorted({c for c in cve_ids if CVE_RE.fullmatch(c)})
    for batch in _batches(wanted):
        rows = _fetch_batch(batch)
        if rows is None:
            result.unchecked.update(batch)
            continue
        asked = set(batch)
        for row in rows:
            cve = row.get("cve") if isinstance(row, dict) else None
            if cve not in asked:
                continue
            score = _probability(row.get("epss"))
            if score is None:
                result.unchecked.add(cve)
            else:
                result.scores[cve] = EpssScore(score, _probability(row.get("percentile")))
    return result


def _batches(cve_ids):
    batch, length = [], 0
    for cve in cve_ids:
        added = len(cve) + (1 if batch else 0)  # the comma counts too
        if batch and (len(batch) >= MAX_ROWS or length + added > MAX_PARAM_LENGTH):
            yield batch
            batch, length, added = [], 0, len(cve)
        batch.append(cve)
        length += added
    if batch:
        yield batch


def _fetch_batch(batch):
    try:
        # Scores are republished once a day, so the normal 24 h cache fits.
        response = get_session().get(f"{EPSS_URL}?cve={','.join(batch)}")
    except (requests.RequestException, DisallowedHostError) as exc:
        log.warning("EPSS lookup of %d CVEs failed: %s", len(batch), type(exc).__name__)
        return None
    if response.status_code != 200:
        log.warning("EPSS lookup of %d CVEs: HTTP %s", len(batch), response.status_code)
        return None
    try:
        rows = response.json()["data"]
    except (ValueError, KeyError, TypeError):
        rows = None
    if not isinstance(rows, list):
        log.warning("EPSS lookup of %d CVEs: unexpected response", len(batch))
        return None
    return rows


def _probability(value):
    """The API sends numbers as strings ("0.206080000")."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if 0 <= number <= 1 else None  # also rejects NaN
