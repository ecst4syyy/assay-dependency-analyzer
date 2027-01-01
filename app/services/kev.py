"""CISA's Known Exploited Vulnerabilities list.

`flask sync-kev` copies the whole feed into kev_entries once a day. Scans only
ever read that table; they never contact CISA.
"""

import logging
from dataclasses import dataclass
from datetime import date

import requests
from flask import current_app
from requests_cache import DO_NOT_CACHE

from app.extensions import db
from app.models import KevEntry
from app.models.types import utcnow
from app.services.http import DisallowedHostError, get_vuln_session
from app.services.osv import CVE_RE

log = logging.getLogger(__name__)

LOOKUP_CHUNK = 500


class KevSyncError(RuntimeError):
    """The feed couldn't be fetched or looked wrong. The table is untouched."""


@dataclass(frozen=True)
class KevSyncResult:
    added: int
    updated: int
    removed: int
    skipped: int


def sync():
    """Make kev_entries match today's feed. All or nothing, safe to repeat."""
    wanted, skipped = _parse_feed(_download())

    existing = {row.cve_id: row for row in db.session.execute(db.select(KevEntry)).scalars()}
    added = updated = removed = 0
    now = utcnow()
    for cve_id, values in wanted.items():
        row = existing.pop(cve_id, None)
        if row is None:
            row = KevEntry(cve_id=cve_id)
            db.session.add(row)
            added += 1
        else:
            updated += 1
        for column, value in values.items():
            setattr(row, column, value)
        row.synced_at = now  # also on unchanged rows, so last_synced() is honest
    for row in existing.values():  # CISA occasionally withdraws an entry
        db.session.delete(row)
        removed += 1
    db.session.commit()

    result = KevSyncResult(added, updated, removed, skipped)
    log.info("KEV synced: %s", result)
    return result


def find_listed(cve_ids):
    """Return {cve_id: KevEntry} for the given CVEs that are on the list."""
    wanted = sorted(set(cve_ids))
    found = {}
    for start in range(0, len(wanted), LOOKUP_CHUNK):
        chunk = wanted[start : start + LOOKUP_CHUNK]
        rows = db.session.execute(db.select(KevEntry).where(KevEntry.cve_id.in_(chunk))).scalars()
        found.update((row.cve_id, row) for row in rows)
    return found


def last_synced():
    """When the list was last refreshed. None means never, so an empty
    find_listed() says nothing about whether a CVE is being exploited."""
    return db.session.execute(db.select(db.func.max(KevEntry.synced_at))).scalar_one()


def _download():
    try:
        response = get_vuln_session().get(
            current_app.config["KEV_FEED_URL"], expire_after=DO_NOT_CACHE
        )
    except (requests.RequestException, DisallowedHostError) as exc:
        raise KevSyncError(f"download failed ({type(exc).__name__})") from exc
    if response.status_code != 200:
        raise KevSyncError(f"CISA returned HTTP {response.status_code}")
    try:
        return response.json()
    except ValueError as exc:
        raise KevSyncError("the feed is not valid JSON") from exc


def _parse_feed(data):
    entries = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        raise KevSyncError("the feed has no vulnerabilities")
    # The feed states its own size. A mismatch means a cut-off or altered
    # file, and syncing that would delete real entries.
    if data.get("count") != len(entries):
        raise KevSyncError("the feed's entry count does not match its contents")

    wanted, skipped = {}, 0
    for entry in entries:
        cve_id = entry.get("cveID") if isinstance(entry, dict) else None
        if not isinstance(cve_id, str) or not CVE_RE.fullmatch(cve_id) or len(cve_id) > 32:
            skipped += 1
            continue
        wanted[cve_id] = {
            "vendor_project": _text(entry.get("vendorProject"), 255),
            "product": _text(entry.get("product"), 255),
            "vulnerability_name": _text(entry.get("vulnerabilityName"), 500),
            "date_added": _date(entry.get("dateAdded")),
            "due_date": _date(entry.get("dueDate")),
            "ransomware_use": entry.get("knownRansomwareCampaignUse") == "Known",
        }
    if not wanted:
        raise KevSyncError("the feed has no valid CVE IDs")
    return wanted, skipped


def _text(value, limit):
    if not isinstance(value, str):
        return None
    return " ".join(value.split())[:limit] or None


def _date(value):
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        return None
