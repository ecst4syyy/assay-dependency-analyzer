"""Run one scan: look every package up, score it, and store the result.

Lookups happen in a small thread pool, because 200 packages one after another
would take minutes. Worker threads only make HTTP calls; all database work
stays on the request's own thread.
"""

import hashlib
import logging
import time
from concurrent.futures import ThreadPoolExecutor

from flask import current_app

from app.extensions import db
from app.models import Advisory, AllowlistEntry, Finding, Scan, Signal
from app.models.types import utcnow
from app.services import downloads, epss, kev, osv, registries, versions
from app.services.scoring import Evidence, assess, is_established
from app.services.typosquat import find_typosquat, llm_patterns, load_popular

log = logging.getLogger(__name__)

LOOKUP_WORKERS = 8
# When a registry hangs, every lookup waits for its timeout. Past this point no
# new ones are started, and the packages left over are reported as unknown.
LOOKUP_BUDGET = 45  # seconds
SEVERITY_ORDER = ("safe", "unknown", "caution", "danger")


def run_scan(user_id, input_type, raw_input, packages, label=None):
    """Check `packages` (PackageRefs) and return the stored Scan.

    `raw_input` is bytes. Only its hash is kept. If something unexpected goes
    wrong the scan is stored as failed rather than left pending.
    """
    scan = Scan(
        user_id=user_id,
        input_type=input_type,
        input_hash=hashlib.sha256(raw_input).hexdigest(),
        source_label=label[:255] if label else None,
        package_count=len(packages),
    )
    db.session.add(scan)
    db.session.commit()
    scan_id = scan.id

    try:
        findings = check(user_id, packages)
        scan.findings = findings
        scan.worst_verdict = max((f.verdict for f in findings), key=SEVERITY_ORDER.index)
        scan.status = "complete"
        scan.completed_at = utcnow()
        db.session.commit()
    except Exception:  # noqa: BLE001 whatever it was, the scan must not stay pending
        log.exception("Scan %s failed", scan_id)
        db.session.rollback()
        scan = db.session.get(Scan, scan_id)
        scan.status = "failed"
        db.session.commit()
    return scan


def check(user_id, packages):
    """Look up and score packages. Returns unsaved Findings, in input order."""
    popular = {eco: load_popular(eco) for eco in {p.ecosystem for p in packages}}
    internal = _allowlist(user_id)
    db.session.commit()  # don't hold a database connection during the lookups

    looked_up = _look_up(packages)
    resolved = [_resolve(p, info) for p, (info, _) in zip(packages, looked_up, strict=True)]
    queries = [
        osv.build_query(p._replace(version=version), info)
        for p, (info, _), (version, _) in zip(packages, looked_up, resolved, strict=True)
    ]
    reports = osv.check_packages(queries)

    flaws = [[a for a in r.advisories if not a.is_malicious] for r in reports]
    cves = {cve for advisories in flaws for a in advisories for cve in a.cve_ids}
    scores = epss.fetch_scores(cves)
    listed = kev.find_listed(cves)
    kev_ready = not cves or kev.last_synced() is not None
    if not kev_ready:
        log.warning("KEV list has never been synced; run `flask sync-kev`")

    now = utcnow()
    findings = []
    for ref, (info, count), (_, missing), query, report, own in zip(
        packages, looked_up, resolved, queries, reports, flaws, strict=True
    ):
        own_cves = {cve for a in own for cve in a.cve_ids}
        known = [scores.scores[c].score for c in own_cves if c in scores.scores]
        names = popular[ref.ecosystem]
        typosquat = None
        if not is_established(info, count, now):
            typosquat = find_typosquat(ref.name, names)
        exploited = next((listed[c] for c in sorted(own_cves) if c in listed), None)
        result = assess(
            Evidence(
                info=info,
                now=now,
                osv=report,
                downloads=count,
                typosquat=typosquat,
                patterns=tuple(llm_patterns(ref.name, names)),
                max_epss=max(known, default=None),
                kev_listed=exploited is not None,
                kev_product=_kev_product(exploited),
                exploit_data_complete=not own_cves
                or (kev_ready and own_cves.isdisjoint(scores.unchecked)),
                missing_version=missing,
                allowlisted=(ref.ecosystem, ref.name) in internal,
            )
        )
        findings.append(
            Finding(
                ecosystem=ref.ecosystem,
                name=ref.name,
                requested_version=ref.version or ref.wanted,
                checked_version=query.version if query else None,
                exists_flag=info.exists,
                first_published=info.first_published,
                latest_published=info.latest_published,
                release_count=info.release_count,
                monthly_downloads=count,
                repo_url=info.repo_url,
                summary=info.summary,
                suggestion=typosquat.target if typosquat else None,
                score=result.score,
                verdict=result.verdict,
                signals=[
                    Signal(code=r.code, weight=r.weight, explanation=r.explanation)
                    for r in result.reasons
                ],
                advisories=[_advisory(a, scores.scores, listed) for a in report.advisories],
            )
        )
    return findings


def _resolve(ref, info):
    """(version to check or None for the latest, what was asked for if it doesn't exist)"""
    if ref.version:
        missing = registries.has_version(info, ref.version) is False
        return ref.version, ref.version if missing else None
    if ref.wanted and info.exists:
        try:
            version = versions.newest_match(info, ref.wanted)
        except versions.UnreadableRange:
            return None, None  # an npm tag, say; the latest release is the best guess
        return version, None if version else ref.wanted
    return None, None


def _kev_product(entry):
    if entry is None or not entry.product:
        return None
    if not entry.vendor_project or entry.vendor_project.lower() in entry.product.lower():
        return entry.product
    return f"{entry.vendor_project} {entry.product}"


def _look_up(packages):
    """[(PackageInfo, monthly downloads or None)] in the same order."""
    if not packages:
        return []
    app = current_app._get_current_object()
    deadline = time.monotonic() + LOOKUP_BUDGET

    def one(ref):
        if time.monotonic() > deadline:
            return registries.PackageInfo(ref.ecosystem, ref.name, exists=None), None
        with app.app_context():
            info = registries.fetch(ref.ecosystem, ref.name)
            if not info.exists or info.security_holder or time.monotonic() > deadline:
                return info, None  # not needed, or no time left for it
            return info, downloads.monthly_downloads(ref.ecosystem, ref.name)

    with ThreadPoolExecutor(max_workers=LOOKUP_WORKERS) as pool:
        return list(pool.map(one, packages))


def _allowlist(user_id):
    rows = db.session.execute(
        db.select(AllowlistEntry.ecosystem, AllowlistEntry.name).filter_by(user_id=user_id)
    )
    return {(ecosystem, name) for ecosystem, name in rows}


def _advisory(a, scores, listed):
    # With several CVEs, show the one most likely to be exploited.
    best = max(
        a.cve_ids,
        key=lambda c: (c in listed, scores[c].score if c in scores else -1),
        default=None,
    )
    epss_score = scores.get(best)
    return Advisory(
        osv_id=a.osv_id,
        cve_id=best,
        is_malicious=a.is_malicious,
        severity=a.severity,
        cvss_score=a.cvss_score,
        epss_score=epss_score.score if epss_score else None,
        epss_percentile=epss_score.percentile if epss_score else None,
        kev_listed=best in listed,
        summary=a.summary,
        fixed_version=a.fixed_version,
    )
