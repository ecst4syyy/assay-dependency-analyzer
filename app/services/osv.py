"""Known vulnerabilities and malicious-package reports from OSV.

Two steps: one batch query returns advisory IDs for every package in a scan,
then each ID is looked up once for its details.

Which version is asked about matters a lot. Without a version, OSV returns
every advisory ever filed (341 for django, none of which affect the current
release), so build_query() picks the version the user would actually get.

Failures are never silent. A result with complete=False means "we could not
check everything" and must not be shown as "no known vulnerabilities".
"""

import logging
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace

import requests

from app.services import cvss, versions
from app.services.http import DisallowedHostError, get_vuln_session
from app.services.parser import is_valid_name, normalise_name
from app.services.registries import InvalidPackageName

log = logging.getLogger(__name__)

BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
MAX_BATCH = 1000
MAX_PAGES = 5
DETAIL_WORKERS = 8  # an old django pin alone has dozens of advisories to fetch
MAX_SUMMARY = 500

OSV_ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm"}
# IDs come back from OSV and go into a URL, so they're checked like names are.
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
# CWE-506 is "Embedded Malicious Code". Older malware such as crossenv and
# event-stream has a GitHub advisory with this tag but no MAL- record.
MALICIOUS_CWE = "CWE-506"
SEVERITIES = ("LOW", "MODERATE", "HIGH", "CRITICAL")


@dataclass(frozen=True)
class OsvQuery:
    ecosystem: str
    name: str
    version: str | None  # None: ask for every advisory ever filed


@dataclass(frozen=True)
class AdvisoryInfo:
    osv_id: str
    cve_ids: tuple[str, ...] = ()
    is_malicious: bool = False
    severity: str | None = None
    cvss_score: float | None = None
    summary: str | None = None
    fixed_version: str | None = None  # first release after the checked one without the flaw

    @property
    def cve_id(self):
        return self.cve_ids[0] if self.cve_ids else None

    @property
    def is_severe(self):
        return self.severity in ("HIGH", "CRITICAL")


@dataclass(frozen=True)
class OsvResult:
    advisories: tuple[AdvisoryInfo, ...] = ()
    complete: bool = True


def build_query(ref, info):
    """Decide what to ask OSV about one package, or None if we can't ask usefully.

    `ref` is the parser's PackageRef, `info` the registry's PackageInfo.
    """
    if info.exists is False or info.security_holder:
        # Nothing installable is left, so the full history is the right
        # question: was this name ever reported as malware?
        return OsvQuery(ref.ecosystem, ref.name, None)
    version = ref.version or info.latest_version
    if version is None:
        # Registry down and no version given. An unversioned query would
        # blame the package for issues fixed years ago.
        return None
    return OsvQuery(ref.ecosystem, ref.name, version)


def is_malicious(info, result):
    """Reported as malware by an advisory, or taken down and replaced by npm."""
    return info.security_holder or any(a.is_malicious for a in result.advisories)


def check_packages(queries):
    """Look up many packages at once. Returns one OsvResult per query, in order.

    A None query (see build_query) comes back as an incomplete, empty result.
    """
    ids = [[] for _ in queries]
    complete = [query is not None for query in queries]

    pending = []
    for position, query in enumerate(queries):
        if query is not None:
            pending.append((position, _query_body(query)))
    for _ in range(MAX_PAGES):
        if not pending:
            break
        next_pending = []
        for start in range(0, len(pending), MAX_BATCH):
            chunk = pending[start : start + MAX_BATCH]
            results = _post_batch([body for _, body in chunk])
            for index, (position, body) in enumerate(chunk):
                entry = _read_entry(results[index]) if results is not None else None
                if entry is None:
                    complete[position] = False
                    continue
                found, token = entry
                ids[position].extend(found)
                if token:
                    next_pending.append((position, {**body, "page_token": token}))
        pending = next_pending
    for position, _ in pending:  # still more pages than we're willing to read
        complete[position] = False

    # Packages in one scan often share advisories; fetch each only once.
    records = _fetch_records({osv_id for found in ids for osv_id in found})

    output = []
    for position, found in enumerate(ids):
        advisories = []
        for osv_id in dict.fromkeys(found):
            record = records[osv_id]
            if record is None:
                # We know the advisory exists even though its details didn't
                # load, so keep it, unscored.
                complete[position] = False
                advisories.append((AdvisoryInfo(osv_id, is_malicious=_is_mal_id(osv_id)), ()))
            elif not record.get("withdrawn"):
                advisories.append(_parse_record(osv_id, record, queries[position]))
        output.append(OsvResult(_merge_aliases(advisories), complete[position]))
    return output


def _query_body(query):
    if not is_valid_name(query.ecosystem, query.name):
        raise InvalidPackageName(query.name)
    body = {"package": {"ecosystem": OSV_ECOSYSTEMS[query.ecosystem], "name": query.name}}
    if query.version:
        body["version"] = query.version
    return body


def _post_batch(bodies):
    """Return the results list, or None if the whole batch failed."""
    data = _request_json(get_vuln_session(), "POST", BATCH_URL, json={"queries": bodies})
    results = data.get("results") if data else None
    if not isinstance(results, list) or len(results) != len(bodies):
        log.warning("OSV batch of %d gave no usable results", len(bodies))
        return None
    return results


def _read_entry(entry):
    """One package's slot in a batch response -> (ids, next page token), or None."""
    if not isinstance(entry, dict):
        return None
    vulns = entry.get("vulns") or []
    if not isinstance(vulns, list):
        return None
    found = []
    for vuln in vulns:
        osv_id = vuln.get("id") if isinstance(vuln, dict) else None
        if not isinstance(osv_id, str) or not ID_RE.fullmatch(osv_id):
            return None
        found.append(osv_id)
    return found, entry.get("next_page_token")


def _fetch_records(osv_ids):
    """{id: record, or None if it didn't load}"""
    if not osv_ids:
        return {}
    session = get_vuln_session()  # looked up here: worker threads have no app context
    ordered = sorted(osv_ids)
    with ThreadPoolExecutor(max_workers=DETAIL_WORKERS) as pool:
        records = pool.map(
            lambda osv_id: _request_json(session, "GET", VULN_URL.format(id=osv_id)), ordered
        )
        return dict(zip(ordered, records, strict=True))


def _request_json(session, method, url, **kwargs):
    try:
        response = session.request(method, url, **kwargs)
    except (requests.RequestException, DisallowedHostError) as exc:
        log.warning("OSV %s failed: %s", url, type(exc).__name__)
        return None
    if response.status_code != 200:
        log.warning("OSV %s returned HTTP %s", url, response.status_code)
        return None
    try:
        data = response.json()
    except ValueError:
        log.warning("OSV %s returned something that isn't JSON", url)
        return None
    return data if isinstance(data, dict) else None


def _parse_record(osv_id, record, query):
    """-> (AdvisoryInfo, aliases). Odd fields are ignored, not fatal."""
    aliases = [a for a in _list(record.get("aliases")) if isinstance(a, str)]
    extra = _dict(record.get("database_specific"))

    label = extra.get("severity")
    label = label.upper() if isinstance(label, str) else None
    vectors = [_dict(s).get("score") for s in _list(record.get("severity"))]
    scores = [s for s in map(cvss.base_score, vectors) if s is not None]
    score = max(scores) if scores else None
    if label not in SEVERITIES:
        label = _label_for(score)

    text = record.get("summary") or record.get("details")
    summary = " ".join(text.split())[:MAX_SUMMARY] if isinstance(text, str) else None

    advisory = AdvisoryInfo(
        osv_id=osv_id,
        cve_ids=tuple(dict.fromkeys(i for i in [osv_id, *aliases] if CVE_RE.fullmatch(i))),
        is_malicious=_is_mal_id(osv_id) or MALICIOUS_CWE in _list(extra.get("cwe_ids")),
        severity=label,
        cvss_score=score,
        summary=summary or None,
        fixed_version=_fixed_version(record, query),
    )
    return advisory, tuple(aliases)


def _fixed_version(record, query):
    """The lowest fix above the version we asked about. With several release
    lines (3.2.x and 4.0.x), that is the smallest upgrade that helps."""
    current = versions.sort_key(query.ecosystem, query.version) if query.version else None
    if current is None:
        return None
    fixes = {}
    for affected in map(_dict, _list(record.get("affected"))):
        package = _dict(affected.get("package"))
        name = package.get("name")
        if package.get("ecosystem") != OSV_ECOSYSTEMS[query.ecosystem] or not (
            isinstance(name, str) and normalise_name(query.ecosystem, name) == query.name
        ):
            continue  # one record often covers several packages
        for entry in map(_dict, _list(affected.get("ranges"))):
            if entry.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue  # git commit hashes
            for event in map(_dict, _list(entry.get("events"))):
                fixed = event.get("fixed")
                if isinstance(fixed, str) and len(fixed) <= 64:
                    key = versions.sort_key(query.ecosystem, fixed)
                    if key is not None and key > current:
                        fixes[key] = fixed
    return fixes[min(fixes)] if fixes else None


def _merge_aliases(pairs):
    """Collapse records that describe the same issue.

    OSV often returns both a GHSA and a PYSEC record for one CVE. The GHSA
    one is kept because it carries the severity label; anything only the other
    record knows is copied over.
    """
    groups = []  # [all known ids, advisory]
    for advisory, aliases in sorted(pairs, key=lambda p: _preference(p[0].osv_id)):
        names = {advisory.osv_id, *aliases}
        group = next((g for g in groups if g[0] & names), None)
        if group is None:
            groups.append([names, advisory])
            continue
        kept = group[1]
        group[0] |= names
        group[1] = replace(
            kept,
            cve_ids=tuple(dict.fromkeys(kept.cve_ids + advisory.cve_ids)),
            is_malicious=kept.is_malicious or advisory.is_malicious,
            severity=kept.severity or advisory.severity,
            cvss_score=advisory.cvss_score if kept.cvss_score is None else kept.cvss_score,
            summary=kept.summary or advisory.summary,
            fixed_version=kept.fixed_version or advisory.fixed_version,
        )
    return tuple(advisory for _, advisory in groups)


def _preference(osv_id):
    prefix = osv_id.split("-", 1)[0]
    return ({"MAL": 0, "GHSA": 1}.get(prefix, 2), osv_id)


def _label_for(score):
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    return "MODERATE" if score >= 4.0 else "LOW"


def _is_mal_id(osv_id):
    return osv_id.startswith("MAL-")


def _list(value):
    return value if isinstance(value, list) else []


def _dict(value):
    return value if isinstance(value, dict) else {}
