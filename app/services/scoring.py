"""Turn what we know about one package into a score, a verdict and the reasons.

Pure functions: no database, no network, no clock. Everything arrives in an
Evidence object, so every rule can be tested on its own. Codes, weights and
thresholds are SPEC §7.2 and §7.3; open questions were settled in DECISIONS
D-10, D-30 to D-32 and D-42.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from app.services.osv import OsvResult, is_malicious
from app.services.registries import PackageInfo
from app.services.typosquat import PatternMatch, TyposquatMatch

CAUTION_FROM = 25
DANGER_FROM = 60

VERY_NEW = timedelta(days=30)
NEW = timedelta(days=180)
FEW_DOWNLOADS = 1000
HIGH_EPSS = 0.10

REGISTRY_NAMES = {"pypi": "PyPI", "npm": "npm"}


@dataclass(frozen=True)
class Reason:
    code: str
    weight: int
    explanation: str


@dataclass(frozen=True)
class Evidence:
    info: PackageInfo
    now: datetime
    osv: OsvResult = OsvResult()
    downloads: int | None = None  # None: we don't know
    typosquat: TyposquatMatch | None = None
    patterns: tuple[PatternMatch, ...] = ()
    max_epss: float | None = None
    kev_listed: bool = False
    # False if an EPSS or KEV lookup that mattered for this package failed.
    exploit_data_complete: bool = True
    allowlisted: bool = False
    # The version the user asked for, if the registry doesn't have it.
    missing_version: str | None = None


@dataclass(frozen=True)
class Assessment:
    score: int
    verdict: str
    reasons: tuple[Reason, ...]


def assess(e):
    malicious = is_malicious(e.info, e.osv)
    complete = e.osv.complete and e.exploit_data_complete
    checked = complete and not e.missing_version

    reasons = [
        *_existence(e),
        *_vulnerabilities(e, malicious),
        *_name(e),
        *_reputation(e),
    ]
    if e.allowlisted:
        reasons.append(Reason("ALLOWLISTED", -1000, "You marked this as an internal package."))
    elif not complete and not e.info.unknown:
        # A package we couldn't look up at all already says so.
        reasons.append(
            Reason("INCOMPLETE", 0, "Known vulnerabilities could not be fully checked. Try again.")
        )

    score = sum(r.weight for r in reasons)
    return Assessment(score, _verdict(e, score, malicious, checked), tuple(reasons))


def _verdict(e, score, malicious, checked):
    if e.allowlisted:
        return "safe"
    if malicious:
        return "danger"  # decisive even when the registry is down
    if e.info.unknown:
        return "unknown"
    if score >= DANGER_FROM:
        return "danger"
    if score >= CAUTION_FROM:
        return "caution"
    # Missing vulnerability data, or a version that isn't there, never turns into
    # a clean bill of health.
    return "safe" if checked else "unknown"


def _existence(e):
    info = e.info
    registry = REGISTRY_NAMES[info.ecosystem]
    if info.unknown:
        yield Reason("UNKNOWN", 0, "Could not be checked. Try again later.")
    elif info.unpublished:
        yield Reason(
            "NOT_FOUND", 100, f"Every version of this package has been removed from {registry}."
        )
    elif not info.exists:
        yield Reason(
            "NOT_FOUND",
            100,
            f"This package does not exist on {registry}. It may have been invented by an AI model.",
        )
    elif e.missing_version:
        yield Reason(
            "VERSION_NOT_FOUND", 0, f"Version {e.missing_version} was not found on {registry}."
        )


def _vulnerabilities(e, malicious):
    if malicious:
        yield Reason("MALICIOUS", 100, "This package has been reported as malicious.")
    # A malware report is not also counted as a vulnerability.
    flaws = [a for a in e.osv.advisories if not a.is_malicious]
    if not flaws:
        return
    if e.kev_listed:
        yield Reason(
            "KEV_LISTED",
            60,
            "A vulnerability in this package is on CISA's known-exploited list.",
        )
    if any(a.is_severe for a in flaws):
        yield Reason("VULN_SEVERE", 30, "Has a high-severity known vulnerability.")
    else:
        yield Reason("VULN_MINOR", 10, "Has a known vulnerability of lower severity.")
    if e.max_epss is not None and e.max_epss >= HIGH_EPSS:
        yield Reason(
            "EPSS_HIGH",
            25,
            "Its vulnerability has an above-average predicted chance of exploitation.",
        )


def _name(e):
    if e.typosquat:
        yield Reason(
            "TYPOSQUAT",
            45,
            "The name is one or two characters away from the popular package "
            f"'{e.typosquat.target}'.",
        )
    if e.patterns:
        yield Reason("LLM_PATTERN", 20, "The name follows a pattern that AI models often invent.")


def _reputation(e):
    """Signals from metadata, which a missing or taken-down package doesn't have."""
    info = e.info
    if not info.exists or info.security_holder:
        return
    if info.first_published is not None:
        age = e.now - info.first_published
        if age < VERY_NEW:
            yield Reason(
                "AGE_VERY_NEW",
                40,
                "Published very recently, which is a common pattern for malicious packages.",
            )
        elif age < NEW:
            yield Reason("AGE_NEW", 15, "Published fairly recently.")
    if info.release_count == 1:
        yield Reason("SINGLE_RELEASE", 15, "Has only ever had one release.")
    if info.repo_url is None:
        yield Reason("NO_REPO", 10, "No public source repository is linked.")
    if e.downloads is not None and e.downloads < FEW_DOWNLOADS:
        yield Reason("LOW_DOWNLOADS", 20, "Very few people download this package.")
