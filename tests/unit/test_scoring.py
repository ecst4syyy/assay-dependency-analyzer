from datetime import datetime, timedelta

import pytest

from app.services.osv import AdvisoryInfo, OsvResult
from app.services.registries import PackageInfo
from app.services.scoring import Evidence, assess
from app.services.typosquat import PatternMatch, TyposquatMatch

NOW = datetime(2027, 1, 2, 12)
TYPO = TyposquatMatch("requests", 1)
PATTERN = (PatternMatch("suffix", "ends in -utils"),)
HIGH = AdvisoryInfo("GHSA-a", ("CVE-2024-0001",), severity="HIGH")
LOW = AdvisoryInfo("GHSA-b", ("CVE-2024-0002",), severity="LOW")
UNSCORED = AdvisoryInfo("GHSA-c")
MALWARE = AdvisoryInfo("MAL-2024-1", ("CVE-2024-0003",), is_malicious=True, severity="CRITICAL")


def info(**changes):
    """A long-established package with nothing wrong with it."""
    fields = {
        "ecosystem": "pypi",
        "name": "thing",
        "exists": True,
        "first_published": NOW - timedelta(days=2000),
        "latest_version": "2.0",
        "release_count": 40,
        "repo_url": "https://github.com/a/thing",
    }
    return PackageInfo(**{**fields, **changes})


def run(package=None, advisories=(), complete=True, **evidence):
    evidence.setdefault("downloads", 20_000)
    return assess(
        Evidence(
            info=package or info(), now=NOW, osv=OsvResult(tuple(advisories), complete), **evidence
        )
    )


def weights(result):
    return {r.code: r.weight for r in result.reasons}


MISSING = info(exists=False, first_published=None, release_count=None, repo_url=None)
UNREACHABLE = info(exists=None, first_published=None, release_count=None, repo_url=None)


def test_established_package_is_safe_with_no_signals():
    result = run()
    assert (result.score, result.verdict, result.reasons) == (0, "safe", ())


@pytest.mark.parametrize(
    "kwargs, code, weight, verdict",
    [
        ({"package": MISSING}, "NOT_FOUND", 100, "danger"),
        ({"package": info(exists=False, unpublished=True)}, "NOT_FOUND", 100, "danger"),
        ({"advisories": [MALWARE]}, "MALICIOUS", 100, "danger"),
        ({"package": info(security_holder=True)}, "MALICIOUS", 100, "danger"),
        ({"advisories": [HIGH]}, "VULN_SEVERE", 30, "caution"),
        ({"advisories": [LOW]}, "VULN_MINOR", 10, "safe"),
        ({"advisories": [UNSCORED]}, "VULN_MINOR", 10, "safe"),
        ({"typosquat": TYPO}, "TYPOSQUAT", 45, "caution"),
        ({"patterns": PATTERN}, "LLM_PATTERN", 20, "safe"),
        ({"package": info(release_count=1)}, "SINGLE_RELEASE", 15, "safe"),
        ({"package": info(repo_url=None)}, "NO_REPO", 10, "safe"),
        ({"downloads": 999}, "LOW_DOWNLOADS", 20, "safe"),
        ({"allowlisted": True}, "ALLOWLISTED", -1000, "safe"),
        ({"package": UNREACHABLE, "complete": False}, "UNKNOWN", 0, "unknown"),
        ({"complete": False}, "INCOMPLETE", 0, "unknown"),
        ({"missing_version": "9"}, "VERSION_NOT_FOUND", 0, "unknown"),
    ],
)
def test_each_signal_alone(kwargs, code, weight, verdict):
    result = run(**kwargs)
    assert weights(result) == {code: weight}
    assert (result.score, result.verdict) == (weight, verdict)


@pytest.mark.parametrize(
    "age, expected",
    [
        (timedelta(0), {"AGE_VERY_NEW": 40}),
        (timedelta(days=30) - timedelta(seconds=1), {"AGE_VERY_NEW": 40}),
        (timedelta(days=30), {"AGE_NEW": 15}),
        (timedelta(days=180) - timedelta(seconds=1), {"AGE_NEW": 15}),
        (timedelta(days=180), {}),
    ],
)
def test_age_boundaries_and_only_one_age_signal(age, expected):
    assert weights(run(info(first_published=NOW - age))) == expected


@pytest.mark.parametrize("count, fires", [(0, True), (999, True), (1000, False), (None, False)])
def test_download_boundary_and_missing_count(count, fires):
    assert ("LOW_DOWNLOADS" in weights(run(downloads=count))) is fires


@pytest.mark.parametrize("count, fires", [(None, False), (1, True), (2, False)])
def test_single_release(count, fires):
    assert ("SINGLE_RELEASE" in weights(run(info(release_count=count)))) is fires


@pytest.mark.parametrize("epss, fires", [(None, False), (0.0999, False), (0.10, True), (0.9, True)])
def test_epss_boundary(epss, fires):
    assert ("EPSS_HIGH" in weights(run(advisories=[LOW], max_epss=epss))) is fires


def test_vulnerability_signals_fire_once_and_severe_wins():
    result = run(advisories=[LOW, HIGH, HIGH, UNSCORED], max_epss=0.5, kev_listed=True)
    assert weights(result) == {"KEV_LISTED": 60, "VULN_SEVERE": 30, "EPSS_HIGH": 25}
    assert len(result.reasons) == 3
    assert (result.score, result.verdict) == (115, "danger")


def test_malware_report_is_not_also_a_vulnerability():
    assert weights(run(advisories=[MALWARE], max_epss=0.9, kev_listed=True)) == {"MALICIOUS": 100}
    assert weights(run(advisories=[MALWARE, LOW])) == {"MALICIOUS": 100, "VULN_MINOR": 10}


@pytest.mark.parametrize("package", [MISSING, UNREACHABLE, info(security_holder=True)])
def test_name_signals_but_no_metadata_signals_without_a_real_package(package):
    codes = set(weights(run(package, downloads=3, typosquat=TYPO, patterns=PATTERN)))
    assert {"TYPOSQUAT", "LLM_PATTERN"} <= codes
    assert not codes & {"AGE_VERY_NEW", "AGE_NEW", "SINGLE_RELEASE", "NO_REPO", "LOW_DOWNLOADS"}


@pytest.mark.parametrize(
    "kwargs, score, verdict",
    [
        ({"patterns": PATTERN}, 20, "safe"),
        ({"package": info(release_count=1, repo_url=None)}, 25, "caution"),
        ({"typosquat": TYPO, "advisories": [LOW]}, 55, "caution"),
        ({"advisories": [HIGH], "downloads": 1, "package": info(repo_url=None)}, 60, "danger"),
    ],
)
def test_verdict_thresholds(kwargs, score, verdict):
    result = run(**kwargs)
    assert (result.score, result.verdict) == (score, verdict)


def test_unreachable_registry_is_unknown_whatever_else_scores():
    assert run(UNREACHABLE, typosquat=TYPO, patterns=PATTERN).verdict == "unknown"
    assert run(UNREACHABLE, [HIGH], kev_listed=True).verdict == "unknown"
    assert run(UNREACHABLE, [MALWARE]).verdict == "danger"
    assert run(UNREACHABLE, allowlisted=True).verdict == "safe"


def test_incomplete_data_never_hides_a_warning_or_claims_safety():
    assert run(complete=False).verdict == "unknown"
    assert run(advisories=[LOW], exploit_data_complete=False).verdict == "unknown"
    assert run(complete=False, typosquat=TYPO).verdict == "caution"
    assert run(complete=False, advisories=[MALWARE]).verdict == "danger"
    assert "INCOMPLETE" in weights(run(complete=False, typosquat=TYPO))


def test_allowlist_wins_and_still_lists_every_reason():
    result = run(MISSING, allowlisted=True, patterns=PATTERN)
    assert result.verdict == "safe" and result.score == 100 + 20 - 1000
    assert set(weights(result)) == {"NOT_FOUND", "LLM_PATTERN", "ALLOWLISTED"}


def test_explanations_name_the_registry_and_the_lookalike():
    assert "does not exist on PyPI" in run(MISSING).reasons[0].explanation
    gone = run(info(ecosystem="npm", exists=False, unpublished=True))
    assert "removed from npm" in gone.reasons[0].explanation
    assert "'requests'" in run(typosquat=TYPO).reasons[0].explanation


def test_score_is_always_the_sum_of_the_reasons():
    result = run(info(first_published=NOW, release_count=1, repo_url=None), [HIGH], downloads=0)
    assert result.score == sum(r.weight for r in result.reasons) == 40 + 15 + 10 + 20 + 30


@pytest.mark.parametrize(
    "age, downloads, trusted",
    [(365, 50_000, True), (364, 50_000, False), (365, 49_999, False), (365, None, False)],
)
def test_established_packages_are_not_judged_by_name(age, downloads, trusted):
    package = info(first_published=NOW - timedelta(days=age))
    codes = weights(run(package, downloads=downloads, typosquat=TYPO, patterns=PATTERN))
    assert ("TYPOSQUAT" not in codes) is trusted and ("LLM_PATTERN" not in codes) is trusted


def test_being_established_does_not_excuse_anything_else():
    assert run(advisories=[MALWARE], downloads=10**7).verdict == "danger"
    assert run(advisories=[HIGH], downloads=10**7).verdict == "caution"


def test_kev_reason_names_the_product_that_was_attacked():
    def text(name, product):
        reasons = run(info(name=name), [HIGH], kev_listed=True, kev_product=product).reasons
        return next(r.explanation for r in reasons if r.code == "KEV_LISTED")

    assert "for Google Brotli. The attacks may not" in text("pyarrow", "Google Brotli")
    assert "may not" not in text("brotli", "Google Brotli")
    assert text("x", None).endswith("known-exploited list.")
