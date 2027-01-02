import hashlib

import pytest
import requests

from app.models import AllowlistEntry, KevEntry, Scan, TopPackage
from app.models.types import utcnow
from app.services import scanner
from app.services.parser import PackageRef
from app.services.scanner import run_scan


@pytest.fixture
def user(db, make_user):
    db.session.add(TopPackage(ecosystem="pypi", name="requests", rank_pos=1))
    db.session.commit()
    return make_user()


def scan(user, *names, ecosystem="pypi"):
    refs = [PackageRef(ecosystem, *(n if isinstance(n, tuple) else (n, None))) for n in names]
    return run_scan(user.id, "paste", b"raw input", refs)


def codes(finding):
    return {s.code for s in finding.signals}


def sync_kev(db, *cves):
    for cve in cves:
        db.session.add(
            KevEntry(
                cve_id=cve, date_added=utcnow().date(), synced_at=utcnow(), vulnerability_name="x"
            )
        )
    db.session.commit()


def test_a_full_scan_is_stored(db, internet, user):
    internet.pypi("requests")
    result = scan(user, "requests", "made-up-utils")
    assert (result.status, result.worst_verdict, result.package_count) == ("complete", "danger", 2)
    assert result.completed_at and result.input_hash == hashlib.sha256(b"raw input").hexdigest()

    good, bad = result.findings
    assert (good.name, good.verdict, good.score) == ("requests", "safe", 0)
    assert (good.checked_version, good.monthly_downloads) == ("2.0", 90_000)
    assert good.release_count == 12 and good.repo_url and good.first_published.year == 2015
    assert (bad.exists_flag, bad.verdict, bad.score) == (False, "danger", 120)
    assert codes(bad) == {"NOT_FOUND", "LLM_PATTERN"}


def test_pinned_version_is_the_one_checked(internet, user):
    internet.pypi("requests")
    finding = scan(user, ("requests", "1.5")).findings[0]
    assert finding.checked_version == "1.5"
    assert internet.osv_queries == [("requests", "1.5")]


def test_lookalike_gets_a_suggestion(internet, user):
    finding = scan(user, "reqeusts").findings[0]
    assert finding.suggestion == "requests" and "TYPOSQUAT" in codes(finding)


def test_vulnerabilities_with_epss_and_kev(db, internet, user):
    internet.pypi("old")
    internet.advisory("old", "GHSA-1", "CVE-2024-0001")
    internet.advisory("old", "GHSA-2", "CVE-2024-0002", severity="LOW")
    internet.epss({"CVE-2024-0001": 0.4, "CVE-2024-0002": 0.01})
    sync_kev(db, "CVE-2024-0001")
    finding = scan(user, "old").findings[0]
    assert codes(finding) == {"KEV_LISTED", "VULN_SEVERE", "EPSS_HIGH"}
    assert finding.verdict == "danger"
    first = next(a for a in finding.advisories if a.cve_id == "CVE-2024-0001")
    assert first.kev_listed and float(first.epss_score) == 0.4
    assert [a.kev_listed for a in finding.advisories].count(True) == 1


def test_one_packages_vulnerability_does_not_leak_onto_another(db, internet, user):
    internet.pypi("old")
    internet.pypi("fine")
    internet.advisory("old", "GHSA-1", "CVE-2024-0001")
    internet.epss({"CVE-2024-0001": 0.9})
    sync_kev(db, "CVE-2024-0001")
    old, fine = scan(user, "old", "fine").findings
    assert old.verdict == "danger" and (fine.verdict, fine.score) == ("safe", 0)


@pytest.mark.parametrize("broken", ["epss", "kev"])
def test_missing_exploit_data_is_admitted(db, internet, user, broken):
    internet.pypi("old")
    internet.advisory("old", "GHSA-1", "CVE-2024-0001", severity="LOW")
    internet.epss({"CVE-2024-0001": 0.01}, status=500 if broken == "epss" else 200)
    if broken != "kev":
        sync_kev(db, "CVE-1999-0001")
    finding = scan(user, "old").findings[0]
    assert finding.verdict == "unknown" and "INCOMPLETE" in codes(finding)


def test_osv_outage_is_unknown_not_safe(internet, user):
    internet.pypi("requests")
    internet.osv_down = True
    result = scan(user, "requests")
    assert result.status == "complete"
    assert result.findings[0].verdict == "unknown" and "INCOMPLETE" in codes(result.findings[0])


def test_one_unreachable_package_does_not_spoil_the_rest(internet, user):
    internet.pypi("requests")
    internet.down("flaky")
    result = scan(user, "flaky", "requests")
    assert [f.verdict for f in result.findings] == ["unknown", "safe"]
    assert result.findings[0].exists_flag is None
    assert result.worst_verdict == "unknown"


def test_npm_placeholder_is_malicious_without_a_download_lookup(internet, user):
    internet.npm("crossenv", version="0.0.1-security")
    finding = scan(user, "crossenv", ecosystem="npm").findings[0]
    assert finding.verdict == "danger" and "MALICIOUS" in codes(finding)
    assert not any("downloads" in c.request.url for c in internet.rsps.calls)


def test_allowlist_is_per_user_and_per_ecosystem(db, internet, user, make_user):
    other = make_user("bob@example.com")
    db.session.add(AllowlistEntry(user_id=user.id, ecosystem="pypi", name="acme-internal"))
    db.session.commit()
    assert scan(user, "acme-internal").worst_verdict == "safe"
    assert scan(other, "acme-internal").worst_verdict == "danger"
    assert scan(user, "acme-internal", ecosystem="npm").worst_verdict == "danger"


def test_results_keep_the_input_order(internet, user):
    names = [f"pkg{i:02}" for i in range(40)]
    for name in names:
        internet.pypi(name)
    assert [f.name for f in scan(user, *names).findings] == names


def test_out_of_time_means_unknown_without_more_requests(internet, user, monkeypatch):
    monkeypatch.setattr(scanner, "LOOKUP_BUDGET", -1)
    internet.pypi("requests")
    assert scan(user, "requests").worst_verdict == "unknown"
    assert not any("pypi.org" in c.request.url for c in internet.rsps.calls)


def test_a_crash_marks_the_scan_failed_and_keeps_nothing_half_done(db, internet, user, monkeypatch):
    def boom(*args):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(scanner, "assess", boom)
    internet.pypi("requests")
    result = scan(user, "requests")
    assert result.status == "failed" and result.findings == [] and result.worst_verdict is None
    assert db.session.query(Scan).filter_by(status="pending").count() == 0


def test_timeouts_are_unknown(internet, user):
    internet.pages["https://pypi.org/pypi/slow/json"] = requests.ReadTimeout()
    assert scan(user, "slow").worst_verdict == "unknown"


@pytest.mark.parametrize(
    "version, verdict", [("2.0.0", "safe"), ("0.3", "safe"), ("99", "unknown")]
)
def test_a_version_that_does_not_exist_is_not_safe(internet, user, version, verdict):
    internet.pypi("requests")
    finding = scan(user, ("requests", version)).findings[0]
    assert finding.verdict == verdict
    assert ("VERSION_NOT_FOUND" in codes(finding)) is (verdict == "unknown")


def test_an_unknown_verdict_leads_with_why(internet, user):
    internet.pypi("quick-thing", downloads=5000)
    finding = scan(user, ("quick-thing", "99")).findings[0]
    assert codes(finding) == {"LLM_PATTERN", "VERSION_NOT_FOUND"}
    assert finding.main_signal.code == "VERSION_NOT_FOUND"


def test_a_range_is_checked_at_the_newest_version_it_allows(internet, user):
    internet.pypi("datasets", version="5.2")  # also has 0.0 to 0.10
    ref = PackageRef("pypi", "datasets", None, ">=0.1,<1")
    finding = run_scan(user.id, "paste", b"x", [ref]).findings[0]
    assert (finding.requested_version, finding.checked_version) == (">=0.1,<1", "0.10")
    assert internet.osv_queries == [("datasets", "0.10")]


def test_a_range_nothing_matches_is_not_safe(internet, user):
    internet.pypi("datasets", version="5.2")
    ref = PackageRef("pypi", "datasets", None, ">=9")
    finding = run_scan(user.id, "paste", b"x", [ref]).findings[0]
    assert finding.verdict == "unknown"
    assert finding.main_signal.explanation == "No version matching >=9 was found on PyPI."


def test_an_npm_tag_falls_back_to_the_latest_release(internet, user):
    internet.npm("left-pad")
    ref = PackageRef("npm", "left-pad", None, "next")
    finding = run_scan(user.id, "paste", b"x", [ref]).findings[0]
    assert (finding.checked_version, finding.verdict) == ("2.0.0", "safe")


def test_popular_old_lookalike_is_left_alone_but_a_small_one_is_not(internet, user):
    internet.pypi("requestz", downloads=90_000)
    assert scan(user, "requestz").findings[0].suggestion is None
    internet.pypi("requesta", downloads=36_000)
    finding = scan(user, "requesta").findings[0]
    assert finding.suggestion == "requests" and finding.verdict == "caution"


def test_fixed_version_and_exploited_product_are_shown(db, internet, user):
    internet.pypi("pyarrow", version="0.9")
    affected = [
        {
            "package": {"ecosystem": "PyPI", "name": name},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
        }
        for name, fixed in (("brotli", "1.2.1"), ("pyarrow", "26.0.1"))
    ]
    internet.advisory("pyarrow", "GHSA-1", "CVE-2024-0001", affected=affected)
    internet.epss({"CVE-2024-0001": 0.9})
    sync_kev(db, "CVE-2024-0001")
    db.session.query(KevEntry).update({"vendor_project": "Google", "product": "Brotli"})
    db.session.commit()
    finding = scan(user, "pyarrow").findings[0]
    assert finding.advisories[0].fixed_version == "26.0.1"
    assert "for Google Brotli." in finding.main_signal.explanation
