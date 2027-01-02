import json
import time
from datetime import timedelta

import pytest
import requests
import responses

from app.services import osv
from app.services.osv import AdvisoryInfo, OsvQuery, OsvResult, build_query, check_packages
from app.services.parser import PackageRef
from app.services.registries import InvalidPackageName, PackageInfo

BATCH = "https://api.osv.dev/v1/querybatch"
VULN = "https://api.osv.dev/v1/vulns/{}"
V3_HIGH = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"  # 7.2
V4 = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"

# Trimmed copies of real records (January 2027).
LODASH = {
    "id": "GHSA-35jh-r3h4-6jhm",
    "summary": "Command Injection in lodash",
    "aliases": ["CVE-2021-23337"],
    "severity": [{"type": "CVSS_V3", "score": V3_HIGH}],
    "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-77", "CWE-94"]},
}
CHALK = {
    "id": "MAL-2025-46969",
    "summary": "Malicious code in chalk (npm)",
    "aliases": ["GHSA-2v46-p5h4-248w"],
}
CROSSENV = {
    "id": "GHSA-c2m4-w5hm-vqjw",
    "summary": "crossenv is malware",
    "aliases": ["CVE-2017-16074"],
    "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-506"]},
}
Q = OsvQuery("npm", "lodash", "4.17.20")


@pytest.fixture
def mocked(app):
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        yield rsps


def batch(mocked, *id_lists):
    mocked.post(
        BATCH,
        json={"results": [{"vulns": [{"id": i} for i in ids]} if ids else {} for ids in id_lists]},
    )


def record(mocked, body):
    mocked.get(VULN.format(body["id"]), json=body)


def one(mocked, body):
    """Run a single-package check that finds just this record."""
    batch(mocked, [body["id"]])
    record(mocked, body)
    [result] = check_packages([Q])
    return result


def sent(mocked, index=0):
    return json.loads(mocked.calls[index].request.body)["queries"]


# --- which version to ask about


def info(ecosystem="pypi", name="django", exists=True, **kwargs):
    return PackageInfo(ecosystem, name, exists, **kwargs)


def test_unpinned_package_is_checked_at_its_latest_version():
    ref = PackageRef("pypi", "django", None)
    assert build_query(ref, info(latest_version="6.1.4")).version == "6.1.4"


def test_pinned_version_wins_even_when_the_registry_is_down():
    ref = PackageRef("pypi", "django", "3.2.0")
    assert build_query(ref, info(latest_version="6.1.4")).version == "3.2.0"
    assert build_query(ref, info(exists=None)).version == "3.2.0"


@pytest.mark.parametrize("pinned", [None, "1.0.0"])
def test_missing_or_taken_down_packages_ask_for_the_whole_history(pinned):
    ref = PackageRef("npm", "crossenv", pinned)
    gone = info("npm", "crossenv", exists=False)
    held = info("npm", "crossenv", latest_version="0.0.2-security", security_holder=True)
    assert build_query(ref, gone) == OsvQuery("npm", "crossenv", None)
    assert build_query(ref, held) == OsvQuery("npm", "crossenv", None)


def test_unknown_version_is_not_asked_and_not_called_clean(mocked):
    query = build_query(PackageRef("npm", "chalk", None), info("npm", "chalk", exists=None))
    assert query is None
    assert check_packages([query]) == [OsvResult((), complete=False)]
    assert len(mocked.calls) == 0


# --- the batch


def test_empty_batch_makes_no_request(mocked):
    assert check_packages([]) == []
    assert len(mocked.calls) == 0


def test_clean_package(mocked):
    batch(mocked, [])
    assert check_packages([Q]) == [OsvResult((), complete=True)]


def test_request_shape(mocked):
    batch(mocked, [], [])
    check_packages([Q, OsvQuery("pypi", "django", None)])
    assert sent(mocked) == [
        {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.20"},
        {"package": {"ecosystem": "PyPI", "name": "django"}},
    ]


def test_results_line_up_with_queries(mocked):
    batch(mocked, [], ["MAL-2025-46969"], [LODASH["id"]])
    record(mocked, CHALK)
    record(mocked, LODASH)
    results = check_packages([OsvQuery("npm", "a", "1.0.0"), None, Q, Q])
    assert [[a.osv_id for a in r.advisories] for r in results] == [
        [],
        [],
        ["MAL-2025-46969"],
        [LODASH["id"]],
    ]
    assert [r.complete for r in results] == [True, False, True, True]


def test_batches_are_split_at_the_limit_and_fail_separately(mocked, monkeypatch):
    monkeypatch.setattr(osv, "MAX_BATCH", 2)
    mocked.post(BATCH, json={"results": [{}, {}]})
    mocked.post(BATCH, status=400)
    results = check_packages([OsvQuery("npm", f"p{i}", "1.0.0") for i in range(3)])
    assert [len(sent(mocked, i)) for i in range(2)] == [2, 1]
    assert [r.complete for r in results] == [True, True, False]


def test_pages_are_followed(mocked):
    mocked.post(
        BATCH, json={"results": [{"vulns": [{"id": LODASH["id"]}], "next_page_token": "tok"}]}
    )
    mocked.post(BATCH, json={"results": [{"vulns": [{"id": CROSSENV["id"]}]}]})
    record(mocked, LODASH)
    record(mocked, CROSSENV)
    [result] = check_packages([Q])
    assert len(result.advisories) == 2 and result.complete
    assert sent(mocked, 1)[0]["page_token"] == "tok"


def test_endless_pages_stop_and_are_reported(mocked, monkeypatch):
    monkeypatch.setattr(osv, "MAX_PAGES", 2)
    for token in ("a", "b"):
        mocked.post(BATCH, json={"results": [{"next_page_token": token}]})
    [result] = check_packages([Q])
    assert not result.complete
    assert len(mocked.calls) == 2


@pytest.mark.parametrize(
    "reply",
    [
        {"status": 500},
        {"status": 429},
        {"status": 404},
        {"body": requests.exceptions.ReadTimeout()},
        {"body": requests.exceptions.ConnectionError()},
        {"body": "not json"},
        {"json": []},
        {"json": {}},
        {"json": {"results": []}},
        {"json": {"results": ["x"]}},
        {"json": {"results": [{"vulns": "x"}]}},
        {"json": {"results": [{"vulns": [{"id": "../../evil"}]}]}},
        {"json": {"results": [{"vulns": [{}]}]}},
    ],
)
def test_batch_failures_are_incomplete_never_clean(mocked, reply):
    mocked.post(BATCH, **reply)
    assert check_packages([Q]) == [OsvResult((), complete=False)]


def test_invalid_names_never_reach_the_network(mocked):
    with pytest.raises(InvalidPackageName):
        check_packages([OsvQuery("pypi", "../../evil", None)])
    assert len(mocked.calls) == 0


# --- advisory details


def test_details(mocked):
    result = one(mocked, LODASH)
    assert result == OsvResult(
        (
            AdvisoryInfo(
                osv_id="GHSA-35jh-r3h4-6jhm",
                cve_ids=("CVE-2021-23337",),
                severity="HIGH",
                cvss_score=7.2,
                summary="Command Injection in lodash",
            ),
        ),
        complete=True,
    )
    assert result.advisories[0].is_severe and result.advisories[0].cve_id == "CVE-2021-23337"


def test_v4_only_record_uses_its_label(mocked):
    body = {
        "id": "GHSA-2464-fhr4-w9xw",
        "severity": [{"type": "CVSS_V4", "score": V4}],
        "database_specific": {"severity": "CRITICAL"},
    }
    [advisory] = one(mocked, body).advisories
    assert advisory.is_severe and advisory.cvss_score is None


@pytest.mark.parametrize(
    "vector,label",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CRITICAL"),
        (V3_HIGH, "HIGH"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "MODERATE"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "LOW"),
        (V4, None),
    ],
)
def test_without_a_label_severity_comes_from_the_score(mocked, vector, label):
    body = {"id": "PYSEC-2026-1", "severity": [{"type": "x", "score": vector}]}
    [advisory] = one(mocked, body).advisories
    assert advisory.severity == label
    assert advisory.is_severe == (label in ("HIGH", "CRITICAL"))


@pytest.mark.parametrize("body", [CHALK, CROSSENV])
def test_malware_by_id_or_by_cwe(mocked, body):
    [advisory] = one(mocked, body).advisories
    assert advisory.is_malicious


def test_ordinary_advisory_is_not_malware(mocked):
    result = one(mocked, LODASH)
    assert not osv.is_malicious(info("npm", "lodash"), result)


def test_npm_placeholder_counts_as_malicious_without_any_advisory():
    held = info("npm", "crossenv", security_holder=True)
    assert osv.is_malicious(held, OsvResult())


def test_withdrawn_advisories_are_dropped(mocked):
    result = one(mocked, {**LODASH, "withdrawn": "2026-01-01T00:00:00Z"})
    assert result == OsvResult((), complete=True)


def test_ghsa_and_pysec_twins_are_merged(mocked):
    pysec = {
        "id": "PYSEC-2014-5",
        "details": "The default configuration",
        "aliases": ["CVE-2014-0481", "GHSA-296w-6qhq-gf92"],
    }
    ghsa = {
        "id": "GHSA-296w-6qhq-gf92",
        "aliases": ["CVE-2014-0481"],
        "database_specific": {"severity": "HIGH"},
    }
    batch(mocked, [pysec["id"], ghsa["id"]])
    record(mocked, pysec)
    record(mocked, ghsa)
    [advisory] = check_packages([Q])[0].advisories
    assert advisory.osv_id == ghsa["id"]
    assert advisory.cve_ids == ("CVE-2014-0481",)
    assert advisory.severity == "HIGH"
    assert advisory.summary == "The default configuration"


def test_merging_never_loses_a_malware_flag(mocked):
    twin = {"id": CHALK["aliases"][0], "database_specific": {"severity": "CRITICAL"}}
    batch(mocked, [twin["id"], CHALK["id"]])
    record(mocked, twin)
    record(mocked, CHALK)
    [advisory] = check_packages([Q])[0].advisories
    assert advisory.is_malicious and advisory.severity == "CRITICAL"


def test_partial_failure_keeps_what_is_known(mocked):
    batch(mocked, [LODASH["id"], "GHSA-aaaa-bbbb-cccc", "MAL-2026-1"], [LODASH["id"]])
    record(mocked, LODASH)
    mocked.get(VULN.format("GHSA-aaaa-bbbb-cccc"), status=500)
    mocked.get(VULN.format("MAL-2026-1"), body="not json")
    first, second = check_packages([Q, OsvQuery("npm", "other", "1.0.0")])
    by_id = {a.osv_id: a for a in first.advisories}
    assert len(by_id) == 3 and not first.complete
    assert by_id["GHSA-aaaa-bbbb-cccc"].severity is None
    assert by_id["MAL-2026-1"].is_malicious  # the ID alone says so
    assert second.complete  # a neighbour's failure doesn't spread


def test_shared_advisories_are_fetched_once(mocked):
    batch(mocked, [LODASH["id"]], [LODASH["id"]])
    record(mocked, LODASH)
    check_packages([Q, OsvQuery("npm", "lodash-es", "4.17.20")])
    assert len(mocked.calls) == 2


def test_hostile_or_odd_fields_do_not_break_parsing(mocked):
    body = {
        "id": "GHSA-35jh-r3h4-6jhm",
        "summary": "a\r\nb " + "x" * 900,
        "aliases": [None, 3, "CVE-bad"],
        "severity": ["x", {"score": 9}],
        "database_specific": {"severity": ["HIGH"], "cwe_ids": "CWE-506"},
    }
    [advisory] = one(mocked, body).advisories
    assert advisory.summary.startswith("a b ") and len(advisory.summary) == 500
    assert advisory.cve_ids == () and advisory.severity is None and not advisory.is_malicious


# --- freshness


def test_answers_are_cached_briefly(mocked):
    one(mocked, LODASH)
    check_packages([Q])
    assert len(mocked.calls) == 2


def test_expired_answers_are_never_reused_during_an_outage(make_app):
    make_app(HTTP_VULN_CACHE_TTL=timedelta(milliseconds=20))
    with responses.RequestsMock() as mocked:
        batch(mocked, [])
        assert check_packages([Q])[0].complete
        time.sleep(0.06)
        mocked.reset()
        mocked.post(BATCH, status=503)
        assert check_packages([Q]) == [OsvResult((), complete=False)]


@pytest.mark.parametrize(
    "version, expected", [("3.2.0", "3.2.18"), ("3.2.18", "4.0.8"), ("4.0.8", None)]
)
def test_fixed_version_is_the_smallest_upgrade_that_helps(mocked, version, expected):
    def entry(name, *events, kind="ECOSYSTEM", ecosystem="PyPI"):
        return {
            "package": {"ecosystem": ecosystem, "name": name},
            "ranges": [{"type": kind, "events": [{"fixed": e} for e in events]}],
        }

    body = {
        "id": "GHSA-x",
        "affected": [
            entry("Django", "4.0.8", "3.2.18"),
            entry("other", "3.2.1"),
            entry("Django", "3.2.2", ecosystem="npm"),
            entry("Django", "9f8e7d", kind="GIT"),
            entry("Django", 5, "not a version"),
            "nonsense",
        ],
    }
    batch(mocked, ["GHSA-x"])
    record(mocked, body)
    result = check_packages([OsvQuery("pypi", "django", version)])[0]
    assert result.advisories[0].fixed_version == expected
