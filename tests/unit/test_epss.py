import json
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
import responses

from app.services.epss import EpssScore, fetch_scores

URL = "https://api.first.org/data/v1/epss"
LOG4J = {"cve": "CVE-2021-44228", "epss": "0.999990000", "percentile": "1.000000000"}


@pytest.fixture
def mocked(app):
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        yield rsps


def asked(call):
    return parse_qs(urlsplit(call.request.url).query)["cve"][0]


def echo(request):
    """Answer like the real API: one row per CVE, but never more than 100."""
    cves = parse_qs(urlsplit(request.url).query)["cve"][0].split(",")
    rows = [{"cve": c, "epss": "0.5", "percentile": "0.9"} for c in cves[:100]]
    return 200, {}, json.dumps({"data": rows})


def test_string_scores_become_floats(mocked):
    mocked.get(URL, json={"data": [LOG4J]})
    result = fetch_scores(["CVE-2021-44228"])
    assert result.scores == {"CVE-2021-44228": EpssScore(0.99999, 1.0)}
    assert not result.unchecked


@pytest.mark.parametrize("cves", [[], ["GHSA-35jh-r3h4-6jhm", "CVE-1&x=2", ""]])
def test_nothing_valid_to_ask_makes_no_request(mocked, cves):
    result = fetch_scores(cves)
    assert not result.scores and not result.unchecked
    assert len(mocked.calls) == 0


def test_every_cve_is_scored_despite_the_100_row_limit(mocked):
    mocked.add_callback(responses.GET, URL, callback=echo)
    cves = [f"CVE-2024-{n}" for n in range(1000, 1130)]  # 130 x 14 characters < 2000
    result = fetch_scores(cves)
    assert set(result.scores) == set(cves)
    assert len(mocked.calls) == 2


def test_parameter_never_exceeds_2000_characters(mocked):
    mocked.add_callback(responses.GET, URL, callback=echo)
    cves = [f"CVE-2024-{n:020d}" for n in range(150)]
    assert set(fetch_scores(cves).scores) == set(cves)
    assert all(len(asked(call)) <= 2000 for call in mocked.calls)


def test_duplicates_are_asked_once(mocked):
    mocked.get(URL, json={"data": [LOG4J]})
    fetch_scores(["CVE-2021-44228"] * 3)
    assert asked(mocked.calls[0]) == "CVE-2021-44228"


def test_unscored_cve_is_not_a_failure(mocked):
    mocked.get(URL, json={"data": []})
    result = fetch_scores(["CVE-2026-9999"])
    assert not result.scores and not result.unchecked


@pytest.mark.parametrize(
    "reply",
    [
        {"status": 500},
        {"status": 429},
        {"body": requests.exceptions.ReadTimeout()},
        {"body": "not json"},
        {"json": []},
        {"json": {"data": "x"}},
    ],
)
def test_failures_are_reported_as_unchecked(mocked, reply):
    mocked.get(URL, **reply)
    result = fetch_scores(["CVE-2021-44228"])
    assert not result.scores and result.unchecked == {"CVE-2021-44228"}


def test_one_failed_batch_does_not_lose_the_others(mocked):
    mocked.add_callback(responses.GET, URL, callback=echo)
    mocked.get(URL, status=400)
    result = fetch_scores([f"CVE-2024-{n}" for n in range(1000, 1130)])
    assert len(result.scores) == 100 and len(result.unchecked) == 30


@pytest.mark.parametrize("value", ["high", None, "1.5", "-0.1", "nan", [], {}])
def test_bad_scores_are_unchecked_not_zero(mocked, value):
    mocked.get(URL, json={"data": [{**LOG4J, "epss": value}]})
    result = fetch_scores(["CVE-2021-44228"])
    assert not result.scores and result.unchecked == {"CVE-2021-44228"}


def test_rows_nobody_asked_for_are_ignored(mocked):
    mocked.get(URL, json={"data": [LOG4J, "x", {"cve": "CVE-2000-0001", "epss": "1"}]})
    assert set(fetch_scores(["CVE-2021-44228"]).scores) == {"CVE-2021-44228"}
