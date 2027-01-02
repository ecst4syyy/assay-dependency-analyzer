import json
from datetime import datetime
from pathlib import Path

import pytest
import requests
import responses

from app.services import registries
from app.services.registries import (
    InvalidPackageName,
    PackageInfo,
    _npm_repo_url,
    _repo_root,
    fetch,
    fetch_npm,
    fetch_pypi,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "registry"
PYPI = "https://pypi.org/pypi/{}/json"
NPM = "https://registry.npmjs.org/{}"


def fixture(name):
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
def mocked(app):
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        yield rsps


# ---- PyPI ----


def test_pypi_found(mocked):
    mocked.get(PYPI.format("requests"), json=fixture("pypi_requests.json"))
    info = fetch_pypi("requests")

    assert info.exists is True
    assert info.unknown is False
    # Five versions in the fixture, but 0.0.1 has no files on PyPI, so it doesn't count.
    assert info.release_count == 4
    assert info.first_published == datetime(2012, 1, 22, 5, 8, 17, 91441)
    assert info.latest_published == datetime(2026, 5, 14, 19, 25, 26, 443000)
    assert info.repo_url == "https://github.com/psf/requests"
    assert info.summary == "Python HTTP for Humans."
    assert info.latest_version == "2.34.2"


def test_pypi_first_published_is_the_earliest_upload(mocked):
    data = fixture("pypi_requests.json")
    earliest = min(f["upload_time_iso_8601"] for files in data["releases"].values() for f in files)
    mocked.get(PYPI.format("requests"), json=data)
    info = fetch_pypi("requests")
    assert info.first_published.isoformat().startswith(earliest[:19])


def test_pypi_without_releases_key_falls_back_to_urls(mocked):
    data = fixture("pypi_requests.json")
    del data["releases"]
    mocked.get(PYPI.format("requests"), json=data)
    info = fetch_pypi("requests")
    assert info.exists is True
    assert info.release_count is None
    assert info.first_published is None
    assert info.latest_published is not None


def test_pypi_not_found(mocked):
    mocked.get(PYPI.format("reqeusts-pro"), status=404, json={"message": "Not Found"})
    info = fetch_pypi("reqeusts-pro")
    assert info.exists is False
    assert info.unknown is False


@pytest.mark.parametrize("status", [500, 502, 503, 403, 418])
def test_pypi_error_status_is_unknown_not_safe(mocked, status):
    mocked.get(PYPI.format("requests"), status=status)
    info = fetch_pypi("requests")
    assert info.exists is None
    assert info.unknown is True


def test_5xx_is_retried_twice_then_unknown(mocked):
    mocked.get(PYPI.format("requests"), status=503)
    assert fetch_pypi("requests").unknown
    assert len(mocked.calls) == 3  # first try + 2 retries


def test_429_is_retried_and_can_recover(mocked):
    url = PYPI.format("requests")
    mocked.get(url, status=429)
    mocked.get(url, json=fixture("pypi_requests.json"))
    info = fetch_pypi("requests")
    assert info.exists is True
    assert len(mocked.calls) == 2


def test_404_is_not_retried(mocked):
    mocked.get(PYPI.format("nope-not-here"), status=404)
    fetch_pypi("nope-not-here")
    assert len(mocked.calls) == 1


def test_timeout_is_unknown(mocked):
    mocked.get(PYPI.format("requests"), body=requests.exceptions.ConnectTimeout())
    assert fetch_pypi("requests").unknown


def test_connection_error_is_unknown(mocked):
    mocked.get(PYPI.format("requests"), body=requests.exceptions.ConnectionError())
    assert fetch_pypi("requests").unknown


@pytest.mark.parametrize(
    "body",
    [
        "<html>Service Unavailable</html>",
        '{"info": ',
        "[1, 2, 3]",
        '{"no_info_here": true}',
        '{"info": "not an object"}',
        '{"info": {}, "releases": {"1.0": [{"upload_time_iso_8601": 12345}]}}',
    ],
)
def test_pypi_malformed_body_is_unknown_or_harmless(mocked, body):
    mocked.get(PYPI.format("requests"), body=body, content_type="application/json")
    info = fetch_pypi("requests")
    # Garbage must never come back as a clean, confident "exists" with dates.
    assert info.unknown or (info.exists and info.first_published is None)


def test_pypi_summary_is_collapsed_and_truncated(mocked):
    data = fixture("pypi_requests.json")
    data["info"]["summary"] = "Line one\r\n\x0bline two " + "x" * 600
    mocked.get(PYPI.format("requests"), json=data)
    summary = fetch_pypi("requests").summary
    assert summary.startswith("Line one line two")
    assert len(summary) == 500


def test_pypi_repo_prefers_a_code_host_over_docs(mocked):
    data = fixture("pypi_requests.json")
    data["info"]["project_urls"] = {
        "Homepage": "https://example.org",
        "Documentation": "https://docs.example.org",
        "Tracker": "https://gitlab.com/acme/widget/-/issues",
    }
    mocked.get(PYPI.format("requests"), json=data)
    assert fetch_pypi("requests").repo_url == "https://gitlab.com/acme/widget"


def test_pypi_repo_prefers_source_link_and_trims_to_the_repo_root(mocked):
    # Real flask-sqlalchemy metadata lists the issue tracker before the source.
    data = fixture("pypi_requests.json")
    data["info"]["project_urls"] = {
        "Changes": "https://flask-sqlalchemy.readthedocs.io/changes/",
        "Issue Tracker": "https://github.com/pallets-eco/flask-sqlalchemy/issues/",
        "Source": "https://github.com/pallets-eco/flask-sqlalchemy/tree/main/",
    }
    mocked.get(PYPI.format("requests"), json=data)
    assert fetch_pypi("requests").repo_url == "https://github.com/pallets-eco/flask-sqlalchemy"


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://github.com/a/b/issues/", "https://github.com/a/b"),
        ("https://github.com/a/b.git", "https://github.com/a/b"),
        (
            "https://gitlab.com/group/sub/project/-/tree/main",
            "https://gitlab.com/group/sub/project",
        ),
        ("https://bitbucket.org/a/b/src/master/", "https://bitbucket.org/a/b"),
        ("https://github.com/a", "https://github.com/a"),
    ],
)
def test_repo_root(url, expected):
    assert _repo_root(url) == expected


def test_pypi_repo_falls_back_to_a_source_label(mocked):
    data = fixture("pypi_requests.json")
    data["info"]["project_urls"] = {"Source Code": "https://hg.example.org/widget"}
    mocked.get(PYPI.format("requests"), json=data)
    assert fetch_pypi("requests").repo_url == "https://hg.example.org/widget"


def test_pypi_no_repo(mocked):
    data = fixture("pypi_requests.json")
    data["info"]["project_urls"] = {"Documentation": "https://docs.example.org"}
    data["info"]["home_page"] = None
    mocked.get(PYPI.format("requests"), json=data)
    assert fetch_pypi("requests").repo_url is None


@pytest.mark.parametrize(
    "url",
    [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "https://user:pass@github.com/x/y",
        "https://github.com/x/y\nSet-Cookie: a=b",
        "//github.com/x/y",
        "https://github.com/" + "a" * 600,
    ],
)
def test_pypi_hostile_repo_urls_are_dropped(mocked, url):
    data = fixture("pypi_requests.json")
    data["info"]["project_urls"] = {"Source": url}
    data["info"]["home_page"] = None
    mocked.get(PYPI.format("requests"), json=data)
    assert fetch_pypi("requests").repo_url is None


# ---- npm ----


def test_npm_found(mocked):
    mocked.get(NPM.format("left-pad"), json=fixture("npm_left-pad.json"))
    info = fetch_npm("left-pad")
    assert info.exists is True
    assert info.release_count == 15
    assert info.first_published == datetime(2014, 3, 14, 9, 9, 20, 762000)
    assert info.latest_version == "1.3.0"
    assert info.repo_url == "https://github.com/stevemao/left-pad"
    assert info.summary == "String left pad"
    assert info.security_holder is False


def test_npm_security_holder_is_detected(mocked):
    mocked.get(NPM.format("crossenv"), json=fixture("npm_crossenv.json"))
    info = fetch_npm("crossenv")
    assert info.exists is True
    assert info.security_holder is True
    assert info.latest_version == "0.0.2-security"


def test_npm_fully_unpublished_package_counts_as_missing(mocked):
    body = {
        "_id": "gone-pkg",
        "name": "gone-pkg",
        "time": {
            "created": "2023-01-01T00:00:00.000Z",
            "modified": "2023-01-02T00:00:00.000Z",
            "unpublished": {"time": "2023-01-02T00:00:00.000Z", "versions": ["1.0.0"]},
        },
    }
    mocked.get(NPM.format("gone-pkg"), json=body)
    info = fetch_npm("gone-pkg")
    assert info.exists is False
    assert info.unpublished is True


def test_npm_scoped_name_is_fully_encoded(mocked):
    mocked.get("https://registry.npmjs.org/%40types%2Fnode", json=fixture("npm_left-pad.json"))
    assert fetch_npm("@types/node").exists is True
    assert mocked.calls[0].request.url == "https://registry.npmjs.org/%40types%2Fnode"


def test_npm_not_found(mocked):
    mocked.get(NPM.format("left-padd"), status=404, json={"error": "Not found"})
    assert fetch_npm("left-padd").exists is False


def test_npm_server_error_is_unknown(mocked):
    mocked.get(NPM.format("left-pad"), status=500)
    assert fetch_npm("left-pad").unknown


def test_npm_malformed_json_is_unknown(mocked):
    mocked.get(NPM.format("left-pad"), body="{oops", content_type="application/json")
    assert fetch_npm("left-pad").unknown


def test_npm_wrong_shape_is_unknown(mocked):
    mocked.get(NPM.format("left-pad"), json={"time": "yesterday", "versions": []})
    assert fetch_npm("left-pad").unknown


def test_npm_missing_created_uses_earliest_version(mocked):
    data = fixture("npm_left-pad.json")
    del data["time"]["created"]
    mocked.get(NPM.format("left-pad"), json=data)
    assert fetch_npm("left-pad").first_published == datetime(2014, 3, 14, 9, 9, 20, 762000)


@pytest.mark.parametrize(
    "repository,expected",
    [
        ({"type": "git", "url": "git+https://github.com/a/b.git"}, "https://github.com/a/b"),
        ("git+ssh://git@github.com/a/b.git", "https://github.com/a/b"),
        ("git://github.com/a/b.git", "https://github.com/a/b"),
        ("git@github.com:a/b.git", "https://github.com/a/b"),
        ("github:a/b", "https://github.com/a/b"),
        ("gitlab:a/b", "https://gitlab.com/a/b"),
        ("a/b", "https://github.com/a/b"),
        ("https://gitlab.com/group/sub/project", "https://gitlab.com/group/sub/project"),
        ("javascript:alert(1)", None),
        ({"url": 42}, None),
        (None, None),
        ("", None),
    ],
)
def test_npm_repository_shapes(repository, expected):
    assert _npm_repo_url(repository) == expected


# ---- caching and plumbing ----


def test_successful_lookups_are_cached(mocked):
    mocked.get(PYPI.format("requests"), json=fixture("pypi_requests.json"))
    fetch_pypi("requests")
    fetch_pypi("requests")
    assert len(mocked.calls) == 1


def test_404s_are_not_cached(mocked):
    # A hallucinated name that somebody registers this afternoon must be noticed.
    mocked.get(PYPI.format("fresh-squat"), status=404)
    fetch_pypi("fresh-squat")
    fetch_pypi("fresh-squat")
    assert len(mocked.calls) == 2


def test_requests_carry_the_user_agent(mocked):
    mocked.get(PYPI.format("requests"), json=fixture("pypi_requests.json"))
    fetch_pypi("requests")
    agent = mocked.calls[0].request.headers["User-Agent"]
    assert agent.startswith("Assay/1.0 (student security project; +")


def test_fetch_dispatches_by_ecosystem(mocked):
    mocked.get(NPM.format("left-pad"), json=fixture("npm_left-pad.json"))
    assert fetch("npm", "left-pad").ecosystem == "npm"
    with pytest.raises(ValueError):
        fetch("cargo", "serde")


def test_invalid_names_never_reach_the_network(mocked):
    with pytest.raises(InvalidPackageName):
        fetch_pypi("../admin")
    assert len(mocked.calls) == 0


def test_has_version():
    pypi = PackageInfo("pypi", "x", exists=True, versions=frozenset({"1.0", "2.0rc1"}))
    assert registries.has_version(pypi, "1.0.0") and registries.has_version(pypi, "2.0-RC1")
    assert registries.has_version(pypi, "3") is False
    npm = PackageInfo("npm", "x", exists=True, versions=frozenset({"1.0.0"}))
    assert registries.has_version(npm, "1.0.0+build5")
    assert registries.has_version(npm, "1.0.1") is False
    assert registries.has_version(PackageInfo("npm", "x", exists=None), "1.0.0") is None


def test_yanked_releases_are_recorded(mocked):
    def files(*flags):
        return [{"upload_time_iso_8601": "2020-01-01T00:00:00Z", "yanked": y} for y in flags]

    releases = {"1.0": files(False), "1.1": files(True, True), "1.2": files(True, False), "2": []}
    mocked.get("https://pypi.org/pypi/x/json", json={"info": {}, "releases": releases})
    info = registries.fetch("pypi", "x")
    assert info.versions == {"1.0", "1.1", "1.2"} and info.yanked == {"1.1"}
