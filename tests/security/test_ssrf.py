"""A package name, or a registry's response, must never change where we connect."""

from urllib.parse import urlsplit

import pytest
import responses

from app.services.http import DisallowedHostError, check_url, get_session
from app.services.registries import (
    NPM_URL,
    PYPI_URL,
    InvalidPackageName,
    build_url,
    fetch_npm,
    fetch_pypi,
)

EVIL = "https://evil.example/steal"


@pytest.fixture
def mocked(app):
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        # Register the attacker's host too, so that if the guard ever failed the
        # request would "succeed" here and the call count below would catch it.
        rsps.get(EVIL, body="pwned")
        rsps.get("https://169.254.169.254/latest/meta-data/", body="pwned")
        yield rsps


def evil_calls(rsps):
    return [
        c
        for c in rsps.calls
        if urlsplit(c.request.url).hostname != "pypi.org"
        and urlsplit(c.request.url).hostname != "registry.npmjs.org"
    ]


@pytest.mark.parametrize(
    "ecosystem,name",
    [
        ("pypi", "../"),
        ("pypi", "../../evil.example"),
        ("pypi", "@evil.com"),
        ("npm", "@evil.com"),
        ("pypi", "requests\nHost: evil.example"),
        ("pypi", "requests\r\n\r\nGET / HTTP/1.1"),
        ("pypi", "https://evil.example/"),
        ("npm", "http://169.254.169.254/latest/meta-data/"),
        ("pypi", "evil.example/x"),
        ("pypi", "requests?x=@evil.example"),
        ("pypi", "requests#@evil.example"),
        ("pypi", "requests%2F..%2F..%2Fevil"),
        ("pypi", "requests@evil.example"),
        ("npm", "@evil.example/../../x"),
        ("pypi", ""),
        ("pypi", " "),
    ],
)
def test_crafted_names_are_refused_before_any_url_is_built(ecosystem, name):
    template = PYPI_URL if ecosystem == "pypi" else NPM_URL
    with pytest.raises(InvalidPackageName):
        build_url(template, ecosystem, name)


@pytest.mark.parametrize(
    "ecosystem,name,expected_path",
    [
        ("pypi", "requests", "/pypi/requests/json"),
        ("pypi", "zope.interface", "/pypi/zope.interface/json"),
        ("npm", "@evil.com/x", "/%40evil.com%2Fx"),
        ("npm", "@types/node", "/%40types%2Fnode"),
        ("npm", "socket.io", "/socket.io"),
    ],
)
def test_valid_names_stay_on_the_registry_host(ecosystem, name, expected_path):
    template = PYPI_URL if ecosystem == "pypi" else NPM_URL
    url = build_url(template, ecosystem, name)
    parts = urlsplit(url)
    assert parts.scheme == "https"
    assert parts.hostname == ("pypi.org" if ecosystem == "pypi" else "registry.npmjs.org")
    assert parts.username is None and parts.port is None
    assert parts.path == expected_path
    assert parts.query == "" and parts.fragment == ""


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/",
        "http://pypi.org/pypi/requests/json",
        "https://pypi.org.evil.example/",
        "https://pypi.org@evil.example/",
        "https://user:pass@pypi.org/",
        "https://pypi.org:8443/",
        "https://169.254.169.254/latest/meta-data/",
        "https://localhost/",
        "file:///etc/passwd",
        "gopher://pypi.org/",
        "https://evil.example#pypi.org",
        "https://evil.example\\@pypi.org/",
    ],
)
def test_url_guard_rejects_anything_off_the_allow_list(app, url):
    with pytest.raises(DisallowedHostError):
        check_url(url, app.config["ALLOWED_HOSTS"])


def test_session_refuses_direct_requests_off_the_allow_list(mocked):
    with pytest.raises(DisallowedHostError):
        get_session().get(EVIL)
    assert evil_calls(mocked) == []


@pytest.mark.parametrize(
    "location",
    [
        EVIL,
        "//evil.example/steal",  # scheme-relative: no "://" but still a new host
        "http://pypi.org/pypi/requests/json",  # downgrade to plain http
        "https://169.254.169.254/latest/meta-data/",
    ],
)
def test_redirects_off_the_allow_list_are_not_followed(mocked, location):
    mocked.get(PYPI_URL.format(name="requests"), status=302, headers={"Location": location})
    info = fetch_pypi("requests")
    assert info.unknown
    assert evil_calls(mocked) == []


def test_redirects_within_the_registry_are_followed(mocked):
    mocked.get(
        NPM_URL.format(name="left-pad"),
        status=301,
        headers={"Location": "https://registry.npmjs.org/left-pad-canonical"},
    )
    mocked.get("https://registry.npmjs.org/left-pad-canonical", status=404)
    assert fetch_npm("left-pad").exists is False


def test_redirect_loops_are_capped(mocked):
    url = PYPI_URL.format(name="requests")
    mocked.get(url, status=302, headers={"Location": url})
    assert fetch_pypi("requests").unknown
    assert len(mocked.calls) <= 4


def test_environment_proxies_and_netrc_are_ignored(app):
    assert get_session().trust_env is False
