import pytest
import requests
import responses

from app.services.downloads import monthly_downloads
from app.services.registries import InvalidPackageName

PYPISTATS = "https://pypistats.org/api/packages/{}/recent"
NPM = "https://api.npmjs.org/downloads/point/last-month/{}"

# Shapes copied from real responses (November 2026).
PYPISTATS_BODY = {
    "data": {"last_day": 541819, "last_month": 12649720, "last_week": 3101524},
    "package": "flask-sqlalchemy",
    "type": "recent_downloads",
}
NPM_BODY = {
    "downloads": 10589425,
    "start": "2026-10-05",
    "end": "2026-11-03",
    "package": "left-pad",
}


@pytest.fixture
def mocked(app):
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        yield rsps


def test_pypi_monthly_count(mocked):
    mocked.get(PYPISTATS.format("flask-sqlalchemy"), json=PYPISTATS_BODY)
    assert monthly_downloads("pypi", "flask-sqlalchemy") == 12649720


def test_npm_monthly_count(mocked):
    mocked.get(NPM.format("left-pad"), json=NPM_BODY)
    assert monthly_downloads("npm", "left-pad") == 10589425


def test_npm_scoped_name_is_encoded(mocked):
    mocked.get(NPM.format("%40types%2Fnode"), json={**NPM_BODY, "package": "@types/node"})
    assert monthly_downloads("npm", "@types/node") == 10589425


def test_zero_downloads_is_a_real_answer(mocked):
    mocked.get(NPM.format("brand-new-thing"), json={**NPM_BODY, "downloads": 0})
    assert monthly_downloads("npm", "brand-new-thing") == 0


@pytest.mark.parametrize("ecosystem,url", [("pypi", PYPISTATS), ("npm", NPM)])
def test_404_means_no_data_not_zero(mocked, ecosystem, url):
    # pypistats lags a day or so behind new uploads, so 404 says nothing about popularity.
    mocked.get(url.format("some-package"), status=404)
    assert monthly_downloads(ecosystem, "some-package") is None
    assert len(mocked.calls) == 1


def test_rate_limit_is_retried_then_given_up_quietly(mocked):
    mocked.get(PYPISTATS.format("requests"), status=429)
    assert monthly_downloads("pypi", "requests") is None
    assert len(mocked.calls) == 3


def test_rate_limit_can_recover(mocked):
    url = PYPISTATS.format("requests")
    mocked.get(url, status=429)
    mocked.get(url, json=PYPISTATS_BODY)
    assert monthly_downloads("pypi", "requests") == 12649720


@pytest.mark.parametrize("status", [500, 503, 403])
def test_server_errors_mean_no_data(mocked, status):
    mocked.get(NPM.format("left-pad"), status=status)
    assert monthly_downloads("npm", "left-pad") is None


@pytest.mark.parametrize(
    "error", [requests.exceptions.ReadTimeout(), requests.exceptions.ConnectionError()]
)
def test_network_failures_mean_no_data(mocked, error):
    mocked.get(NPM.format("left-pad"), body=error)
    assert monthly_downloads("npm", "left-pad") is None


@pytest.mark.parametrize(
    "body",
    [
        '{"data": {}}',
        '{"data": {"last_month": -1}}',
        '{"data": {"last_month": "12"}}',
        '{"data": {"last_month": true}}',
        '{"data": "nope"}',
        "[]",
        "not json",
    ],
)
def test_odd_pypistats_bodies_mean_no_data(mocked, body):
    mocked.get(PYPISTATS.format("requests"), body=body, content_type="application/json")
    assert monthly_downloads("pypi", "requests") is None


def test_counts_are_cached(mocked):
    mocked.get(NPM.format("left-pad"), json=NPM_BODY)
    monthly_downloads("npm", "left-pad")
    monthly_downloads("npm", "left-pad")
    assert len(mocked.calls) == 1


def test_invalid_names_never_reach_the_network(mocked):
    with pytest.raises(InvalidPackageName):
        monthly_downloads("pypi", "../../evil")
    assert len(mocked.calls) == 0


def test_unknown_ecosystem():
    with pytest.raises(ValueError):
        monthly_downloads("cargo", "serde")
