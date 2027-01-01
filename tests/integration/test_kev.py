from datetime import date, datetime

import pytest
import requests
import responses

from app.models import KevEntry
from app.services import kev

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def entry(cve="CVE-2021-44228", **overrides):
    return {
        "cveID": cve,
        "vendorProject": "Apache",
        "product": "Log4j2",
        "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
        "dateAdded": "2021-12-10",
        "dueDate": "2021-12-24",
        "knownRansomwareCampaignUse": "Known",
        **overrides,
    }


def feed(*entries):
    return {"count": len(entries), "vulnerabilities": list(entries)}


@pytest.fixture
def mocked(app):
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        yield rsps


def run(app):
    return app.test_cli_runner().invoke(args=["sync-kev"])


def stored(db):
    return set(db.session.execute(db.select(KevEntry.cve_id)).scalars())


def test_sync_stores_the_feed(app, db, mocked):
    mocked.get(
        URL, json=feed(entry(), entry("CVE-2026-1000", knownRansomwareCampaignUse="Unknown"))
    )
    result = run(app)
    assert result.exit_code == 0 and "kev: 2 added" in result.output
    row = db.session.get(KevEntry, "CVE-2021-44228")
    assert (row.vendor_project, row.product) == ("Apache", "Log4j2")
    assert (row.date_added, row.due_date) == (date(2021, 12, 10), date(2021, 12, 24))
    assert row.ransomware_use is True
    assert db.session.get(KevEntry, "CVE-2026-1000").ransomware_use is False


def test_resync_updates_adds_and_removes(app, db, mocked):
    mocked.get(URL, json=feed(entry(), entry("CVE-2026-1000")))
    mocked.get(URL, json=feed(entry(product="Log4j"), entry("CVE-2026-2000")))
    run(app)
    db.session.execute(db.update(KevEntry).values(synced_at=datetime(2020, 1, 1)))
    db.session.commit()
    result = run(app)
    # Two requests also proves the feed is never served from the cache.
    assert len(mocked.calls) == 2
    assert "kev: 1 added, 1 refreshed, 1 removed" in result.output
    assert stored(db) == {"CVE-2021-44228", "CVE-2026-2000"}
    row = db.session.get(KevEntry, "CVE-2021-44228")
    assert row.product == "Log4j" and row.synced_at.year > 2020


@pytest.mark.parametrize(
    "reply",
    [
        {"status": 503},
        {"status": 403},
        {"body": requests.exceptions.ConnectionError()},
        {"body": "<html>"},
        {"json": []},
        {"json": {"count": 0, "vulnerabilities": []}},
        {"json": {"count": 1883, "vulnerabilities": [entry("CVE-2026-1000")]}},
        {"json": {"count": 1, "vulnerabilities": [{"cveID": "nope"}]}},
        {"status": 302, "headers": {"Location": "https://evil.example/kev.json"}},
    ],
)
def test_a_bad_feed_fails_loudly_and_keeps_the_old_data(app, db, mocked, reply):
    mocked.get(URL, json=feed(entry()))
    mocked.get(URL, **reply)
    run(app)
    result = run(app)
    assert result.exit_code == 1 and "existing data kept" in result.output
    assert stored(db) == {"CVE-2021-44228"}


def test_invalid_entries_are_skipped_and_fields_cleaned(app, db, mocked):
    odd = entry("CVE-2026-1000", vendorProject="v" * 400, product=None, dueDate="soon")
    mocked.get(URL, json=feed(odd, entry("not-a-cve"), "x"))
    assert "2 invalid entries skipped" in run(app).output
    row = db.session.get(KevEntry, "CVE-2026-1000")
    assert len(row.vendor_project) == 255 and row.product is None and row.due_date is None


def test_lookups_use_the_table_and_never_the_network(db, mocked, monkeypatch):
    monkeypatch.setattr(kev, "LOOKUP_CHUNK", 2)
    db.session.add_all([KevEntry(cve_id="CVE-2021-44228"), KevEntry(cve_id="CVE-2026-1000")])
    db.session.commit()
    wanted = ["CVE-2021-44228", "CVE-2026-1000", "CVE-2000-0001", "CVE-2000-0002"]
    assert set(kev.find_listed(wanted)) == {"CVE-2021-44228", "CVE-2026-1000"}
    assert kev.find_listed([]) == {}
    assert len(mocked.calls) == 0


def test_last_synced_tells_never_synced_from_not_listed(app, db, mocked):
    assert kev.last_synced() is None
    mocked.get(URL, json=feed(entry()))
    run(app)
    assert kev.last_synced() is not None
