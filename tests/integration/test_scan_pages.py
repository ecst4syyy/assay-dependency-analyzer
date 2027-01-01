import re
from datetime import timedelta

import pytest

from app.models import Advisory, AuditLog, Finding, Scan, Signal, User
from app.models.types import utcnow
from app.services.demo import DEMO_EMAIL, seed
from tests.conftest import login


@pytest.fixture
def alice(make_user):
    return make_user()


def add_scan(db, user, verdicts=("safe",), **fields):
    scan = Scan(
        user_id=user.id,
        input_type="paste",
        input_hash="0" * 64,
        package_count=len(verdicts),
        status="complete",
        worst_verdict=verdicts[0] if verdicts else None,
        findings=[
            Finding(ecosystem="pypi", name=f"pkg-{v}-{i}", verdict=v)
            for i, v in enumerate(verdicts)
        ],
    )
    for key, value in fields.items():
        setattr(scan, key, value)
    db.session.add(scan)
    db.session.commit()
    return scan


@pytest.mark.parametrize("path", ["/scan/new", "/scan/history", "/scan/1"])
def test_pages_need_a_login(client, path):
    resp = client.get(path)
    assert resp.status_code == 302 and "/auth/login" in resp.headers["Location"]


def test_login_lands_on_a_working_page(client, alice):
    resp = client.post(
        "/auth/login",
        data={"email": alice.email, "password": "correct horse battery"},
        follow_redirects=True,
    )
    assert resp.status_code == 200 and resp.request.path == "/scan/new"
    assert client.get("/").headers["Location"] == "/scan/new"


def test_every_navigation_link_works(client, alice):
    for signed_in in (False, True):
        if signed_in:
            login(client)
        html = client.get("/", follow_redirects=True).text
        links = set(re.findall(r'href="(/[^"]*)"', html))
        assert len(links) > 3
        for link in links:
            assert client.get(link, follow_redirects=True).status_code == 200, link


def test_scan_form_is_honest_about_not_working_yet(client, alice):
    login(client)
    html = client.get("/scan/new").text
    assert "available yet" in html
    assert re.search(r"<input[^>]*disabled[^>]*type=\"submit\"", html)


def test_history_is_empty_then_lists_own_scans_newest_first(client, db, alice):
    login(client)
    assert "scanned anything yet" in client.get("/scan/history").text
    old = add_scan(db, alice, created_at=utcnow() - timedelta(days=2), source_label="old.txt")
    new = add_scan(db, alice, ("danger", "safe"), source_label="new.txt")
    html = client.get("/scan/history").text
    assert html.index("new.txt") < html.index("old.txt")
    assert f"/scan/{old.id}" in html and f"/scan/{new.id}" in html
    assert "2 packages" in html and "1 package<" in html


def test_history_pages(client, db, alice):
    login(client)
    for _ in range(21):
        add_scan(db, alice)
    assert "Page 1 of 2" in client.get("/scan/history").text
    assert client.get("/scan/history?page=2").text.count("<li>") == 1
    assert client.get("/scan/history?page=3").status_code == 404
    assert client.get("/scan/history?page=x").status_code == 200


def test_results_show_every_signal_and_the_total(client, db, alice):
    scan = add_scan(db, alice, ("danger",))
    finding = scan.findings[0]
    finding.score = 120
    finding.signals = [
        Signal(code="LLM_PATTERN", weight=20, explanation="Odd name."),
        Signal(code="NOT_FOUND", weight=100, explanation="Does not exist."),
    ]
    db.session.commit()
    login(client)
    html = client.get(f"/scan/{scan.id}").text
    for text in ("+20", "Odd name.", "+100", "Does not exist.", ">120<", "Danger"):
        assert text in html
    assert finding.main_signal.code == "NOT_FOUND"


def test_results_are_sorted_worst_first_with_counts(client, db, alice):
    scan = add_scan(db, alice, ("safe", "unknown", "danger", "caution", "safe"))
    login(client)
    html = client.get(f"/scan/{scan.id}").text
    assert re.findall(r'data-verdict="(\w+)"', html) == [
        "danger",
        "caution",
        "unknown",
        "safe",
        "safe",
    ]
    assert "2 Safe" in html and "1 Danger" in html


@pytest.mark.parametrize("status,text", [("failed", "scan failed"), ("pending", "finished yet")])
def test_unfinished_scans_say_so(client, db, alice, status, text):
    scan = add_scan(db, alice, (), status=status)
    login(client)
    assert text in client.get(f"/scan/{scan.id}").text
    assert client.get("/scan/history").status_code == 200


def test_hostile_registry_text_is_escaped(client, db, alice):
    evil = "<script>alert(1)</script>"
    scan = add_scan(db, alice, ("danger",), source_label=evil)
    finding = scan.findings[0]
    finding.name = evil
    finding.exists_flag = True
    finding.repo_url = 'https://x.example/"onmouseover="alert(1)'
    finding.signals = [Signal(code="X", weight=1, explanation=evil)]
    finding.advisories = [Advisory(osv_id=evil, severity=evil[:16], summary=evil + "x" * 480)]
    db.session.commit()
    login(client)
    for path in (f"/scan/{scan.id}", "/scan/history"):
        html = client.get(path).text
        assert "<script>alert" not in html and '"onmouseover' not in html
        assert "&lt;script&gt;" in html


def test_demo_data_adds_up_and_can_be_reseeded(app, db, client):
    first = app.test_cli_runner().invoke(args=["seed-demo"])
    assert first.exit_code == 0 and DEMO_EMAIL in first.output
    email, password = seed()
    assert password not in first.output
    assert db.session.query(User).count() == 1 and db.session.query(Scan).count() == 2
    assert db.session.query(Finding).count() == 6  # the first run's rows are gone
    for finding in db.session.query(Finding):
        assert finding.score == sum(s.weight for s in finding.signals)
        if finding.verdict != "unknown":
            expected = (
                "danger" if finding.score >= 60 else "caution" if finding.score >= 25 else "safe"
            )
            assert finding.verdict == expected
    login(client, email, password)
    html = client.get("/scan/history").text
    for link in re.findall(r'href="(/scan/\d+)"', html):
        assert client.get(link).status_code == 200


def test_admin_view_is_recorded(client, db, alice, make_user):
    scan = add_scan(db, alice)
    make_user("admin@example.com", role="admin")
    login(client, "admin@example.com")
    assert client.get(f"/scan/{scan.id}").status_code == 200
    assert db.session.query(AuditLog).filter_by(event="ADMIN_VIEW_SCAN").count() == 1
