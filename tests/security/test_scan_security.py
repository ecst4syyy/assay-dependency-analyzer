"""CSRF, rate limiting, XSS and ownership for scans started through the form."""

import io
import re

from app.extensions import db
from app.models import Scan
from tests.conftest import csrf_token_from, login

PASTE = {"input_type": "paste", "content": "pip install zzfake", "ecosystem": "pypi"}


def test_scan_needs_a_csrf_token(make_app, make_user, internet):
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    make_user()
    token = csrf_token_from(client.get("/auth/login").text)
    client.post(
        "/auth/login",
        data={
            "email": "alice@example.com",
            "password": "correct horse battery",
            "csrf_token": token,
        },
    )
    assert client.post("/scan/new", data=PASTE).status_code == 400
    assert db.session.query(Scan).count() == 0
    token = csrf_token_from(client.get("/scan/new").text)
    assert client.post("/scan/new", data={**PASTE, "csrf_token": token}).status_code == 302


def test_ten_scans_a_minute_per_user(make_app, make_user, internet):
    app = make_app(RATELIMIT_ENABLED=True)
    make_user()
    make_user("bob@example.com")
    alice, bob = app.test_client(), app.test_client()
    login(alice)
    login(bob, "bob@example.com")
    codes = [alice.post("/scan/new", data=PASTE).status_code for _ in range(11)]
    assert codes == [302] * 10 + [429]
    assert alice.get("/scan/new").status_code == 200  # only starting a scan is limited
    assert bob.post("/scan/new", data=PASTE).status_code == 302


def test_registry_description_is_escaped(client, make_user, internet):
    evil = "<script>alert(1)</script>"
    internet.pypi("nasty", summary=evil + "A" * 2000, version="<b>1</b>")
    internet.advisory("nasty", "GHSA-1", summary=evil)
    make_user()
    login(client)
    html = client.post(
        "/scan/new", data={**PASTE, "content": "pip install nasty"}, follow_redirects=True
    ).text
    assert html.count("&lt;script&gt;alert(1)") == 2
    assert "<script>alert" not in html and "<b>1" not in html
    assert "A" * 501 not in html


def test_hostile_upload_name_is_escaped(client, make_user, internet):
    make_user()
    login(client)
    name = "<img src=x onerror=alert(1)>.txt"
    data = {"input_type": "upload", "ecosystem": "pypi", "file": (io.BytesIO(b"zzfake"), name)}
    html = client.post(
        "/scan/new", data=data, content_type="multipart/form-data", follow_redirects=True
    ).text
    assert "<img src=x" not in html


def test_nobody_else_can_open_a_new_scan(app, client, make_user, internet):
    make_user()
    make_user("bob@example.com")
    login(client)
    location = client.post("/scan/new", data=PASTE).headers["Location"]
    bob = app.test_client()
    login(bob, "bob@example.com")
    assert re.fullmatch(r"/scan/\d+", location)
    assert client.get(location).status_code == 200
    assert bob.get(location).status_code == 404


def test_names_never_change_the_host(client, make_user, internet):
    make_user()
    login(client)
    for name in ("../x", "a@evil.com", "a\nb", "https://evil.com/a", "a?b=c", "a#b"):
        client.post(
            "/scan/new", data={**PASTE, "input_type": "single", "content": "", "name": name}
        )
    hosts = {c.request.url.split("/")[2] for c in internet.rsps.calls}
    assert "evil.com" not in hosts
    assert hosts <= {"pypi.org", "api.osv.dev", "pypistats.org"}
