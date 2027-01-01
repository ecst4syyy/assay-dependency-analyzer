"""User B must not be able to see that user A's objects even exist."""

from app.models import Scan
from tests.conftest import login


def alices_scan(db, make_user):
    alice = make_user()
    make_user("bob@example.com")
    scan = Scan(user_id=alice.id, input_type="paste", input_hash="0" * 64, source_label="secret")
    db.session.add(scan)
    db.session.commit()
    return scan


def test_another_users_scan_is_404_exactly_like_a_missing_one(client, db, make_user):
    scan = alices_scan(db, make_user)
    login(client, "bob@example.com")
    theirs, missing = client.get(f"/scan/{scan.id}"), client.get("/scan/999999")
    assert theirs.status_code == missing.status_code == 404
    assert theirs.data == missing.data


def test_history_never_lists_another_users_scans(client, db, make_user):
    alices_scan(db, make_user)
    login(client, "bob@example.com")
    assert "secret" not in client.get("/scan/history").text
