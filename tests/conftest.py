import re

import pytest
import responses
from flask import g

from app import create_app
from app.extensions import db as _db
from app.models import User
from app.services.passwords import hash_password
from tests.scan_mocks import FakeInternet

PASSWORD = "correct horse battery"


def _build(overrides=None):
    app = create_app("testing", overrides)

    # The context pushed below outlives each request, and with it `g`, where the
    # signed-in user and CSRF result are cached. Empty it as a real server would,
    # or a second client would be treated as the first one's user.
    @app.teardown_request
    def forget_request_state(exc):
        g._get_current_object().__dict__.clear()

    ctx = app.app_context()
    ctx.push()
    _db.create_all()
    return app, ctx


def _teardown(ctx):
    _db.session.remove()
    _db.drop_all()
    ctx.pop()


@pytest.fixture
def app():
    app, ctx = _build()
    yield app
    _teardown(ctx)


@pytest.fixture
def make_app():
    """Build an app with config overrides, e.g. CSRF or rate limiting switched on."""
    contexts = []

    def factory(**overrides):
        app, ctx = _build(overrides)
        contexts.append(ctx)
        return app

    yield factory
    for ctx in reversed(contexts):
        _teardown(ctx)


@pytest.fixture
def db(app):
    return _db


@pytest.fixture
def make_user():
    def factory(email="alice@example.com", password=PASSWORD, role="user", is_active=True):
        user = User(
            email=email, password_hash=hash_password(password), role=role, is_active=is_active
        )
        _db.session.add(user)
        _db.session.commit()
        return user

    return factory


def login(client, email="alice@example.com", password=PASSWORD):
    return client.post("/auth/login", data={"email": email, "password": password})


def csrf_token_from(html):
    match = re.search(r'name="csrf_token" type="hidden" value="([^"]+)"', html) or re.search(
        r'name="csrf_token" value="([^"]+)"', html
    )
    assert match, "no CSRF token in page"
    return match.group(1)


@pytest.fixture
def internet():
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        yield FakeInternet(rsps)
