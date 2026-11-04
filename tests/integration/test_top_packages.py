import json

import pytest

from app.cli import DEFAULT_TOP_PACKAGES
from app.models import TopPackage
from app.services.typosquat import find_typosquat, llm_patterns, load_popular


def run_sync(app, path):
    return app.test_cli_runner().invoke(args=["sync-top-packages", "--file", str(path)])


def rows(db, ecosystem):
    return {
        r.name: r.rank_pos
        for r in db.session.execute(db.select(TopPackage).filter_by(ecosystem=ecosystem)).scalars()
    }


def write(tmp_path, data, name="top.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return path


def test_sync_loads_and_normalises(app, db, tmp_path):
    path = write(tmp_path, {"pypi": ["boto3", "Typing_Extensions", "requests"], "npm": ["semver"]})
    result = run_sync(app, path)
    assert result.exit_code == 0, result.output
    assert "pypi: 3 added" in result.output
    assert rows(db, "pypi") == {"boto3": 1, "typing-extensions": 2, "requests": 3}
    assert rows(db, "npm") == {"semver": 1}


def test_sync_is_idempotent(app, db, tmp_path):
    path = write(tmp_path, {"pypi": ["boto3", "requests"]})
    run_sync(app, path)
    result = run_sync(app, path)
    assert "pypi: 0 added, 0 updated, 0 removed" in result.output
    assert db.session.query(TopPackage).count() == 2


def test_sync_updates_ranks_and_removes_dropped_names(app, db, tmp_path):
    run_sync(app, write(tmp_path, {"pypi": ["boto3", "requests", "six"]}, "a.json"))
    result = run_sync(app, write(tmp_path, {"pypi": ["requests", "boto3"]}, "b.json"))
    assert "pypi: 0 added, 2 updated, 1 removed" in result.output
    assert rows(db, "pypi") == {"requests": 1, "boto3": 2}


def test_sync_leaves_an_ecosystem_alone_if_the_file_omits_it(app, db, tmp_path):
    run_sync(app, write(tmp_path, {"pypi": ["boto3"], "npm": ["semver"]}, "a.json"))
    run_sync(app, write(tmp_path, {"pypi": ["boto3"]}, "b.json"))
    assert rows(db, "npm") == {"semver": 1}


def test_sync_skips_invalid_names_and_duplicates(app, db, tmp_path):
    path = write(tmp_path, {"pypi": ["requests", "../etc", 42, "", "Requests", "six"]})
    result = run_sync(app, path)
    assert "3 invalid names skipped" in result.output
    assert rows(db, "pypi") == {"requests": 1, "six": 2}


@pytest.mark.parametrize("content", ["not json", "[1, 2]", '{"pypi": "boto3"}'])
def test_sync_rejects_a_bad_file(app, tmp_path, content):
    path = tmp_path / "bad.json"
    path.write_text(content)
    result = run_sync(app, path)
    assert result.exit_code != 0
    assert "Could not load" in result.output


# ---- the committed data file ----


@pytest.fixture
def real_data(app, db):
    result = run_sync(app, DEFAULT_TOP_PACKAGES)
    assert result.exit_code == 0, result.output
    return {"pypi": load_popular("pypi"), "npm": load_popular("npm")}


def test_committed_file_has_about_a_thousand_names_each(real_data):
    assert 950 <= len(real_data["pypi"]) <= 1000
    # 1000 by downloads plus a checked supplement of hand-installed packages (D-28).
    assert 1000 <= len(real_data["npm"]) <= 1200


@pytest.mark.parametrize(
    "ecosystem,name",
    [
        ("pypi", "requests"),
        ("pypi", "boto3"),
        ("pypi", "numpy"),
        ("pypi", "django"),
        ("pypi", "flask"),
        ("npm", "react"),
        ("npm", "lodash"),
        ("npm", "express"),
        ("npm", "semver"),
        ("npm", "@types/node"),
        ("npm", "cross-env"),
        ("npm", "nodemon"),
        ("npm", "mongoose"),
    ],
)
def test_household_names_are_in_the_list(real_data, ecosystem, name):
    assert name in real_data[ecosystem]


def test_no_popular_package_is_flagged_by_its_own_list(real_data):
    for popular in real_data.values():
        for name in popular:
            assert find_typosquat(name, popular) is None, name
            assert llm_patterns(name, popular) == [], name


@pytest.mark.parametrize(
    "ecosystem,name,target",
    [
        ("pypi", "reqeusts", "requests"),
        ("pypi", "python3-dateutil", "python-dateutil"),
        ("pypi", "colourama", "colorama"),
        ("pypi", "urlib3", "urllib3"),
        ("npm", "crossenv", "cross-env"),
        ("npm", "lodahs", "lodash"),
        ("npm", "expresss", "express"),
    ],
)
def test_known_typosquats_against_the_real_list(real_data, ecosystem, name, target):
    match = find_typosquat(name, real_data[ecosystem])
    assert match is not None and match.target == target
