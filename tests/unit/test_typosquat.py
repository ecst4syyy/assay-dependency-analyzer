import pytest

from app.models import TopPackage
from app.services.typosquat import TyposquatMatch, find_typosquat, llm_patterns, load_popular

# A small, hand-picked list keeps these tests readable. The real 1000+1000
# list is exercised in tests/integration/test_top_packages.py.
PYPI = {
    name: rank
    for rank, name in enumerate(
        [
            "boto3", "requests", "urllib3", "django", "numpy", "colorama", "python-dateutil",
            "flask", "pandas", "six", "attrs", "jellyfish", "pip", "fastapi",
        ],
        start=1,
    )
}  # fmt: skip
NPM = {
    name: rank
    for rank, name in enumerate(
        ["semver", "debug", "lodash", "cross-env", "express", "ms", "qs", "@types/node", "react"],
        start=1,
    )
}


@pytest.mark.parametrize("name", list(PYPI))
def test_a_popular_package_never_flags_itself(name):
    assert find_typosquat(name, PYPI) is None


@pytest.mark.parametrize(
    "name,target,distance",
    [
        ("reqests", "requests", 1),
        ("requestss", "requests", 1),
        ("reqeusts", "requests", 1),  # a swapped pair counts as one edit (OSA)
        ("djnago", "django", 1),
        ("nunpy", "numpy", 1),
        ("colourama", "colorama", 1),  # real malicious PyPI upload, 2018
        ("python3-dateutil", "python-dateutil", 1),  # real malicious PyPI upload, 2019
        ("jeilyfish", "jellyfish", 1),  # "jeIlyfish" (capital i), 2019, after lower-casing
    ],
)
def test_pypi_typosquats(name, target, distance):
    assert find_typosquat(name, PYPI) == TyposquatMatch(target, distance)


@pytest.mark.parametrize(
    "name,target",
    [
        ("crossenv", "cross-env"),  # the 2017 npm typosquat
        ("lodahs", "lodash"),
        ("expres", "express"),
        ("@typess/node", "@types/node"),
        ("@types/nod", "@types/node"),
    ],
)
def test_npm_typosquats(name, target):
    assert find_typosquat(name, NPM).target == target


@pytest.mark.parametrize(
    "name",
    [
        "mz",  # one edit from "ms", but both real: too short to judge
        "qx",
        "sx",  # one edit from "six"
        "pipp",  # distance 1 from pip, but pip is only 3 characters
        "flaskx2",  # three edits from flask
        "totally-different",
        "",
    ],
)
def test_no_match(name):
    assert find_typosquat(name, {**PYPI, **NPM}) is None


def test_length_rules():
    assert find_typosquat("jango", PYPI).target == "django"  # 5 chars, 1 edit: flagged
    assert find_typosquat("flsk", PYPI).target == "flask"  # 4 chars, 1 edit: flagged
    assert find_typosquat("flaxx", PYPI) is None  # 2 edits, under 9 chars
    assert find_typosquat("fastapix2", {"fastapi": 1}) is None  # 2 edits, 7 vs 9 chars
    assert find_typosquat("pythn-dateuti", PYPI).target == "python-dateutil"  # 2 edits, long


def test_closest_match_wins_and_ties_go_to_the_more_popular_package():
    popular = {"aaaa-x": 2, "aaaa-y": 1, "aaaa-zz": 3}
    # "aaaa-w" is one edit from both aaaa-x and aaaa-y; aaaa-y ranks higher.
    assert find_typosquat("aaaa-w", popular).target == "aaaa-y"
    assert find_typosquat("aaaa-zzz", popular).target == "aaaa-zz"  # 3 edits from the others


def test_empty_popular_list():
    assert find_typosquat("requests", {}) is None


# ---- LLM_PATTERN ----


@pytest.mark.parametrize(
    "name,pattern",
    [
        ("fastapi-utils-ai", "generic-suffix"),
        ("pandas-helper", "generic-suffix"),
        ("pandas_helpers", "generic-suffix"),
        ("stripe-client", "generic-suffix"),
        ("pdf-toolkit", "generic-suffix"),
        ("openai-wrapper", "generic-suffix"),
        ("excel.utils", "generic-suffix"),
        ("easy-pdf", "adjective-prefix"),
        ("smart_scraper", "adjective-prefix"),
        ("auto-email-sender", "adjective-prefix"),
        ("requests-py", "language-suffix"),
        ("flask-python", "language-suffix"),
        ("@acme/smart-logger", "adjective-prefix"),
    ],
)
def test_llm_patterns_match(name, pattern):
    assert pattern in [m.pattern for m in llm_patterns(name, PYPI)]


@pytest.mark.parametrize(
    "name",
    [
        "requests",
        "utils",  # no stem in front
        "client",
        "easy",
        "tinydb-js",  # language tag, but tinydb isn't popular
        "numpyro",
        "simplejson",  # adjective but no separator
        "fastapi",
    ],
)
def test_llm_patterns_do_not_match(name):
    assert llm_patterns(name, PYPI) == []


def test_popular_packages_are_exempt_from_patterns():
    popular = {"aws-sdk": 1, "python-utils": 2}
    assert llm_patterns("aws-sdk", popular) == []
    assert llm_patterns("python-utils", popular) == []


def test_a_name_can_match_more_than_one_pattern():
    found = {m.pattern for m in llm_patterns("easy-pdf-tools", PYPI)}
    assert found == {"generic-suffix", "adjective-prefix"}


def test_language_suffix_reason_names_the_base_package():
    (match,) = llm_patterns("requests-py", PYPI)
    assert "'requests'" in match.reason


# ---- database loading ----


def test_load_popular_reads_one_ecosystem(db):
    db.session.add_all(
        [
            TopPackage(ecosystem="pypi", name="requests", rank_pos=2),
            TopPackage(ecosystem="pypi", name="boto3", rank_pos=1),
            TopPackage(ecosystem="npm", name="lodash", rank_pos=1),
        ]
    )
    db.session.commit()
    assert load_popular("pypi") == {"boto3": 1, "requests": 2}
    assert load_popular("npm") == {"lodash": 1}
