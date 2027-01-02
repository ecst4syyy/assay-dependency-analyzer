import time

import pytest

from app.services import versions
from app.services.registries import PackageInfo
from app.services.versions import UnreadableRange, newest_match

NPM = ("0.2.3", "0.2.9", "0.3.0", "1.0.0", "1.2.3", "1.9.0", "2.0.0-beta.1", "2.0.0", "2.1.0")


def package(ecosystem, *available, latest=None, yanked=()):
    return PackageInfo(
        ecosystem,
        "x",
        exists=True,
        latest_version=latest,
        versions=frozenset(available),
        yanked=frozenset(yanked),
    )


# The npm answers below agree with npm's own "semver" library, which the parser
# was compared with on 6000 random ranges (DECISIONS D-45).
@pytest.mark.parametrize(
    "wanted, expected",
    [
        ("^1.0.0", "1.9.0"),
        ("^1", "1.9.0"),
        ("^0.2.3", "0.2.9"),
        ("^0.3", "0.3.0"),
        ("~1.2.0", "1.2.3"),
        ("~1", "1.9.0"),
        ("1.x", "1.9.0"),
        ("1.2.*", "1.2.3"),
        ("*", "2.1.0"),
        ("", "2.1.0"),
        (">=1.0.0 <2.0.0", "1.9.0"),
        (">= 1.0.0 < 2", "1.9.0"),
        ("<2.0.0", "1.9.0"),
        (">1.9", "2.1.0"),
        ("<=1", "1.9.0"),
        ("1.0.0 - 1.2.3", "1.2.3"),
        ("^0.2.0 || ^1.0.0", "1.9.0"),
        ("^2.0.0-beta.0 <2.0.0", "2.0.0-beta.1"),
        ("^9", None),
        (">3.0.0", None),
    ],
)
def test_npm_ranges(wanted, expected):
    assert newest_match(package("npm", *NPM), wanted) == expected


def test_npm_prefers_the_latest_tag_when_it_fits():
    info = package("npm", *NPM, latest="2.0.0")
    assert newest_match(info, ">=1") == "2.0.0"
    assert newest_match(info, "^1") == "1.9.0"


@pytest.mark.parametrize(
    "wanted, expected",
    [
        (">=2.14,<3.0", "2.21.0"),
        ("~=2.14.0", "2.14.7"),
        ("==2.14.*", "2.14.7"),
        ("!=5.0.0", "2.21.0"),
        ("<2.14", None),
        (">=6.0a1", "6.0rc1"),
    ],
)
def test_pypi_ranges_skip_yanked_and_prerelease_versions(wanted, expected):
    info = package("pypi", "2.14.0", "2.14.7", "2.21.0", "5.0.0", "5.1", "6.0rc1", yanked=["5.1"])
    assert newest_match(info, wanted) == expected


@pytest.mark.parametrize("ecosystem, wanted", [("npm", "next"), ("npm", "1 2 x y"), ("pypi", "$$")])
def test_unreadable_ranges_are_refused(ecosystem, wanted):
    with pytest.raises(UnreadableRange):
        newest_match(package(ecosystem, "1.0.0"), wanted)


def test_missing_version_list_and_overlong_ranges_are_refused():
    with pytest.raises(UnreadableRange):
        newest_match(PackageInfo("npm", "x", exists=True), "^1")
    with pytest.raises(UnreadableRange):
        newest_match(package("npm", "1.0.0"), ">=1 " * 40)


def test_odd_registry_versions_are_ignored():
    assert newest_match(package("pypi", "1.0", "not a version"), ">=0") == "1.0"
    assert newest_match(package("npm", "1.0.0", "01x"), ">=0") == "1.0.0"


def test_hostile_ranges_are_quick():
    info = package("npm", *(f"1.{i}.0" for i in range(3000)))
    start = time.process_time()
    for wanted in ("^" * 64, "1." * 32, "||" * 32, "1 - " * 16):
        try:
            newest_match(info, wanted)
        except UnreadableRange:
            pass
    assert time.process_time() - start < 2


def test_sort_key_orders_prereleases_like_semver():
    order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0"]
    assert sorted(reversed(order), key=lambda v: versions.sort_key("npm", v)) == order
