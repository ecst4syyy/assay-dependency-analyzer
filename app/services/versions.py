"""Which version would an install actually pick?

"datasets>=2.14,<3.0" has to be checked at the newest 2.x release, not at
whatever is latest. PyPI ranges go through `packaging`. npm ranges are read by
a small parser here that covers what package.json files use: ^ ~ x-ranges,
comparisons, hyphen ranges and ||.
"""

import operator
import re

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

MAX_RANGE = 64  # longer than any sensible range, and it fits the column

_SEMVER = re.compile(
    r"v?(\d{1,16})\.(\d{1,16})\.(\d{1,16})(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?"
)
_PARTIAL = re.compile(
    r"(\^|~|>=|<=|>|<|=)?v?(\d{1,16}|[xX*])(?:\.(\d{1,16}|[xX*]))?(?:\.(\d{1,16}|[xX*]))?"
    r"(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
)


_COMPARE = {
    ">=": operator.ge,
    "<=": operator.le,
    ">": operator.gt,
    "<": operator.lt,
    "=": operator.eq,
}


class UnreadableRange(ValueError):
    """Not a range we understand, such as the npm tag "next"."""


def newest_match(info, wanted):
    """The newest version of `info` inside the range `wanted`, or None if there isn't one.

    Raises UnreadableRange if the range, or the list of versions, can't be read.
    """
    if info.versions is None or len(wanted) > MAX_RANGE:
        raise UnreadableRange(wanted)
    if info.ecosystem == "pypi":
        return _newest_pypi(info, wanted)
    return _newest_npm(info, wanted)


def sort_key(ecosystem, version):
    """Something versions can be compared by, or None for an unusual one."""
    if ecosystem == "npm":
        return _semver_key(version)
    try:
        return Version(version)
    except InvalidVersion:
        return None


def _newest_pypi(info, wanted):
    try:
        allowed = SpecifierSet(wanted)
    except InvalidSpecifier as exc:
        raise UnreadableRange(wanted) from exc
    # pip never picks a yanked release for a range.
    candidates = {sort_key("pypi", v): v for v in info.versions - info.yanked}
    candidates.pop(None, None)
    # filter() leaves pre-releases out unless nothing else fits, as pip does.
    matches = list(allowed.filter(candidates))
    return candidates[max(matches)] if matches else None


def _newest_npm(info, wanted):
    options = [_npm_bounds(part) for part in wanted.split("||")]

    def fits(version):
        key = _semver_key(version)
        return key is not None and any(
            all(_within(key, bound) for bound in bounds)
            # A pre-release only counts if the range names one of the same version.
            and (key[3] or any(not limit[3] and limit[:3] == key[:3] for _, limit in bounds))
            for bounds in options
        )

    # Like npm, prefer the version tagged "latest" when it is in range.
    if info.latest_version in info.versions and fits(info.latest_version):
        return info.latest_version
    return max(filter(fits, info.versions), key=_semver_key, default=None)


def _semver_key(version):
    """(major, minor, patch, is_release, pre-release parts), which sorts as semver does."""
    match = _SEMVER.fullmatch(version)
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    parts = tuple(
        (0, int(p), "") if p.isdigit() and len(p) < 20 else (1, 0, p)
        for p in (pre.split(".") if pre else ())
    )
    return int(major), int(minor), int(patch), pre is None, parts


def _within(key, bound):
    sign, limit = bound
    return _COMPARE[sign](key, limit)


def _npm_bounds(text):
    """One side of a "||" as a list of (">=" or "<", key) limits."""
    text = text.strip()
    hyphen = re.fullmatch(r"(\S+)\s+-\s+(\S+)", text)
    if hyphen:
        return [*_comparator(">=" + hyphen.group(1)), *_comparator("<=" + hyphen.group(2))]
    text = re.sub(r"(\^|~|>=|<=|>|<|=)\s+", r"\1", text)
    return [bound for token in text.split() for bound in _comparator(token)]


def _comparator(token):
    match = _PARTIAL.fullmatch(token)
    if not match:
        raise UnreadableRange(token)
    sign, *numbers, pre = match.groups()
    given = []
    for number in numbers:
        if number is None or not number.isdigit():
            break
        given.append(int(number))
    if not given:
        return []  # "*" allows everything
    low = tuple(given + [0] * (3 - len(given)))
    exact = len(given) == 3
    floor = _semver_key(".".join(map(str, low)) + (pre or "" if exact else ""))
    if floor is None:
        raise UnreadableRange(token)

    def below(position):
        """First version after everything that shares the numbers up to `position`."""
        bumped = [*low[:position], low[position] + 1, 0, 0][:3]
        return ("<", (*bumped, True, ()))

    last = len(given) - 1
    if sign in (">=", "<"):
        return [(sign, floor)]
    if exact and sign not in ("^", "~"):
        return [(sign or "=", floor)]
    if sign == ">":
        return [(">=", below(last)[1])]
    if sign == "<=":
        return [below(last)]
    if sign == "^":
        # The leftmost non-zero number may not change.
        fixed = next((i for i, n in enumerate(given) if n), last)
        return [(">=", floor), below(fixed)]
    if sign == "~":
        return [(">=", floor), below(min(1, last))]
    return [(">=", floor), below(last)]
