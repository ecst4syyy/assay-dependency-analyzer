"""Checks that only look at the package name.

1. Typosquatting: is the name one or two edits away from a popular package
   (and not that package)?
2. LLM_PATTERN: does the name follow a shape that AI assistants tend to
   invent, like "<something>-utils" or "easy-<something>"?

Both are pure functions of the name and the popular-package list, so they
are cheap and easy to test. Loading the list from the database is kept
separate (load_popular).
"""

import re
from dataclasses import dataclass

from rapidfuzz import process
from rapidfuzz.distance import OSA

from app.extensions import db
from app.models import TopPackage

MAX_DISTANCE = 2
# Distance is OSA (Levenshtein plus adjacent transposition), so a swapped
# pair like "reqeusts" or "djnago" is one edit, which matches how people
# actually mistype. Below these lengths almost everything is "close" to
# something popular (ms, qs and mz are all real npm packages one edit
# apart), so short names need a closer match. Thresholds were picked by
# measurement, see DECISIONS D-26 and D-46.
MIN_LENGTH_FOR_DISTANCE = {1: 4, 2: 8}


@dataclass(frozen=True)
class TyposquatMatch:
    target: str
    distance: int


@dataclass(frozen=True)
class PatternMatch:
    pattern: str  # short id, shown in logs and tests
    reason: str  # one line for the UI


def load_popular(ecosystem):
    """{name: rank} for one ecosystem, from the top_packages table."""
    rows = db.session.execute(
        db.select(TopPackage.name, TopPackage.rank_pos).filter_by(ecosystem=ecosystem)
    ).all()
    return {name: (rank if rank is not None else 10**9) for name, rank in rows}


def find_typosquat(name, popular):
    """Return the popular package this name most likely imitates, or None.

    `popular` maps name -> rank (1 = most downloaded). An exact match is never
    a typosquat: requests is not a typo of requests.
    """
    if not name or name in popular:
        return None

    matches = process.extract(
        name,
        list(popular),
        scorer=OSA.distance,
        score_cutoff=MAX_DISTANCE,
        limit=None,
    )
    best = None
    for target, distance, _ in matches:
        if distance < 1:
            continue
        shortest = min(len(name), len(target))
        if shortest < MIN_LENGTH_FOR_DISTANCE[distance]:
            continue
        key = (distance, popular[target], target)
        if best is None or key < best[0]:
            best = (key, TyposquatMatch(target, distance))
    return best[1] if best else None


# Separators are [-_.] because npm names use all three; PyPI names arrive
# normalised to "-".
_SEP = r"[-_.]"

# 1. A real-sounding stem plus a generic suffix: "fastapi-utils-ai",
#    "pandas-helper", "stripe-client". Assistants reach for these when they
#    don't know the real package name.
_GENERIC_SUFFIX = re.compile(
    rf"^(?P<base>.+?){_SEP}(?:ai|gpt|llm|helper|helpers|utils|utilities|tools|toolkit|"
    rf"wrapper|sdk|client|api)$"
)
# 2. A marketing adjective in front: "easy-pdf", "smart-scraper", "auto-email".
_ADJECTIVE_PREFIX = re.compile(rf"^(?:easy|simple|quick|fast|super|smart|auto){_SEP}(?P<base>.+)$")
# 3. A popular package with a language tag bolted on: "requests-py",
#    "express-node", "lodash-js". Only counts when the base really is
#    popular. Plenty of honest ports are called "<thing>-js", and flagging
#    all of them would make the signal useless.
_LANGUAGE_SUFFIX = re.compile(rf"^(?P<base>.+?){_SEP}(?:py|js|python|node)$")


def llm_patterns(name, popular):
    """Return every suspicious-pattern match for a name (usually zero or one).

    Popular packages are exempt: aws-sdk and python-utils are real, and
    flagging them would only teach users to ignore the signal.
    """
    if not name or name in popular:
        return []
    bare = name.split("/", 1)[1] if name.startswith("@") and "/" in name else name

    found = []
    if _GENERIC_SUFFIX.match(bare):
        found.append(PatternMatch("generic-suffix", "a real-sounding name with a generic suffix"))
    if _ADJECTIVE_PREFIX.match(bare):
        found.append(PatternMatch("adjective-prefix", "a generic adjective in front of a name"))
    language = _LANGUAGE_SUFFIX.match(bare)
    if language and language.group("base") in popular:
        found.append(
            PatternMatch(
                "language-suffix",
                f"the popular package '{language.group('base')}' with a language tag added",
            )
        )
    return found
