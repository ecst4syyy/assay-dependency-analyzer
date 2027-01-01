"""CVSS v3.x base score from a vector string.

OSV publishes vectors ("CVSS:3.1/AV:N/AC:L/..."), not numbers. The v3 formula
is short and public (https://www.first.org/cvss/v3.1/specification-document,
section 7.1), so it is implemented here instead of adding a library. CVSS v4
needs a large lookup table; for v4-only records the advisory's severity label
is used instead (DECISIONS D-31).
"""

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
# Privileges Required weighs differently when the scope changes.
_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}


def base_score(vector):
    """Return the 0.0-10.0 base score, or None if this isn't a valid v3 vector."""
    if not isinstance(vector, str) or not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        w = {name: table[metrics[name]] for name, table in _WEIGHTS.items()}
        changed = {"U": False, "C": True}[metrics["S"]]
        pr = _PR[metrics["S"]][metrics["PR"]]
    except KeyError:
        return None

    iss = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * w["AV"] * w["AC"] * pr * w["UI"]
    total = impact + exploitability
    return _round_up(min(1.08 * total if changed else total, 10))


def _round_up(value):
    """Smallest one-decimal number >= value, done in integers as the v3.1 spec
    requires, so floating-point noise can't push 4.0 up to 4.1."""
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return (scaled // 10_000 + 1) / 10
