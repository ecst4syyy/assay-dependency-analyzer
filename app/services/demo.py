"""Sample scans, so the pages can be seen and demonstrated without any API.

The results are written by hand, not produced by a scan. Weights follow
SPEC §7.2, and a test checks that every score and verdict adds up.
"""

import hashlib
import secrets
from datetime import datetime, timedelta

from app.extensions import db
from app.models import Advisory, Finding, Scan, Signal, User
from app.models.types import utcnow
from app.services.passwords import hash_password

DEMO_EMAIL = "demo@example.com"
NOT_FOUND = "This package does not exist on {}. It may have been invented by an AI model."


def seed():
    """(Re)create the demo user and two scans. Returns (email, new password)."""
    old = db.session.execute(db.select(User).filter_by(email=DEMO_EMAIL)).scalar_one_or_none()
    if old is not None:
        db.session.delete(old)
        db.session.flush()
    password = secrets.token_urlsafe(16)
    user = User(email=DEMO_EMAIL, password_hash=hash_password(password), display_name="Demo")
    db.session.add(user)
    db.session.flush()
    now = utcnow()
    db.session.add(_scan(user, "paste", "Demo: AI chat answer", _mixed(), now))
    db.session.add(_scan(user, "single", "Demo: requests", [_requests()], now - timedelta(days=1)))
    db.session.commit()
    return DEMO_EMAIL, password


def _scan(user, input_type, label, findings, when):
    order = ("safe", "unknown", "caution", "danger")
    return Scan(
        user_id=user.id,
        input_type=input_type,
        input_hash=hashlib.sha256(label.encode()).hexdigest(),
        source_label=label,
        package_count=len(findings),
        status="complete",
        worst_verdict=max((f.verdict for f in findings), key=order.index),
        findings=findings,
        created_at=when,
        completed_at=when,
    )


def _finding(ecosystem, name, verdict, *signals, **fields):
    return Finding(
        ecosystem=ecosystem,
        name=name,
        verdict=verdict,
        score=sum(weight for _, weight, _ in signals),
        signals=[Signal(code=c, weight=w, explanation=text) for c, w, text in signals],
        **fields,
    )


def _requests():
    return _finding(
        "pypi",
        "requests",
        "safe",
        exists_flag=True,
        first_published=datetime(2011, 2, 14),
        release_count=160,
        monthly_downloads=1_200_000_000,
        repo_url="https://github.com/psf/requests",
    )


def _mixed():
    return [
        _requests(),
        _finding(
            "pypi",
            "reqeusts-helper-ai",
            "danger",
            ("NOT_FOUND", 100, NOT_FOUND.format("PyPI")),
            ("LLM_PATTERN", 20, "The name follows a pattern that AI models often invent."),
            exists_flag=False,
        ),
        _finding(
            "npm",
            "crossenv",
            "danger",
            ("MALICIOUS", 100, "This package has been reported as malicious."),
            (
                "TYPOSQUAT",
                45,
                "The name is one or two characters away from the popular package 'cross-env'.",
            ),
            suggestion="cross-env",
            exists_flag=True,
            first_published=datetime(2017, 7, 19),
            release_count=4,
            advisories=[
                Advisory(
                    osv_id="GHSA-c2m4-w5hm-vqjw",
                    cve_id="CVE-2017-16074",
                    is_malicious=True,
                    severity="HIGH",
                    cvss_score=7.5,
                    summary="crossenv is malware",
                )
            ],
        ),
        _finding(
            "npm",
            "lodash",
            "caution",
            ("VULN_SEVERE", 30, "Has a high-severity known vulnerability."),
            (
                "EPSS_HIGH",
                25,
                "Its vulnerability has an above-average predicted chance of exploitation.",
            ),
            requested_version="4.17.20",
            checked_version="4.17.20",
            exists_flag=True,
            first_published=datetime(2012, 4, 23),
            release_count=114,
            monthly_downloads=615_000_000,
            repo_url="https://github.com/lodash/lodash",
            advisories=[
                Advisory(
                    osv_id="GHSA-35jh-r3h4-6jhm",
                    cve_id="CVE-2021-23337",
                    severity="HIGH",
                    cvss_score=7.2,
                    epss_score=0.20608,
                    summary="Command Injection in lodash",
                )
            ],
        ),
        _finding(
            "pypi",
            "acme-billing",
            "unknown",
            ("UNKNOWN", 0, "Could not be checked. Try again later."),
        ),
    ]
