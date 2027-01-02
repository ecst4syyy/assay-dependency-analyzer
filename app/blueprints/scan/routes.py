"""Scan form, results and history."""

import shlex
from collections import Counter

from flask import flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy.orm import selectinload

from app.audit import record_event
from app.blueprints.scan import bp
from app.blueprints.scan.forms import ScanForm
from app.extensions import db, limiter
from app.models import Finding, Scan
from app.services.scanner import run_scan

PER_PAGE = 20
WORST_FIRST = ("danger", "caution", "unknown", "safe")


def get_scan_for_viewer(scan_id):
    """The scan, or 404 if it isn't this user's. Admins may open any scan, and
    doing so is recorded (DECISIONS D-11). The owner filter is in the query."""
    query = (
        db.select(Scan)
        .filter_by(id=scan_id)
        .options(
            selectinload(Scan.findings).selectinload(Finding.signals),
            selectinload(Scan.findings).selectinload(Finding.advisories),
        )
    )
    if not current_user.is_admin:
        query = query.filter_by(user_id=current_user.id)
    scan = db.first_or_404(query)
    if scan.user_id != current_user.id:
        record_event("ADMIN_VIEW_SCAN", user_id=current_user.id, detail=f"scan {scan.id}")
    return scan


def _per_user():
    return f"user:{current_user.get_id()}"


def install_commands(findings):
    """Commands that install only the packages rated safe, at the version checked.

    Packages marked as internal are left out: the public package with that name
    is somebody else's.
    """
    tools = {"pypi": ("pip install", "=="), "npm": ("npm install", "@")}
    commands = []
    for ecosystem, (command, separator) in tools.items():
        specs = [
            f.name + (separator + f.checked_version if f.checked_version else "")
            for f in findings
            if f.ecosystem == ecosystem
            and f.verdict == "safe"
            and f.exists_flag
            and not any(s.code == "ALLOWLISTED" for s in f.signals)
        ]
        if specs:
            commands.append(" ".join([command, *map(shlex.quote, specs)]))
    return "\n".join(commands)


@bp.route("/new", methods=["GET", "POST"])
@login_required
@limiter.limit("10 per minute", methods=["POST"], key_func=_per_user)
def new():
    form = ScanForm()
    if form.validate_on_submit():
        submission = form.read()
        if submission:
            kind, raw, parsed, label = submission
            scan = run_scan(current_user.id, kind, raw, parsed.packages, label)
            if parsed.truncated:
                flash(
                    "That was too long to check in one go, so the rest of it was left out.", "info"
                )
            if parsed.rejected:
                flash(
                    f"{parsed.rejected} item(s) were skipped because they aren't registry "
                    "package names.",
                    "info",
                )
            return redirect(url_for("scan.results", scan_id=scan.id))
    return render_template("scan/new.html", form=form), 400 if form.errors else 200


@bp.get("/<int:scan_id>")
@login_required
def results(scan_id):
    scan = get_scan_for_viewer(scan_id)
    findings = sorted(scan.findings, key=lambda f: (WORST_FIRST.index(f.verdict), -f.score, f.id))
    tally = Counter(f.verdict for f in findings)
    counts = [(verdict, tally[verdict]) for verdict in WORST_FIRST if tally[verdict]]
    return render_template(
        "scan/results.html",
        scan=scan,
        findings=findings,
        counts=counts,
        commands=install_commands(findings),
    )


@bp.get("/history")
@login_required
def history():
    page = db.paginate(
        db.select(Scan)
        .filter_by(user_id=current_user.id)
        .order_by(Scan.created_at.desc(), Scan.id.desc()),
        page=request.args.get("page", 1, type=int),
        per_page=PER_PAGE,
    )
    return render_template("scan/history.html", page=page)
