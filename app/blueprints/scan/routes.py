"""Scan form, results and history. The scanner itself arrives in Slice 7."""

from collections import Counter

from flask import render_template, request
from flask_login import current_user, login_required
from sqlalchemy.orm import selectinload

from app.audit import record_event
from app.blueprints.scan import bp
from app.blueprints.scan.forms import ScanForm
from app.extensions import db
from app.models import Finding, Scan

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


@bp.get("/new")
@login_required
def new():
    return render_template("scan/new.html", form=ScanForm(), scanning_enabled=False)


@bp.get("/<int:scan_id>")
@login_required
def results(scan_id):
    scan = get_scan_for_viewer(scan_id)
    findings = sorted(scan.findings, key=lambda f: (WORST_FIRST.index(f.verdict), -f.score, f.id))
    tally = Counter(f.verdict for f in findings)
    counts = [(verdict, tally[verdict]) for verdict in WORST_FIRST if tally[verdict]]
    return render_template("scan/results.html", scan=scan, findings=findings, counts=counts)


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
