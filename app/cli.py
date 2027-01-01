"""Flask CLI commands (sync jobs run by cron, demo seeding, evaluation)."""

import json
from pathlib import Path

import click
from flask import current_app

from app.extensions import db

DEFAULT_TOP_PACKAGES = Path(__file__).resolve().parents[1] / "data" / "top_packages.json"


def register_cli(app):
    app.cli.add_command(sync_top_packages)
    app.cli.add_command(sync_kev)
    app.cli.add_command(seed_demo)


@click.command("sync-top-packages")
@click.option(
    "--file",
    "path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=DEFAULT_TOP_PACKAGES,
    show_default=True,
    help="JSON file with ranked 'pypi' and 'npm' name lists.",
)
def sync_top_packages(path):
    """Load the popular-package list used for typosquat checks."""
    try:
        counts = load_top_packages(json.loads(path.read_text(encoding="utf-8")))
    except (ValueError, OSError) as exc:
        raise click.ClickException(f"Could not load {path}: {exc}") from exc
    for ecosystem, (added, updated, removed, skipped) in counts.items():
        click.echo(
            f"{ecosystem}: {added} added, {updated} updated, {removed} removed"
            + (f", {skipped} invalid names skipped" if skipped else "")
        )


@click.command("sync-kev")
def sync_kev():
    """Download CISA's known-exploited list into kev_entries. Run daily."""
    from app.services.kev import KevSyncError, sync

    try:
        result = sync()
    except KevSyncError as exc:
        raise click.ClickException(f"KEV sync failed, existing data kept: {exc}") from exc
    click.echo(
        f"kev: {result.added} added, {result.updated} refreshed, {result.removed} removed"
        + (f", {result.skipped} invalid entries skipped" if result.skipped else "")
    )


@click.command("seed-demo")
def seed_demo():
    """Create a demo user with sample scans. Running it again starts over."""
    from app.services.demo import seed

    email, password = seed()
    click.echo(f"Demo login: {email}\nPassword:   {password}")


def load_top_packages(data):
    """Make top_packages match `data` exactly. Safe to run repeatedly.

    Returns {ecosystem: (added, updated, removed, skipped)}.
    """
    from app.models import TopPackage
    from app.models.types import utcnow
    from app.services.parser import ECOSYSTEMS, is_valid_name, normalise_name

    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")

    counts = {}
    for ecosystem in ECOSYSTEMS:
        names = data.get(ecosystem)
        if names is None:
            continue
        if not isinstance(names, list):
            raise ValueError(f"'{ecosystem}' must be a list of names")

        wanted, skipped = {}, 0
        for raw in names:
            name = normalise_name(ecosystem, raw) if isinstance(raw, str) else None
            if not name or not is_valid_name(ecosystem, name):
                skipped += 1
                continue
            wanted.setdefault(name, len(wanted) + 1)  # rank = first position seen

        existing = {
            row.name: row
            for row in db.session.execute(
                db.select(TopPackage).filter_by(ecosystem=ecosystem)
            ).scalars()
        }
        added = updated = removed = 0
        now = utcnow()
        for name, rank in wanted.items():
            row = existing.pop(name, None)
            if row is None:
                db.session.add(TopPackage(ecosystem=ecosystem, name=name, rank_pos=rank))
                added += 1
            elif row.rank_pos != rank:
                row.rank_pos = rank
                row.synced_at = now
                updated += 1
        for row in existing.values():
            db.session.delete(row)
            removed += 1
        counts[ecosystem] = (added, updated, removed, skipped)

    db.session.commit()
    current_app.logger.info("top_packages synced: %s", counts)
    return counts
