"""PyPI and npm metadata clients.

Metadata only. Nothing here downloads, unpacks or installs a package.

Everything in a registry response was written by whoever published the
package, so it is treated as hostile: text is collapsed and truncated, and a
URL is only kept if it is a plain http(s) link.

A 404 means the package does not exist. Any other failure (timeout, 5xx,
429 after retries, a body that isn't the JSON we expect) means "unknown",
never "safe".
"""

import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import requests
from packaging.utils import canonicalize_version

from app.services.http import DisallowedHostError, get_session
from app.services.parser import is_valid_name

log = logging.getLogger(__name__)

PYPI_URL = "https://pypi.org/pypi/{name}/json"
NPM_URL = "https://registry.npmjs.org/{name}"

MAX_SUMMARY = 500
MAX_URL = 512

CODE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "git.sr.ht")
# project_urls labels that point at source code even when the host isn't a known forge.
SOURCE_LABELS = ("source", "source code", "repository", "repo", "code", "github", "gitlab")


class InvalidPackageName(ValueError):
    pass


@dataclass(frozen=True)
class PackageInfo:
    ecosystem: str
    name: str
    exists: bool | None  # None: we could not find out
    first_published: datetime | None = None
    latest_published: datetime | None = None
    latest_version: str | None = None
    release_count: int | None = None
    repo_url: str | None = None
    summary: str | None = None
    # npm replaces packages it removed for being malicious with a
    # "security holding" placeholder, e.g. crossenv -> 0.0.2-security.
    security_holder: bool = False
    unpublished: bool = False
    # Installable versions as the registry writes them; None: not known.
    versions: frozenset[str] | None = None
    yanked: frozenset[str] = frozenset()  # withdrawn by the author (PyPI only)

    @property
    def unknown(self):
        return self.exists is None


def fetch_pypi(name):
    data = _fetch("pypi", PYPI_URL, name)
    if isinstance(data, PackageInfo):
        return data
    try:
        return _parse_pypi(name, data)
    except (KeyError, TypeError, AttributeError, ValueError):
        log.warning("Unexpected PyPI response shape for %s", name)
        return PackageInfo("pypi", name, exists=None)


def fetch_npm(name):
    data = _fetch("npm", NPM_URL, name)
    if isinstance(data, PackageInfo):
        return data
    try:
        return _parse_npm(name, data)
    except (KeyError, TypeError, AttributeError, ValueError):
        log.warning("Unexpected npm response shape for %s", name)
        return PackageInfo("npm", name, exists=None)


def fetch(ecosystem, name):
    if ecosystem == "pypi":
        return fetch_pypi(name)
    if ecosystem == "npm":
        return fetch_npm(name)
    raise ValueError(f"unknown ecosystem {ecosystem!r}")


def build_url(template, ecosystem, name):
    """The only way a package name gets into a URL: validated, then fully
    percent-encoded, so "/", "@", "?", "#" and friends can't reshape it."""
    if not is_valid_name(ecosystem, name):
        raise InvalidPackageName(name)
    return template.format(name=quote(name, safe=""))


def _fetch(ecosystem, template, name):
    """Return parsed JSON, or a PackageInfo when the answer is already known."""
    url = build_url(template, ecosystem, name)
    try:
        response = get_session().get(url)
    except DisallowedHostError:
        # Only reachable through a redirect to a host that isn't allowed.
        log.warning("%s lookup for %s tried to redirect off the allow-list", ecosystem, name)
        return PackageInfo(ecosystem, name, exists=None)
    except requests.RequestException as exc:
        log.warning("%s lookup for %s failed: %s", ecosystem, name, exc.__class__.__name__)
        return PackageInfo(ecosystem, name, exists=None)

    if response.status_code == 404:
        return PackageInfo(ecosystem, name, exists=False)
    if response.status_code != 200:
        log.warning("%s lookup for %s returned HTTP %s", ecosystem, name, response.status_code)
        return PackageInfo(ecosystem, name, exists=None)
    try:
        data = response.json()
    except ValueError:
        log.warning("%s lookup for %s returned something that isn't JSON", ecosystem, name)
        return PackageInfo(ecosystem, name, exists=None)
    if not isinstance(data, dict):
        return PackageInfo(ecosystem, name, exists=None)
    return data


# ---------------------------------------------------------------- PyPI


def _parse_pypi(name, data):
    info = data["info"]
    if not isinstance(info, dict):
        raise TypeError("info is not an object")

    # Note: info["downloads"] is always -1 on PyPI and has been for years, so
    # download counts come from pypistats instead (app/services/downloads.py).
    #
    # The "releases" key is deprecated in the JSON API but still returned. It
    # is the only place to get the release count and the first upload date,
    # so we use it while it lasts and fall back to "urls" (the current
    # release only) if it ever disappears.
    releases = data.get("releases")
    upload_times = []
    if isinstance(releases, dict):
        release_count = 0
        for files in releases.values():
            if isinstance(files, list) and files:
                release_count += 1
                upload_times.extend(_file_upload_times(files))
    else:
        release_count = None
        upload_times.extend(_file_upload_times(data.get("urls") or []))

    return PackageInfo(
        ecosystem="pypi",
        name=name,
        exists=True,
        first_published=min(upload_times) if isinstance(releases, dict) and upload_times else None,
        latest_published=max(upload_times) if upload_times else None,
        latest_version=_short_text(info.get("version"), 64),
        release_count=release_count,
        versions=(
            frozenset(v for v, files in releases.items() if isinstance(files, list) and files)
            if isinstance(releases, dict)
            else None
        ),
        yanked=frozenset(v for v, files in (releases or {}).items() if _all_yanked(files)),
        repo_url=_pypi_repo_url(info),
        summary=_short_text(info.get("summary"), MAX_SUMMARY),
    )


def _all_yanked(files):
    return (
        isinstance(files, list)
        and bool(files)
        and all(isinstance(f, dict) and f.get("yanked") is True for f in files)
    )


def _file_upload_times(files):
    for f in files:
        if isinstance(f, dict):
            when = _parse_time(f.get("upload_time_iso_8601"))
            if when:
                yield when


def _pypi_repo_url(info):
    candidates = []
    project_urls = info.get("project_urls")
    if isinstance(project_urls, dict):
        candidates.extend(project_urls.items())
    candidates.append(("homepage", info.get("home_page")))

    # Best: a source-labelled link on a code host. Then any code-host link
    # (often the issue tracker, trimmed back to the repo). Last: a
    # source-labelled link on some other host.
    forge_source = forge_any = labelled = None
    for label, raw in candidates:
        url = _clean_url(raw)
        if not url:
            continue
        is_source = str(label).strip().lower() in SOURCE_LABELS
        if _is_code_host(url):
            if is_source and forge_source is None:
                forge_source = _repo_root(url)
            elif forge_any is None:
                forge_any = _repo_root(url)
        elif is_source and labelled is None:
            labelled = url
    return forge_source or forge_any or labelled


def _repo_root(url):
    """https://github.com/a/b/issues/ -> https://github.com/a/b

    GitLab allows nested groups, so there we cut at the "/-/" separator instead.
    """
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    path = parts.path
    if host == "gitlab.com" or host.endswith(".gitlab.com"):
        path = path.split("/-/", 1)[0]
    else:
        path = "/".join(path.split("/")[:3])
    path = path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return f"https://{host}{path}" if path.count("/") >= 2 else url


# ---------------------------------------------------------------- npm


def _parse_npm(name, data):
    times = data.get("time") or {}
    versions = data.get("versions") or {}
    if not isinstance(times, dict) or not isinstance(versions, dict):
        raise TypeError("time/versions are not objects")

    if not versions and isinstance(times.get("unpublished"), dict):
        # Every version was unpublished. `npm install` fails, so as far as
        # the user is concerned the package isn't there.
        return PackageInfo(
            "npm",
            name,
            exists=False,
            first_published=_parse_time(times.get("created")),
            unpublished=True,
        )

    dist_tags = data.get("dist-tags") or {}
    latest = dist_tags.get("latest") if isinstance(dist_tags, dict) else None
    latest = latest if isinstance(latest, str) else None

    version_times = [
        t for v, raw in times.items() if v in versions for t in [_parse_time(raw)] if t
    ]
    first = _parse_time(times.get("created")) or (min(version_times) if version_times else None)
    latest_time = _parse_time(times.get(latest)) if latest else None
    if latest_time is None and version_times:
        latest_time = max(version_times)

    repository = data.get("repository")
    if repository is None and latest and isinstance(versions.get(latest), dict):
        repository = versions[latest].get("repository")
    repo_url = _npm_repo_url(repository)
    summary = _short_text(data.get("description"), MAX_SUMMARY)

    holder = bool(
        (latest and latest.endswith("-security"))
        or (repo_url and "github.com/npm/security-holder" in repo_url)
        or (summary or "").lower() == "security holding package"
    )

    return PackageInfo(
        ecosystem="npm",
        name=name,
        exists=True,
        first_published=first,
        latest_published=latest_time,
        latest_version=_short_text(latest, 64),
        release_count=len(versions),
        versions=frozenset(versions),
        repo_url=repo_url,
        summary=summary,
        security_holder=holder,
    )


_SCP_STYLE = re.compile(
    r"^(?:[\w.-]+@)?(?P<host>[\w.-]+\.\w+):(?P<path>[\w.-]+/[\w.-]+?)(?:\.git)?$"
)
_SHORTHAND = re.compile(r"^(?:(?P<forge>github|gitlab|bitbucket):)?(?P<path>[\w.-]+/[\w.-]+)$")
_FORGE_HOSTS = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}


def _npm_repo_url(repository):
    """npm's repository field comes in many shapes; turn it into a browsable https URL."""
    if isinstance(repository, dict):
        repository = repository.get("url")
    if not isinstance(repository, str):
        return None
    raw = repository.strip()

    shorthand = _SHORTHAND.match(raw)
    if shorthand:
        host = _FORGE_HOSTS[shorthand.group("forge") or "github"]
        return _clean_url(f"https://{host}/{shorthand.group('path')}")

    scp = _SCP_STYLE.match(raw)
    if scp and "://" not in raw:
        return _clean_url(f"https://{scp.group('host')}/{scp.group('path')}")

    url = re.sub(r"^git\+", "", raw)
    url = re.sub(r"^(?:git|ssh)://(?:[\w.-]+@)?", "https://", url)
    url = re.sub(r"\.git$", "", url)
    return _clean_url(url)


# ---------------------------------------------------------------- helpers


def has_version(info, version):
    """Whether the registry offers this exact version. None if we can't tell."""
    if info.versions is None:
        return None
    if info.ecosystem == "npm":
        # Build metadata ("+build") isn't part of a version's identity.
        return version.split("+", 1)[0] in {v.split("+", 1)[0] for v in info.versions}
    # To pip, 2.0 and 2.0.0 are the same release.
    return canonicalize_version(version) in {canonicalize_version(v) for v in info.versions}


def _parse_time(value):
    """ISO-8601 from the registry -> naive UTC datetime, or None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _short_text(value, limit):
    if not isinstance(value, str):
        return None
    text = " ".join(value.split())  # also drops control characters like \r and \x0b
    return text[:limit] or None


def _clean_url(value):
    """Keep a URL only if it's a plain http(s) link we'd be happy to render as href."""
    if not isinstance(value, str):
        return None
    url = value.strip()
    if not url or len(url) > MAX_URL or any(c.isspace() or ord(c) < 32 for c in url):
        return None
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.username or parts.password:
        return None
    return url


def _is_code_host(url):
    host = (urlsplit(url).hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in CODE_HOSTS)
