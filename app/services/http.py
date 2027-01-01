"""The guarded HTTP sessions every outbound call goes through.

There are two, built the same way apart from caching: one for package
metadata, and one for vulnerability data, which must be fresher (D-33).

Each sets the timeouts, retries, User-Agent and response cache, and refuses
to talk to any host that is not in config.ALLOWED_HOSTS. The host check runs
on every request and again on every redirect, so a registry that redirects
somewhere unexpected cannot pull us off the allow-list.
"""

import logging
from urllib.parse import urljoin, urlsplit

from flask import current_app
from requests.adapters import HTTPAdapter
from requests_cache import CachedSession
from urllib3.util.retry import Retry

log = logging.getLogger(__name__)

RETRY_STATUSES = (429, 500, 502, 503, 504)


class DisallowedHostError(ValueError):
    """Raised before any network traffic when a URL is off the allow-list."""


def check_url(url, allowed_hosts):
    """Accept only https URLs on an allowed host, with no credentials or odd ports."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https":
        raise DisallowedHostError(f"scheme {parts.scheme!r} is not allowed")
    if host not in allowed_hosts:
        raise DisallowedHostError(f"host {host!r} is not allowed")
    if parts.username or parts.password:
        raise DisallowedHostError("credentials in URLs are not allowed")
    if parts.port not in (None, 443):
        raise DisallowedHostError(f"port {parts.port} is not allowed")


class GuardedSession(CachedSession):
    def __init__(self, *, allowed_hosts, timeout, **kwargs):
        super().__init__(**kwargs)
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts)
        self.default_timeout = timeout

    def request(self, method, url, *args, **kwargs):
        check_url(url, self.allowed_hosts)
        kwargs.setdefault("timeout", self.default_timeout)
        return super().request(method, url, *args, **kwargs)

    def get_redirect_target(self, response):
        target = super().get_redirect_target(response)
        if target:
            # Resolve first: "//evil.example/x" has no scheme but does change host.
            check_url(urljoin(response.url, target), self.allowed_hosts)
        return target


def build_session(config, cache_dir=None, *, cache_suffix="", ttl=None, stale_if_error=True):
    retry = Retry(
        total=config["HTTP_RETRIES"],
        connect=0,
        read=0,
        other=0,
        status=config["HTTP_RETRIES"],
        status_forcelist=RETRY_STATUSES,
        allowed_methods=frozenset(
            {"GET", "POST"}
        ),  # POST is only used for OSV's read-only batch query
        backoff_factor=config["HTTP_BACKOFF_FACTOR"],
        # A registry asking us to wait two minutes would tie up a request
        # thread. We back off on our own schedule and report "unknown" instead.
        respect_retry_after_header=False,
        raise_on_status=False,
    )

    cache_name = config["HTTP_CACHE_NAME"] + cache_suffix
    if cache_dir and config["HTTP_CACHE_BACKEND"] == "sqlite" and "/" not in cache_name:
        cache_name = f"{cache_dir}/{cache_name}"

    session = GuardedSession(
        allowed_hosts=config["ALLOWED_HOSTS"],
        timeout=(config["HTTP_CONNECT_TIMEOUT"], config["HTTP_READ_TIMEOUT"]),
        cache_name=cache_name,
        backend=config["HTTP_CACHE_BACKEND"],
        expire_after=ttl or config["HTTP_CACHE_TTL"],
        # Only successful answers are cached. A 404 is checked again every time
        # because the case that matters most is a hallucinated name that
        # somebody has just registered.
        allowable_codes=(200,),
        allowable_methods=("GET", "POST"),
        # If a registry is down, an answer from earlier today beats "unknown".
        # That isn't true of vulnerability data, which switches this off.
        stale_if_error=stale_if_error,
    )
    session.headers["User-Agent"] = config["HTTP_USER_AGENT"]
    session.headers["Accept"] = "application/json"
    session.max_redirects = config["HTTP_MAX_REDIRECTS"]
    # Ignore HTTP(S)_PROXY and ~/.netrc from the environment, so nothing outside
    # the app can route these requests elsewhere or attach credentials to them.
    session.trust_env = False

    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    return session


def init_http(app):
    app.extensions["http_session"] = build_session(app.config, cache_dir=app.instance_path)
    app.extensions["http_vuln_session"] = build_session(
        app.config,
        cache_dir=app.instance_path,
        cache_suffix="_vulns",
        ttl=app.config["HTTP_VULN_CACHE_TTL"],
        stale_if_error=False,
    )


def get_session():
    return current_app.extensions["http_session"]


def get_vuln_session():
    """For OSV and CISA: short cache, and never an expired answer."""
    return current_app.extensions["http_vuln_session"]
