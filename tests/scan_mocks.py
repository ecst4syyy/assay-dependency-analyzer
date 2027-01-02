"""A pretend internet for scan tests: both registries, downloads, OSV and EPSS."""

import json
import re

import responses

OLD = "2015-01-01T00:00:00Z"


class FakeInternet:
    def __init__(self, rsps):
        self.rsps = rsps
        self.pages = {}  # url -> response; anything else is a 404
        self.vulns = {}  # package name -> advisory records
        self.osv_queries = []
        self.osv_down = False
        rsps.add_callback(responses.POST, "https://api.osv.dev/v1/querybatch", self._batch)
        rsps.add_callback(
            responses.GET,
            re.compile(r"https://(pypi|registry\.npmjs|pypistats|api\.npmjs)\.org/"),
            lambda request: self.pages.get(request.url, (404, {}, "")),
        )

    def pypi(self, name, version="2.0", releases=12, uploaded=OLD, downloads=90_000, **info):
        files = [{"upload_time_iso_8601": uploaded}]
        body = {
            "info": {
                "version": version,
                "summary": f"About {name}",
                "project_urls": {"Source": f"https://github.com/x/{name}"},
                **info,
            },
            "releases": {version: files, **{f"0.{i}": files for i in range(releases - 1)}},
        }
        self._page(f"https://pypi.org/pypi/{name}/json", body)
        self._page(
            f"https://pypistats.org/api/packages/{name}/recent",
            {"data": {"last_month": downloads}},
        )

    def npm(self, name, version="2.0.0", downloads=90_000, **extra):
        body = {
            "dist-tags": {"latest": version},
            "versions": {"1.0.0": {}, version: {}},
            "time": {"created": OLD, version: OLD},
            "repository": {"url": f"git+https://github.com/x/{name}.git"},
            **extra,
        }
        self._page(f"https://registry.npmjs.org/{name}", body)
        self._page(
            f"https://api.npmjs.org/downloads/point/last-month/{name}",
            {"downloads": downloads},
        )

    def down(self, name):
        self.pages[f"https://pypi.org/pypi/{name}/json"] = (503, {}, "")

    def advisory(self, package, osv_id, cve=None, severity="HIGH", **extra):
        record = {
            "id": osv_id,
            "summary": f"Problem in {package}",
            "aliases": [cve] if cve else [],
            "database_specific": {"severity": severity},
            **extra,
        }
        self.vulns.setdefault(package, []).append(osv_id)
        self.rsps.get(f"https://api.osv.dev/v1/vulns/{osv_id}", json=record)

    def epss(self, scores=None, status=200):
        data = [{"cve": c, "epss": str(s), "percentile": "0.9"} for c, s in (scores or {}).items()]
        self.rsps.get("https://api.first.org/data/v1/epss", json={"data": data}, status=status)

    def _page(self, url, body):
        self.pages[url] = (200, {}, json.dumps(body))

    def _batch(self, request):
        if self.osv_down:
            return 503, {}, ""
        queries = json.loads(request.body)["queries"]
        self.osv_queries += [(q["package"]["name"], q.get("version")) for q in queries]
        found = [self.vulns.get(q["package"]["name"], []) for q in queries]
        return 200, {}, json.dumps({"results": [{"vulns": [{"id": i} for i in f]} for f in found]})
