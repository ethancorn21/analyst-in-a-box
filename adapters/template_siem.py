import json
import os
import urllib.error
import urllib.parse
import urllib.request

from harness.adapter import AdapterError, SIEMAdapter
from harness.clock import iso


class HttpSIEMAdapter(SIEMAdapter):
    def __init__(self, base_url=None, token_env="SIEM_TOKEN", timeout=120, **options):
        super().__init__(**options)
        self.base_url = (base_url or os.environ.get("SIEM_URL", "")).rstrip("/")
        self.token = os.environ.get(token_env, "")
        self.timeout = timeout
        if not self.base_url or not self.token:
            raise AdapterError(f"{type(self).__name__} needs base_url (or SIEM_URL) and a token in ${token_env}")

    def post(self, path, body, headers=None, form=False):
        data = urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode()
        content_type = "application/x-www-form-urlencoded" if form else "application/json"
        request = urllib.request.Request(self.base_url + path, data=data, method="POST",
                                         headers={"Content-Type": content_type, "Accept": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.read().decode()
        except urllib.error.HTTPError as error:
            raise AdapterError(f"HTTP {error.code}: {error.read()[:300].decode(errors='replace')}")

    def bearer(self):
        return {"Authorization": f"Bearer {self.token}"}

    def capped(self, rows, limit):
        return {"rows": rows[:limit], "truncated": len(rows) >= limit, "total_hint": None}


class LogScaleAdapter(HttpSIEMAdapter):
    dialect = "CrowdStrike LogScale / Falcon Next-Gen SIEM query language (CQL)"

    def __init__(self, repository="search-all", path_prefix="", **options):
        super().__init__(**options)
        self.path = f"{path_prefix}/api/v1/repositories/{urllib.parse.quote(repository)}/query"

    def query(self, expr, start, end, limit):
        body = {"queryString": f"{expr} | tail({limit})", "start": int(start.timestamp() * 1000), "end": int(end.timestamp() * 1000), "isLive": False}
        return self.capped(json.loads(self.post(self.path, body, self.bearer()) or "[]"), limit)


class SplunkAdapter(HttpSIEMAdapter):
    dialect = "Splunk SPL"

    def query(self, expr, start, end, limit):
        search = expr if expr.lstrip().startswith("|") else f"search {expr}"
        body = {"search": f"{search} | head {limit}", "earliest_time": start.timestamp(), "latest_time": end.timestamp(), "output_mode": "json"}
        lines = self.post("/services/search/jobs/export", body, self.bearer(), form=True).splitlines()
        rows = [json.loads(line)["result"] for line in lines if line.strip() and '"result"' in line]
        return self.capped(rows, limit)


class SentinelAdapter(HttpSIEMAdapter):
    dialect = "Microsoft Sentinel / Log Analytics KQL"

    def __init__(self, workspace_id=None, **options):
        options.setdefault("base_url", "https://api.loganalytics.io")
        super().__init__(**options)
        self.workspace_id = workspace_id or os.environ.get("SENTINEL_WORKSPACE_ID")

    def query(self, expr, start, end, limit):
        body = {"query": f"{expr}\n| take {limit}", "timespan": f"{iso(start)}/{iso(end)}"}
        table = json.loads(self.post(f"/v1/workspaces/{self.workspace_id}/query", body, self.bearer()))["tables"][0]
        names = [c["name"] for c in table["columns"]]
        return self.capped([dict(zip(names, row)) for row in table["rows"]], limit)


class ElasticAdapter(HttpSIEMAdapter):
    dialect = "Elastic ES|QL"

    def query(self, expr, start, end, limit):
        body = {"query": f"{expr}\n| LIMIT {limit}", "filter": {"range": {"@timestamp": {"gte": iso(start), "lte": iso(end)}}}}
        data = json.loads(self.post("/_query", body, {"Authorization": f"ApiKey {self.token}"}))
        names = [c["name"] for c in data["columns"]]
        return self.capped([dict(zip(names, row)) for row in data["values"]], limit)
