import json
import os
import urllib.error
import urllib.parse
import urllib.request

from harness.adapter import AdapterError, SIEMAdapter
from harness.clock import iso


def first_set(names):
    return next((os.environ[name] for name in names if os.environ.get(name)), "")


class HttpSIEMAdapter(SIEMAdapter):
    url_env = "SIEM_URL"
    platform_token_env = "SIEM_TOKEN"
    default_url = ""

    def __init__(self, base_url=None, token_env=None, timeout=120, **options):
        super().__init__(**options)
        url_names = tuple(dict.fromkeys((self.url_env, "SIEM_URL")))
        token_names = (token_env,) if token_env else tuple(dict.fromkeys((self.platform_token_env, "SIEM_TOKEN")))
        self.base_url = (base_url or first_set(url_names) or self.default_url).rstrip("/")
        self.token = first_set(token_names)
        self.timeout = timeout
        if not self.base_url or not self.token:
            raise AdapterError(f"{type(self).__name__} needs base_url (or {' or '.join(url_names)}) and a token in {' or '.join(f'${name}' for name in token_names)}")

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
    url_env, platform_token_env = "LOGSCALE_URL", "LOGSCALE_TOKEN"
    dialect = "CrowdStrike LogScale / Falcon Next-Gen SIEM query language (CQL)"

    def __init__(self, repository="search-all", path_prefix="", **options):
        super().__init__(**options)
        self.path = f"{path_prefix}/api/v1/repositories/{urllib.parse.quote(repository)}/query"

    def query(self, expr, start, end, limit):
        body = {"queryString": f"{expr} | tail({limit})", "start": int(start.timestamp() * 1000), "end": int(end.timestamp() * 1000), "isLive": False}
        return self.capped(json.loads(self.post(self.path, body, self.bearer()) or "[]"), limit)


class SplunkAdapter(HttpSIEMAdapter):
    url_env, platform_token_env = "SPLUNK_URL", "SPLUNK_TOKEN"
    dialect = "Splunk SPL"

    def query(self, expr, start, end, limit):
        search = expr if expr.lstrip().startswith("|") else f"search {expr}"
        body = {"search": f"{search} | head {limit}", "earliest_time": start.timestamp(), "latest_time": end.timestamp(), "output_mode": "json", "preview": "false"}
        lines = self.post("/services/search/jobs/export", body, self.bearer(), form=True).splitlines()
        rows = [json.loads(line)["result"] for line in lines if line.strip() and '"result"' in line]
        return self.capped(rows, limit)


class SentinelAdapter(HttpSIEMAdapter):
    url_env, platform_token_env, default_url = "SENTINEL_URL", "SENTINEL_TOKEN", "https://api.loganalytics.io"
    dialect = "Microsoft Sentinel / Log Analytics KQL"

    def __init__(self, workspace_id=None, **options):
        super().__init__(**options)
        self.workspace_id = workspace_id or os.environ.get("SENTINEL_WORKSPACE_ID")
        if not self.workspace_id:
            raise AdapterError("SentinelAdapter needs workspace_id (or SENTINEL_WORKSPACE_ID)")

    def query(self, expr, start, end, limit):
        body = {"query": f"{expr}\n| take {limit}", "timespan": f"{iso(start)}/{iso(end)}"}
        table = json.loads(self.post(f"/v1/workspaces/{self.workspace_id}/query", body, self.bearer()))["tables"][0]
        names = [c["name"] for c in table["columns"]]
        return self.capped([dict(zip(names, row)) for row in table["rows"]], limit)


class ElasticAdapter(HttpSIEMAdapter):
    url_env, platform_token_env = "ELASTIC_URL", "ELASTIC_API_KEY"
    dialect = "Elastic ES|QL"
    auth_schemes = {"apikey": "ApiKey", "bearer": "Bearer"}

    def __init__(self, auth_scheme="ApiKey", **options):
        super().__init__(**options)
        self.auth_scheme = self.auth_schemes.get(str(auth_scheme).lower())
        if self.auth_scheme is None:
            raise AdapterError(f"ElasticAdapter auth_scheme {auth_scheme!r}: one of {', '.join(self.auth_schemes.values())}")

    def query(self, expr, start, end, limit):
        body = {"query": f"{expr}\n| LIMIT {limit}", "filter": {"range": {"@timestamp": {"gte": iso(start), "lte": iso(end)}}}}
        data = json.loads(self.post("/_query", body, {"Authorization": f"{self.auth_scheme} {self.token}"}))
        names = [c["name"] for c in data["columns"]]
        return self.capped([dict(zip(names, row)) for row in data["values"]], limit)
