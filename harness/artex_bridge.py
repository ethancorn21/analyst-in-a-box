import contextlib
import ipaddress
import json
import os
import re
import urllib.error
import urllib.request
from urllib.parse import quote, urlencode, urlsplit

from . import __version__, purple
from .dossier import one_line
from .gates import is_real, scalars
from .soc import digest
from .surface import SCHEME, VERB, SurfaceError, SurfaceGraph, as_address, canonical, canonical_asset, given, guess_kind, kind_of, without_url_secrets
from .world import ENV_NAME

SOURCE, TOKEN_ENV, URL_ENV = "artex", "ARTEX_TOKEN", "ARTEX_URL"
MAX_SEARCHED, MAX_TASK_ASSET_FETCHES = 200, 10
ASSETS_PATH, FINDINGS_PATH = "/api/assets", "/api/exploration/findings"
MAX_ANSWER_BYTES = 32 * 1024 * 1024
FINDING_ID = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,199}")
ATTACK_ID = re.compile(r"(?i)\bT\d{4}(?:\.\d{3})?\b")
WEAKNESS_ID = re.compile(r"(?i)\bCWE-?(\d+)\b")
INSIDE_NAMES = (".internal", ".local", ".lan", ".localdomain", ".home.arpa", ".intranet")
INSIDE_NETWORKS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")))
ENTRY_KINDS = ("root_domain", "subdomain", "service", "app", "endpoint")
PLACE_FIELDS = ("asset", "assets", "target", "host", "hostname", "url", "endpoint", "domain", "ip")
ACTOR_FIELDS = ("user", "username", "account", "principal")
START_FIELDS, RECORDED_FIELDS, END_FIELDS = ("time_start", "started_at", "start_time"), ("created_at", "timestamp", "discovered_at", "found_at", "ts"), ("time_end", "finished_at", "ended_at", "end_time")
ASSET_METADATA_FIELDS = ("status", "status_code", "port", "protocol", "method", "service_name", "service_type", "c_segment", "company_id", "task_source")
DEFAULT_PORTS = {"http": "80", "https": "443"}
MORE_PAGES = ("next", "next_page", "next_cursor", "has_more")
OPT_IN_LOOP = ("The ARTEX purple loop is off until the operator opts in: pass opt_in=True. Opting in imports ARTEX assets and findings into the asset graph, searches the connected SIEM read-only for every "
               "finding, scores each as caught, not detected, missed or not logged, and drafts heals that still need plan_heal. It never starts a scan or a retest.")
RECORDED_TIME = "ARTEX gave only the time at which it recorded this finding. If the attack step ran earlier, its rows lie outside the searched window: search the hours before, then assess again with time_start set."


class ArtexBridgeError(ValueError):
    pass


def require_opt_in(opt_in):
    if opt_in is not True:
        raise ArtexBridgeError(OPT_IN_LOOP)


def items_of(raw, name):
    found = raw
    if isinstance(raw, dict):
        found = next((raw[key] for key in (name, "items", "data", "results") if key in raw), None)
        if isinstance(found, dict):
            return items_of(found, name)
    if not isinstance(found, list) or not all(isinstance(item, dict) for item in found):
        raise ArtexBridgeError(f'expected ARTEX {name} as a list of objects, {{"{name}": [...]}} or {{"items": [...]}}')
    return found


def is_partial(raw):
    if not isinstance(raw, dict):
        return False
    held = next((raw[key] for key in ("assets", "findings", "items", "data", "results") if key in raw), None)
    total = raw.get("total")
    return any(raw.get(name) for name in MORE_PAGES) or isinstance(held, dict) and is_partial(held) or isinstance(held, list) and isinstance(total, int) and total > len(held)


def is_inside(value):
    place = canonical_asset(VERB.sub("", str(value)))
    if as_address(place):
        address = ipaddress.ip_address(place)
        return any(address in network for network in INSIDE_NETWORKS if network.version == address.version)
    return place == "localhost" or place.endswith(INSIDE_NAMES)


def marked_internal(asset):
    return asset.get("internal") is True or asset.get("exposed") is False or str(asset.get("scope") or asset.get("exposure") or "").strip().lower() in ("internal", "private")


def with_service_port(value, port=None):
    text = str(value).strip()
    if SCHEME.match(text):
        parsed = urlsplit(text)
        host = parsed.hostname or ""
        if not host or parsed.port is not None:
            return text
        chosen = port or (DEFAULT_PORTS.get(parsed.scheme.lower()) if as_address(host) else None)
        if not chosen:
            return text
        host_part = f"[{host}]" if ":" in host else host
        return f"{parsed.scheme}://{host_part}:{chosen}{parsed.path}"
    if port and as_address(text):
        return f"[{text}]:{port}" if ":" in text else f"{text}:{port}"
    return text


def asset_value(item, stated):
    value = given(item, "value", "name", "label")
    kind_hint = (stated or "").strip().lower().replace("-", "_").replace(" ", "_")
    if value is None:
        by_kind = {
            "ip": ("ip", "address"),
            "ip_address": ("ip", "address"),
            "endpoint": ("url", "endpoint", "path"),
            "url": ("url", "endpoint", "path"),
            "api": ("url", "endpoint", "path"),
            "service": ("url", "service_url", "host", "domain", "ip"),
            "root_domain": ("root_domain", "domain"),
            "domain": ("root_domain", "domain"),
            "subdomain": ("subdomain", "domain"),
            "host": ("hostname", "host", "ip"),
            "server": ("hostname", "host", "ip"),
            "vm": ("hostname", "host", "ip"),
        }
        fields = (*by_kind.get(kind_hint, ()), "url", "endpoint", "subdomain", "domain", "root_domain", "hostname", "host", "ip")
        value = given(item, *fields)
    if value is not None and kind_hint == "service":
        value = with_service_port(value, given(item, "port"))
    return value


def normalize_artex_assets(raw):
    items = items_of(raw, "assets")
    by_id = {given(item, "id"): item for item in items if given(item, "id")}

    def internal(item):
        visited = []
        while item is not None and not any(item is seen for seen in visited):
            place = asset_value(item, given(item, "type", "kind")) or ""
            if marked_internal(item) or is_inside(place):
                return True
            visited.append(item)
            item = by_id.get(given(item, "parent_id"))
        return False
    nodes, raw_by_node, skipped = [], {}, []
    for item in items:
        stated = given(item, "type", "kind")
        value = asset_value(item, stated)
        kind = asset_kind(value, stated)
        if kind is None:
            skipped.append({"id": given(item, "id"), "type": one_line(stated or "not stated", 60), "reason": "it has no value" if value is None else "this type does not fit the asset graph"})
            continue
        extra = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        node = {"id": given(item, "id") or canonical(kind, value), "kind": kind, "value": value, "exposed": item.get("exposed") is True or kind in ENTRY_KINDS and not internal(item),
                "crown_jewel": item.get("crown_jewel") is True, "source": SOURCE, "metadata": {**extra, **{name: item[name] for name in ASSET_METADATA_FIELDS if given(item, name)}}}
        parent = given(item, "parent_id")
        stored = {**node, "parent_id": parent} if parent in by_id else node
        nodes.append(stored)
        raw_by_node[stored["id"]] = item
    known = {node["id"]: node for node in nodes}
    asset_ids = {}
    for node in nodes:
        if node["kind"] in ("ip", "host", "root_domain", "subdomain"):
            asset_ids.setdefault(canonical_asset(node["value"]), node["id"])
    edges, seen_edges = [], set()

    def remember_edge(src, dst, kind, evidence):
        if src and dst and src != dst and (src, dst, kind) not in seen_edges:
            seen_edges.add((src, dst, kind))
            edges.append({"src": src, "dst": dst, "kind": kind, "evidence": evidence})

    for node in nodes:
        if node.get("parent_id") in known:
            remember_edge(node["parent_id"], node["id"], link_kind(node["kind"]), "ARTEX parent asset")
            continue
        item = raw_by_node[node["id"]]
        if node["kind"] in ("service", "endpoint"):
            host_ref = given(item, "ip", "domain", "host")
            host_id = asset_ids.get(canonical_asset(host_ref)) if host_ref else None
            remember_edge(host_id, node["id"], link_kind(node["kind"]), "ARTEX asset host")
        if node["kind"] == "ip":
            dom = given(item, "domain", "root_domain")
            if dom and not as_address(canonical_asset(dom)):
                remember_edge(asset_ids.get(canonical_asset(dom)), node["id"], "resolves_to", "ARTEX asset domain")
        if node["kind"] == "subdomain":
            root = given(item, "root_domain")
            if root and canonical_asset(root) != canonical_asset(node["value"]):
                remember_edge(asset_ids.get(canonical_asset(root)), node["id"], "exposes", "ARTEX root domain")
    return {"nodes": nodes, "edges": edges, "skipped": skipped}


def asset_kind(value, stated):
    if value is None or not is_real(value):
        return None
    try:
        return kind_of(stated or guess_kind(value))
    except SurfaceError:
        return None


def link_kind(kind):
    return "resolves_to" if kind == "ip" else "hosts" if kind in ("host", "service", "app") else "exposes"


def named_values(value):
    if isinstance(value, dict):
        return [text for text in (given(value, "value", "label", "name", "url", "host", "hostname", "ip", "domain"),) if text]
    if isinstance(value, list):
        return [text for item in value for text in named_values(item)]
    return [str(value).strip()] if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip() else []


def finding_entities(item, asset_names):
    if isinstance(item.get("entities"), (dict, list)) and item["entities"]:
        return item["entities"]
    places = [text for name in PLACE_FIELDS for text in named_values(item.get(name))]
    places += [asset_names[ref] for ref in (given(item, "asset_id"),) if ref in asset_names]
    places = [VERB.sub("", asset_names.get(text, text)) for text in places]
    hosts = list(dict.fromkeys(canonical_asset(place) for place in places if not place.startswith("/")))
    targets = {}
    for place in places:
        scheme, clean = SCHEME.match(place), without_url_secrets(re.split(r"[?#]", place, maxsplit=1)[0]).rstrip("/")
        clean = (hosts[0] + clean if hosts else "") if place.startswith("/") else clean
        if "/" in clean:
            targets.update({clean: None, **({scheme.group() + clean: None} if scheme else {})})
    entities = {"asset": hosts, "target": list(targets), "principal": [text for name in ACTOR_FIELDS for text in named_values(item.get(name))]}
    return {name: values for name, values in entities.items() if values}


def technique_of(item):
    texts = [text for name in ("technique", "mitre", "mitre_attack", "attack_technique", "cwe", "vulnclass", "category", "type") for text in scalars(item.get(name)) if text]
    attack = next((match.group().upper() for match in map(ATTACK_ID.search, texts) if match), None)
    weakness = next((f"CWE-{match.group(1)}" for match in map(WEAKNESS_ID.search, texts) if match), None)
    return attack or weakness or (one_line(texts[0], 40) if texts else "")


def normalize_artex_findings(raw, assets=None):
    names = {}
    for item in (items_of(assets, "assets") if assets is not None else []):
        ident, val = given(item, "id"), asset_value(item, given(item, "type", "kind"))
        if ident and val:
            names[ident] = val
    return [normalize_finding(item, names) for item in items_of(raw, "findings")]


def normalize_finding(item, asset_names):
    title, entities = one_line(given(item, "title", "name") or "Untitled ARTEX finding", 300), finding_entities(item, asset_names)
    started, recorded = given(item, *START_FIELDS), given(item, *RECORDED_FIELDS)
    basis = item.get("time_basis") if item.get("time_basis") in ("attack", "recorded") else "attack" if started else "recorded"
    return {"finding_id": given(item, "finding_id", "id", "uuid") or f"artex-{digest(title, json.dumps(entities, sort_keys=True), recorded or started)}", "source": SOURCE, "title": title, "technique": technique_of(item),
            "severity": (given(item, "severity", "risk") or "unknown").lower(), "time_start": started or recorded, "time_end": given(item, *END_FIELDS) or started or recorded, "time_basis": basis, "entities": entities,
            "indicators": [one_line(text, 200) for text in named_values(item.get("indicators"))], "description": one_line(given(item, "description", "summary") or "", 600)}


class KeepTokenHere(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *details):
        return None


class ArtexClient:
    def __init__(self, base_url, token_env=TOKEN_ENV, timeout=30):
        address = urlsplit(str(base_url or "").strip())
        if address.scheme not in ("http", "https") or not address.hostname or address.username is not None or address.query or address.fragment:
            raise ArtexBridgeError("the ARTEX address must be a plain http or https URL, without a user name or a query")
        if not ENV_NAME.fullmatch(str(token_env)) or "ARTEX" not in str(token_env).upper():
            raise ArtexBridgeError("token_env must name an environment variable that has ARTEX in its name, so that no other secret can be sent there")
        pinned = os.environ.get(URL_ENV, "").strip().rstrip("/")
        if pinned and pinned != address.geturl().rstrip("/"):
            raise ArtexBridgeError(f"this address differs from {URL_ENV} in the environment, so the token is not sent there")
        self.base_url, self.token_env, self.timeout = address.geturl().rstrip("/"), str(token_env), timeout
        self.opener = urllib.request.build_opener(KeepTokenHere)

    def token(self):
        token = os.environ.get(self.token_env, "").strip()
        if not token or not token.isascii() or not token.isprintable():
            raise ArtexBridgeError(f"set {self.token_env} to a read-only ARTEX token in the environment, never in chat or in a file")
        return token

    def call(self, method, path, parameters=None):
        wanted = {name: value for name, value in (parameters or {}).items() if value not in (None, "")}
        url = f"{self.base_url}{path}{'?' + urlencode(wanted) if wanted else ''}"
        headers = {"Authorization": f"Bearer {self.token()}", "Accept": "application/json", "User-Agent": f"analyst-in-a-box/{__version__}"}
        request = urllib.request.Request(url, data=b"" if method == "POST" else None, method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=self.timeout) as answer:
                content = answer.read(MAX_ANSWER_BYTES + 1)
        except urllib.error.HTTPError as error:
            error.close()
            raise ArtexBridgeError(f"ARTEX answered {error.code} to {method} {path}") from None
        except (OSError, ValueError) as error:
            raise ArtexBridgeError(f"no answer from ARTEX to {method} {path}: {type(getattr(error, 'reason', error)).__name__}") from None
        if len(content) > MAX_ANSWER_BYTES:
            raise ArtexBridgeError(f"the ARTEX answer to {method} {path} is larger than {MAX_ANSWER_BYTES} bytes")
        try:
            return json.loads(content) if content.strip() else {}
        except ValueError:
            raise ArtexBridgeError(f"the ARTEX answer to {method} {path} is not JSON") from None

    def fetch_assets(self, company_id=None, task_id=None):
        return self.call("GET", ASSETS_PATH, {"company_id": company_id, "task_id": task_id})

    def fetch_findings(self, task_id=None):
        return self.call("GET", FINDINGS_PATH, {"task_id": task_id})

    def trigger_retest(self, finding_id, opt_in=False):
        if opt_in is not True:
            raise ArtexBridgeError("opt_in=True is required to trigger an active ARTEX retest")
        if not FINDING_ID.fullmatch(str(finding_id)):
            raise ArtexBridgeError("finding_id must be the plain id of one ARTEX finding")
        return self.call("POST", f"{FINDINGS_PATH}/{quote(str(finding_id), safe='')}/retests")


def as_searches(given_rows):
    if not isinstance(given_rows, list) or not all(isinstance(item, dict) for item in given_rows):
        raise ArtexBridgeError("evidence_by_finding must map each finding_id to a list of searches with rows, or to a list of raw rows")
    if given_rows and not any("rows" in item or "error" in item for item in given_rows):
        return [{"query": "rows supplied by the caller", "rows": given_rows}]
    return given_rows


def collect_evidence(findings, adapter=None, evidence_by_finding=None):
    if evidence_by_finding is not None and not isinstance(evidence_by_finding, dict):
        raise ArtexBridgeError("evidence_by_finding must be a JSON object keyed by finding_id")
    found = {str(name): as_searches(rows) for name, rows in (evidence_by_finding or {}).items()}
    waiting = [finding for finding in findings if finding["finding_id"] not in found] if adapter is not None else []
    for finding in waiting[:MAX_SEARCHED]:
        with contextlib.suppress(purple.PurpleError):
            found[finding["finding_id"]] = purple.gather_evidence(adapter, finding)
    return found


def place_of(assessment):
    return next((text for text in assessment["entities"] if "/" not in text and "@" not in text), assessment["entities"][0])


def recommended_heal(assessment, recorded_only=False):
    status, place, name = assessment["status"], place_of(assessment), f"{assessment['source']} finding {assessment['finding_id']}"
    shared = {"finding_id": assessment["finding_id"], "status_before": assessment["status"], "technique": assessment["technique"], "severity": assessment["severity"], "goal": purple.CAUGHT}
    if status == purple.UNDETECTED:
        return {**shared, "kind": "detection_deploy", "target": f"purple-{assessment['finding_id']}", "rationale": f"{name} ({assessment['title']}) left rows but raised no alert.", "action_payload": {"action": "deploy"},
                "rollback": "Disable the new rule, or restore the version that was saved before the change.", "task": assessment["detection_task"],
                "before_plan_heal": ["Write the rule from the rows that matched.", "Run backtest_detection with those attack rows and at least 50 benign rows, and pass its result as backtest."]}
    if status == purple.UNLOGGED:
        checks = ["Prove with a broader search that the source works at all.", "Replace target with the exact name of the log source to turn on, and add its settings to action_payload."]
        return {**shared, "kind": "telemetry_enable", "target": f"log source that covers {place}", "rationale": f"{name} ({assessment['title']}) left no row in any working search.", "action_payload": {"action": "enable_logging", "settings": {"covers": place}},
                "rollback": f"Restore the logging settings for {place} that were saved before the change.", "task": assessment["logging_task"], "before_plan_heal": ([RECORDED_TIME] if recorded_only else []) + checks}
    return None


def fetch_assets_for_findings(client, findings, task_id=None, company_id=None):
    raw = client.fetch_assets(company_id=company_id, task_id=task_id)
    if task_id is not None or company_id is not None or items_of(raw, "assets"):
        return raw
    task_ids = list(dict.fromkeys(tid for item in items_of(findings, "findings") for tid in (given(item, "task_id"),) if tid))
    if not task_ids:
        return raw
    merged, seen, partial = [], set(), False
    for tid in task_ids[:MAX_TASK_ASSET_FETCHES]:
        page = client.fetch_assets(task_id=tid)
        partial = partial or is_partial(page)
        for asset in items_of(page, "assets"):
            key = (given(asset, "type", "kind") or "", given(asset, "id") or asset_value(asset, given(asset, "type", "kind")) or "")
            if key not in seen:
                seen.add(key)
                merged.append(asset)
    return {"assets": merged, "total": len(merged), **({"has_more": True} if partial or len(task_ids) > MAX_TASK_ASSET_FETCHES else {})}


def embedded_finding_assets(raw_findings):
    embedded = []
    for item in items_of(raw_findings, "findings"):
        listed = item.get("assets")
        if isinstance(listed, list):
            embedded.extend(entry for entry in listed if isinstance(entry, dict))
    return embedded


def assets_named_by(findings):
    found = {}
    for finding in findings:
        entities = finding["entities"] if isinstance(finding["entities"], dict) else {}
        for value in filter(is_real, scalars([entities.get("asset"), entities.get("target")])):
            kind = guess_kind(value)
            found[kind, canonical(kind, value)] = {"kind": kind, "value": value, "id": canonical(kind, value), **({} if kind == "endpoint" else {"exposed": False})}
    return list(found.values())


def run_opt_in_purple_loop(findings, assets=None, edges=None, adapter=None, evidence_by_finding=None, alerts=None, decisions=None, contract="", world=None, surface=None, opt_in=False):
    require_opt_in(opt_in)
    normalized = normalize_artex_findings(findings, assets)
    graph = surface if surface is not None else SurfaceGraph(crown_jewels=world.crown_jewels if world is not None else ())
    mapped = normalize_artex_assets(assets) if assets is not None else {"nodes": [], "edges": [], "skipped": []}
    embedded = normalize_artex_assets(embedded_finding_assets(findings))
    evidence = collect_evidence(normalized, adapter, evidence_by_finding)
    assessments, heals, skipped = [], [], []
    with graph.transaction():
        graph.ingest_assets(mapped["nodes"], [*mapped["edges"], *(edges or [])], source=SOURCE)
        graph.ingest_assets(embedded["nodes"], embedded["edges"], source=SOURCE)
        graph.ingest_assets(normalize_artex_assets(assets_named_by(normalized))["nodes"], source=SOURCE)
        for finding in normalized:
            try:
                assessment = purple.assess_finding(finding, evidence.get(finding["finding_id"]), alerts, decisions, contract)
            except purple.PurpleError as error:
                skipped.append({"finding_id": finding["finding_id"], "title": finding["title"], "reason": str(error)})
                continue
            recorded_only = finding["time_basis"] == "recorded"
            if recorded_only and assessment["status"] in (purple.UNLOGGED, purple.NOT_ASSESSED):
                assessment["notes"].append(RECORDED_TIME)
            assessments.append({**assessment, "graph_nodes": graph.record_finding(assessment["entities"], {**assessment, "time_basis": finding["time_basis"]}, assessment["visible"])})
            heal = recommended_heal(assessment, recorded_only)
            heals += [heal] if heal else []
    if world is not None:
        for assessment in assessments:
            purple.update_blind_spots(world, assessment)
    notes = [f"ARTEX returned only part of its {name}: fetch the other pages too." for name, raw in (("assets", assets), ("findings", findings)) if is_partial(raw)]
    notes += [f"{len(skipped)} finding(s) could not be assessed: they lack a readable time or an exact host, address or account."] if skipped else []
    notes += [f"{len(mapped['skipped'])} ARTEX asset(s) were left out: {', '.join(sorted({item['type'] for item in mapped['skipped']})[:5])}."] if mapped["skipped"] else []
    unsearched = sum(finding["finding_id"] not in evidence for finding in normalized)
    notes += [f"{unsearched} finding(s) had no search. Pass evidence_by_finding, or connect a SIEM; one import searches for at most {MAX_SEARCHED} findings."] if unsearched else []
    return {"opt_in": True, "surface": graph.analyze(), "purple": purple.purple_summary(assessments), "assessments": assessments, "recommended_heals": heals, "skipped": skipped, "notes": notes}
