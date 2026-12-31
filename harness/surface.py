import collections
import contextlib
import copy
import functools
import ipaddress
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone

from .clock import iso
from .dossier import one_line
from .gates import is_real, lowered, named_in_contract, scalars
from .query import flatten
from .schema import GENERIC_ENTITIES, SHARED_KEYS, key_of
from .watch import repair_last_line, replace_file
from .world import cell, connector_id, connectors_in, missing_connector

SURFACE_FILE, SURFACE_DOC, HISTORY_FILE = "asset-graph.json", "asset-graph.md", "surface-history.jsonl"
MEMORY_FIELDS = ("first_seen", "last_seen", "seen_count", "owner")
SNAPSHOT_HOSTS, SNAPSHOT_PATHS = ("ip", "host"), 1000
SNAPSHOT_FACTS = ("protocol", "banner", "server", "title", "status_code", "tls_version", "cert_subject", "cert_issuer", "cert_expires")
DRIFT_TITLES = {"new_hosts": "new host", "disappeared_hosts": "host gone", "new_services": "new service", "disappeared_services": "service gone", "changed_services": "service changed", "new_findings": "new finding",
                "resolved_findings": "finding no longer seen", "new_attack_paths": "new attack path", "resolved_attack_paths": "attack path gone"}
NODE_KINDS = ("root_domain", "subdomain", "ip", "host", "service", "app", "endpoint", "principal", "role", "crown_jewel", "product")
EDGE_KINDS = ("exposes", "resolves_to", "hosts", "authenticates_to", "assumes_role", "has_access", "calls", "forwards_to", "pivots_to")
KIND_ALIASES = {"domain": "root_domain", "server": "host", "vm": "host", "device": "host", "workstation": "host", "container": "host", "ip_address": "ip", "url": "endpoint", "api": "endpoint",
                "user": "principal", "account": "principal", "service_account": "principal", "application": "app", "website": "app", "database": "app"}
ASSET, IDENTITY, ROLE, APP, URL = "asset", "identity", "role", "app", "url"
GROUPS = {"root_domain": ASSET, "subdomain": ASSET, "ip": ASSET, "host": ASSET, "crown_jewel": ASSET, "principal": IDENTITY, "role": ROLE, "service": APP, "app": APP, "product": APP, "endpoint": URL}
SPECIFIC_FIRST = ("ip", "root_domain", "subdomain", "host", "endpoint", "app", "service", "product", "principal", "role", "crown_jewel")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
VERB = re.compile(r"^(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+(?=/|\w+://)")
WITH_PORT = re.compile(r"^(?:\[(?P<six>[^\]]+)\]|(?P<name>[^:\[\]]+)):\d{1,5}$")
EVERY_ADDRESS = re.compile(r"^(?:0\.0\.0\.0|\[::\]|::|\*)(?::(?P<port>\d{1,5}))?$")
SHORT_HOST = re.compile(r"(?=[^.]*[a-z])[a-z0-9-]{3,}")
EXACT_NAME = re.compile(r"[\d.@_-]")
SECRET_KEY = re.compile(r"(?i)token|secret|passw|credential|cookie|authorization|private|api_?key|access_?key|session")
PUBLIC_SHARE = re.compile(r"(?i)(?:public|anonymous|anyone)[ _.-]?(?:link|access|share)|shared?[ _.-]?(?:publicly|externally)")
REFUSED = {"failure", "failed", "fail", "denied", "deny", "blocked", "block", "drop", "dropped", "rejected", "unauthorized"}
MAX_DEPTH, MAX_NODES, MAX_EDGES, MAX_EVENTS = 8, 5000, 20_000, 50_000
SHOWN_PATHS, STUDIED_PATHS, DRAWN_PATHS = 20, 200, 8
VALUE_CHARS, NOTE_CHARS, METADATA_KEYS = 200, 160, 12
UNLOGGED = "BLIND_SPOT_UNLOGGED"
HOST_FIELDS = ("host.name", "host.hostname", "hostname", "computerName", "device.name", "device.hostname", "agent.hostname", "host", "target.host.name")
HOST_ID_FIELDS = ("host.id", "device.id", "agent.id", "instance.id", "workload.id")
PRINCIPAL_FIELDS = (*SHARED_KEYS["principal"], "actor.alternateId", "userIdentity.arn", "account")
ORIGIN_FIELDS = SHARED_KEYS["origin"]
APP_FIELDS = ("app.name", "oauth.app.name", "application.name", "appDisplayName", "service.name", "saas.app")
RESOURCE_FIELDS = ("resource.name", "target.resource", "resource.id", "object.name")
ROLE_FIELDS = ("role.name", "role.arn", "requestParameters.roleArn", "target.role")
DESTINATION_FIELDS = ("target.host", "destination.hostname", "destination.host", "destination.domain", "url.domain", "destination.ip", "destination.address", "dest_ip")
LISTEN_FIELDS = ("listen.address", "listener.address", "bind.address", "local.address", "network.local.address")
LISTEN_PORT_FIELDS = ("listen.port", "listener.port", "local.port", "network.local.port")
OUTCOME_FIELDS = ("event.outcome", "outcome.result", "outcome", "result", "firewall.action")
ACTION_FIELDS = ("event.action", "eventName", "eventType", "operation", "action")
LOG_FIX = {
    "host": "Collect endpoint and sign-in logs from {label}", "ip": "Collect firewall flow and endpoint logs for {label}", "service": "Send the access and audit logs of {label} to the SIEM",
    "app": "Send the audit log of {label} to the SIEM", "product": "Send the audit log of {label} to the SIEM", "endpoint": "Log every request to {label} at the proxy, gateway or WAF",
    "principal": "Log sign-ins and permission changes of {label}", "role": "Log every use of the role {label}", "crown_jewel": "Log every access to {label}",
    "root_domain": "Log DNS and web requests for {label}", "subdomain": "Log web requests to {label}",
}
PRODUCT, PROCESS, DOMAIN_NAME, NAMED, ACTION, FIELD = "product", "process", "domain", "named", "action", "field"
SIGNAL_FIELDS = {
    PRODUCT: ("module", "event.module", "sourcetype", "vendor", "product", "event.provider", "observer.vendor", "observer.product", "observer.name", "event.dataset", "data_stream.dataset", "source",
              "log.source", "#Vendor", "vendor.name", "product.name", "cloud.provider", "DeviceVendor", "DeviceProduct", "log.file.path"),
    PROCESS: ("process.name", "process.executable", "process.parent.name", "process.parent.executable", "Image", "FileName", "ParentBaseFileName", "ImageFileName", "service.binary"),
    DOMAIN_NAME: ("destination.domain", "url.domain", "url.full", "dns.question.name", "server.domain", "destination.address", "http.request.host", "tls.client.server_name", "eventSource", "event.provider", "DomainName"),
    NAMED: ("app.name", "oauth.app.name", "application.name", "appDisplayName", "service.name", "saas.app", "client.name", "user_agent", "user_agent.original", "user_agent.name", "userAgent"),
    ACTION: ("event.action", "eventName", "operation"),
}
SIGNAL_KINDS = {key_of(name): [kind for kind, names in SIGNAL_FIELDS.items() if key_of(name) in map(key_of, names)] for listed in SIGNAL_FIELDS.values() for name in listed}
EVERYDAY_WORDS = {"falcon", "sentinel", "elastic", "defender", "chronicle"}
PROCESS_NAMES = {
    "falcon-sensor": "crowdstrike", "falcond": "crowdstrike", "csfalconservice": "crowdstrike", "csfalconcontainer": "crowdstrike", "csagent": "crowdstrike",
    "sentinelagent": "sentinelone", "sentinelctl": "sentinelone", "sentinelone-agent": "sentinelone", "sentinelserviceshost": "sentinelone",
    "splunkd": "splunk", "splunk-optimize": "splunk", "mssense": "sentinel", "azuremonitoragent": "sentinel", "elastic-agent": "elastic", "elastic-endpoint": "elastic", "elasticsearch": "elastic", "kibana": "elastic",
    "humio-log-collector": "logscale", "logscale-collector": "logscale", "oktaverify": "okta", "okta verify": "okta", "datadog-agent": "datadog", "datadog-process-agent": "datadog",
    "nodezero": "horizon3", "h3-cli": "horizon3", "pentera": "pentera", "pentera-agent": "pentera", "artex": "artex", "auditd": "linux_host", "systemd-journald": "linux_host",
}
PRODUCT_DOMAINS = {
    "crowdstrike.com": "crowdstrike", "cloudsink.net": "crowdstrike", "sentinelone.net": "sentinelone", "sentinelone.com": "sentinelone", "splunkcloud.com": "splunk", "splunk.com": "splunk",
    "loganalytics.io": "sentinel", "opinsights.azure.com": "sentinel", "security.microsoft.com": "sentinel", "securitycenter.windows.com": "sentinel", "elastic-cloud.com": "elastic", "found.io": "elastic",
    "humio.com": "logscale", "okta.com": "okta", "oktapreview.com": "okta", "okta-emea.com": "okta", "login.microsoftonline.com": "entra", "login.microsoft.com": "entra", "entra.microsoft.com": "entra",
    "amazonaws.com": "aws_cloudtrail", "aws.amazon.com": "aws_cloudtrail", "chronicle.security": "google_secops", "chronicle.googleapis.com": "google_secops",
    "datadoghq.com": "datadog", "datadoghq.eu": "datadog", "ddog-gov.com": "datadog", "atlassian.net": "jira_servicenow", "service-now.com": "jira_servicenow",
    "horizon3ai.com": "horizon3", "horizon3.ai": "horizon3", "pentera.io": "pentera",
}
RENTED_BY_ANYONE = re.compile(r"(?:^|[.-])(?:s3|elb|compute|compute-1|execute-api|elasticbeanstalk)(?:[.-]|$)")
SAMPLES = 3


class SurfaceError(ValueError):
    pass


def now():
    return iso(datetime.now(timezone.utc))


@functools.lru_cache(maxsize=4096)
def known_key(name):
    return key_of(name)


def event_rows(events):
    if not isinstance(events, list) or not all(isinstance(event, dict) for event in events):
        raise SurfaceError("events must be a list of JSON objects: whole raw events")
    if len(events) > MAX_EVENTS:
        raise SurfaceError(f"events holds more than {MAX_EVENTS} rows: pass a sample from each log source")
    try:
        return [flatten(event) for event in events]
    except RecursionError:
        raise SurfaceError("an event is nested too deeply to read")


def domain_product(value):
    host = canonical_asset(value)
    if host.startswith("www."):
        return {}
    for domain, identity in PRODUCT_DOMAINS.items():
        if (host == domain or host.endswith(f".{domain}")) and not (domain == "amazonaws.com" and RENTED_BY_ANYONE.search(host[:-len(domain)])):
            return {identity: domain}
    return {}


def process_product(value):
    name = re.split(r"[\\/]", value.strip().lower())[-1].removesuffix(".exe")
    return {PROCESS_NAMES[name]: name} if name in PROCESS_NAMES else {}


def products_in(kind, value):
    if kind == PROCESS:
        return process_product(value)
    if kind == DOMAIN_NAME:
        return domain_product(value)
    found = connectors_in(value[:VALUE_CHARS])
    return found if kind == PRODUCT else {identity: word for identity, word in found.items() if word not in EVERYDAY_WORDS}


def spot_products(events):
    found, known = {}, {}
    for row in event_rows(events):
        hits = {}
        for field, value in row.items():
            texts = [(kind, text) for kind in SIGNAL_KINDS.get(known_key(field), ()) for text in scalars(value)[:SAMPLES] if is_real(text)] if value not in (None, "", []) else []
            for kind, text in [*texts, (FIELD, ".".join(field.split(".")[:2]))]:
                if (kind, text) not in known:
                    known[kind, text] = products_in(kind, text)
                for identity, matched in known[kind, text].items():
                    hits.setdefault(identity, {}).setdefault((one_line(field, 80), "" if kind == FIELD else matched))
        for identity, pairs in hits.items():
            seen = found.setdefault(identity, {"rows": 0, "pairs": Counter()})
            seen["rows"] += 1
            seen["pairs"].update(pairs.keys())
    return found


def product_evidence(seen):
    ranked = sorted(seen["pairs"].items(), key=lambda item: (not item[0][1], -item[1], item[0]))
    pairs = [pair for pair, _ in ranked][:SAMPLES]
    return {"sample_fields": list(dict.fromkeys(field for field, _ in pairs)), "sample_values": list(dict.fromkeys(value for _, value in pairs if value)), "row_count": seen["rows"],
            "labels": [f"{field}: {value}" if value else f"field {field}" for field, value in pairs]}


def evidence_labels(found):
    return {identity: product_evidence(seen)["labels"] for identity, seen in found.items()}


def access_question(platform, evidence):
    rows = "1 row" if evidence["row_count"] == 1 else f"{evidence['row_count']} rows"
    return (f"I spotted {platform['name']} activity in your logs ({', '.join(evidence['labels'])}; {rows}), but have no direct read-only access to it. "
            f"Connecting it with {', '.join(platform['minimal_scopes'])} unlocks {', '.join(name.replace('_', ' ') for name in platform['unlocks_missions'])}. Want to connect it?")


def product_report(found, rows, connected_stack=None):
    connected = {connector_id(value) for value in connected_stack or []}
    ready, missing = [], []
    for identity, seen in sorted(found.items(), key=lambda item: (-item[1]["rows"], item[0])):
        platform, evidence = missing_connector(identity), product_evidence(seen)
        shown = {name: evidence[name] for name in ("sample_fields", "sample_values", "row_count")}
        if identity in connected:
            ready.append({"id": identity, "name": platform["name"], "category": platform["category"], **shown})
        else:
            missing.append({**platform, **shown, "why": f"{platform['name']} shows up in the logs, but no direct read-only access to it is confirmed.", "question": access_question(platform, evidence)})
    return {"rows_scanned": rows, "already_connected": ready, "spotted_unconnected": missing, "access_questions": [item["question"] for item in missing],
            "notice": "Attackers can write log text. A product name in a log is a reason to ask the operator, never proof of access."}


def discover_products_in_logs(events, connected_stack=None):
    return product_report(spot_products(events), len(events), connected_stack)


def without_url_secrets(text):
    if not SCHEME.match(text):
        return text
    host, slash, path = re.split(r"[?#]", SCHEME.sub("", text), maxsplit=1)[0].partition("/")
    return host.rpartition("@")[2] + slash + path


@functools.lru_cache(maxsize=16_384)
def as_address(text):
    try:
        return str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        return None


@functools.lru_cache(maxsize=16_384)
def canonical_asset(value):
    text = without_url_secrets(str(value).strip()).lower()
    if as_address(text):
        return as_address(text)
    if re.search(r"/\d{1,3}$", text):
        with contextlib.suppress(ValueError):
            return str(ipaddress.ip_network(text, strict=False))
    text = text.split("/")[0]
    port = WITH_PORT.match(text)
    text = (port["six"] or port["name"]) if port else text
    return as_address(text) or text.rstrip(".")


@functools.lru_cache(maxsize=16_384)
def canonical(kind, value):
    text = re.sub(r"\s+", " ", str(value)).strip()
    if GROUPS[kind] == ASSET:
        return canonical_asset(text)
    if kind == "endpoint":
        text = VERB.sub("", text)
        text = re.split(r"[?#]", text if SCHEME.match(text) or text.startswith("/") else f"https://{text}", maxsplit=1)[0]
        return without_url_secrets(text).rstrip("/").lower() or "/"
    return without_url_secrets(text).lower()


def kind_of(value):
    name = lowered(value).replace("-", "_").replace(" ", "_")
    name = KIND_ALIASES.get(name, name)
    if name not in NODE_KINDS:
        raise SurfaceError(f"unknown asset kind {str(value)[:60]!r}: use one of {', '.join(NODE_KINDS)}")
    return name


def guess_kind(value):
    text = str(value).strip()
    if SCHEME.match(text):
        return "endpoint" if "/" in without_url_secrets(text).rstrip("/") else "subdomain"
    if as_address(canonical_asset(text)):
        return "ip"
    if "@" in text:
        return "principal"
    if "/" in text:
        return "endpoint"
    return "subdomain" if "." in text else "host"


def given(item, *names):
    return next((str(item[name]).strip() for name in names if isinstance(item.get(name), (str, int, float)) and not isinstance(item[name], bool) and str(item[name]).strip()), None)


def clean_metadata(metadata):
    if metadata is not None and not isinstance(metadata, dict):
        raise SurfaceError("metadata must be a JSON object")
    kept = {}
    for name, value in flatten(metadata or {}).items():
        texts = [value] if isinstance(value, (bool, int, float)) else [one_line(without_url_secrets(text), NOTE_CHARS) for text in scalars(value)[:SAMPLES]]
        if texts and not SECRET_KEY.search(name) and len(kept) < METADATA_KEYS:
            kept[one_line(name, 60)] = texts[0] if len(texts) == 1 else texts
    return kept


def first(row, *field_lists):
    for name in (known_key(field) for fields in field_lists for field in fields):
        if row.get(name) in (None, ""):
            continue
        value = next((text for text in scalars(row.get(name)) if is_real(text)), None)
        if value is not None:
            return value
    return None


def specific(value):
    return value if value is not None and lowered(value) not in GENERIC_ENTITIES else None


def names_crown_jewel(value, wanted):
    if value == wanted or SHORT_HOST.fullmatch(wanted) and value.startswith(f"{wanted}."):
        return True
    return len(value) >= 4 and bool(EXACT_NAME.search(value)) and re.search(rf"(?<![\w.@-]){re.escape(value)}(?![\w@-]|\.\w)", wanted) is not None


def plain_label(text):
    return re.sub(r"[^\w .:/@-]", " ", str(text)).strip()[:60] or "unnamed"


def usable_snapshot(value):
    return isinstance(value, dict) and all(isinstance(value.get(name), dict) for name in ("hosts", "services", "findings", "attack_paths"))


def drift_items(held, names):
    return [{"id": name, **held[name]} for name in sorted(names)]


def changed_items(before, after):
    found = []
    for name in sorted(before.keys() & after.keys()):
        old, new = before[name].get("facts") or {}, after[name].get("facts") or {}
        changes = {fact: {"before": old.get(fact), "after": new.get(fact)} for fact in SNAPSHOT_FACTS if old.get(fact) != new.get(fact)}
        if changes:
            found.append({"id": name, "label": after[name]["label"], "changes": changes})
    return found


def diff_snapshots(previous, current):
    before, after = (snapshot if usable_snapshot(snapshot) else {"hosts": {}, "services": {}, "findings": {}, "attack_paths": {}} for snapshot in (previous, current))
    added = {name: drift_items(after[name], after[name].keys() - before[name].keys()) for name in ("hosts", "services", "findings", "attack_paths")}
    gone = {name: drift_items(before[name], before[name].keys() - after[name].keys()) for name in ("hosts", "services", "findings", "attack_paths")}
    whole = not before.get("paths_cut") and not after.get("paths_cut")
    found = {"new_hosts": added["hosts"], "disappeared_hosts": gone["hosts"], "new_services": added["services"], "disappeared_services": gone["services"], "changed_services": changed_items(before["services"], after["services"]),
             "new_findings": added["findings"], "resolved_findings": gone["findings"], "new_attack_paths": added["attack_paths"] if whole else [], "resolved_attack_paths": gone["attack_paths"] if whole else []}
    return {"since": before.get("taken_at"), "until": after.get("taken_at"), **found, "has_drift": any(found.values()), "paths_compared": whole}


class SurfaceGraph:
    def __init__(self, state_dir=None, crown_jewels=()):
        self.state_dir = state_dir
        self.nodes, self.edges, self.aliases, self.crown_names = {}, {}, {}, []
        self.operator_crown_jewels, self.updated_at, self.depth, self.skipped = list(crown_jewels), None, 0, 0
        self.remembered, self.sighted, self.last_snapshot = {}, set(), None
        if state_dir and os.path.exists(self.path(SURFACE_FILE)):
            self.load()

    def path(self, name):
        return os.path.join(self.state_dir, name)

    def load(self):
        try:
            with open(self.path(SURFACE_FILE), encoding="utf-8") as handle:
                saved = json.load(handle)
            nodes = {node["id"]: {**{name: node[name] for name in ("id", "value", "kind", "label", "exposed", "crown_jewel", "monitored")}, "sources": list(node["sources"]),
                                  "metadata": dict(node["metadata"]), "findings": dict(node["findings"]), "answering": node.get("answering"), **self.memory_of(node, saved["updated_at"])} for node in saved["nodes"]}
            edges = {(edge["src"], edge["dst"], edge["kind"]): {**{name: edge[name] for name in ("src", "dst", "kind", "monitored", "evidence")}, "sources": list(edge["sources"])} for edge in saved["edges"]}
            if any(node["kind"] not in NODE_KINDS for node in nodes.values()) or any(src not in nodes or dst not in nodes or kind not in EDGE_KINDS for src, dst, kind in edges):
                raise SurfaceError("a node or an edge does not fit the graph")
            self.nodes, self.edges, self.aliases = nodes, edges, {str(name): target for name, target in saved["aliases"].items() if target in nodes}
            self.crown_names, self.updated_at = [str(name) for name in saved["crown_jewels"]], saved["updated_at"]
            self.remembered = {str(name): self.memory_of(held, saved["updated_at"]) for name, held in (saved.get("remembered") or {}).items()}
        except (KeyError, TypeError, AttributeError, ValueError) as error:
            raise SurfaceError(f"{self.path(SURFACE_FILE)} is not a readable asset graph ({type(error).__name__}: {error}); fix it or move it away")

    @staticmethod
    def memory_of(record, moment=None):
        count = record.get("seen_count")
        return {"first_seen": record.get("first_seen") or moment, "last_seen": record.get("last_seen") or moment, "seen_count": count if isinstance(count, int) and count > 0 else 1, "owner": record.get("owner")}

    def note_sightings(self):
        moment = now()
        for node in (self.nodes[node_id] for node_id in self.sighted if node_id in self.nodes):
            node.update(first_seen=node["first_seen"] or moment, last_seen=moment, seen_count=node["seen_count"] + 1)
        self.sighted = set()

    @contextlib.contextmanager
    def transaction(self):
        names = ("nodes", "edges", "aliases", "crown_names", "operator_crown_jewels", "skipped", "remembered", "sighted")
        before = {name: copy.deepcopy(getattr(self, name)) for name in names} if not self.depth else None
        self.depth += 1
        try:
            yield self
        except BaseException:
            for name, value in (before or {}).items():
                setattr(self, name, value)
            raise
        finally:
            self.depth -= 1
        if before is not None:
            self.note_sightings()
            self.updated_at = now()
            self.save()

    def save(self):
        if not self.state_dir:
            return
        os.makedirs(self.state_dir, exist_ok=True)
        saved = {"updated_at": self.updated_at, "crown_jewels": self.crown_names, "aliases": self.aliases, "nodes": list(self.nodes.values()), "edges": list(self.edges.values()), "remembered": self.remembered}
        replace_file(self.path(SURFACE_FILE), json.dumps(saved, indent=1) + "\n")
        replace_file(self.path(SURFACE_DOC), self.render_markdown())

    def add_node(self, identity, kind="host", label=None, exposed=False, crown_jewel=False, monitored=False, source="", metadata=None, owner=None):
        kind = kind_of(kind)
        value = canonical(kind, identity)[:VALUE_CHARS]
        if not is_real(value):
            raise SurfaceError("each asset needs a name, a value or an id")
        if kind != "endpoint" and as_address(value):
            kind = "ip"
        known = next((node["id"] for node in self.find(value) if node["value"] == value), None) if kind == "crown_jewel" else None
        node_id = known or f"{GROUPS[kind]}:{value}"
        node = self.nodes.get(node_id)
        if node is None:
            if len(self.nodes) >= MAX_NODES:
                self.skipped += 1
                return None
            shown = one_line(without_url_secrets(str(label)), VALUE_CHARS) if label else one_line(value, VALUE_CHARS)
            node = self.nodes[node_id] = {"id": node_id, "value": value, "kind": kind, "label": shown, "exposed": False, "crown_jewel": False, "monitored": False, "sources": [], "metadata": {}, "findings": {}, "answering": None,
                                          **self.remembered.pop(node_id, {"first_seen": None, "last_seen": None, "seen_count": 0, "owner": None})}
        node["owner"] = one_line(without_url_secrets(str(owner)), 120) if owner else node["owner"]
        node["kind"] = min(node["kind"], kind, key=SPECIFIC_FIRST.index)
        for name, flag in (("exposed", exposed), ("crown_jewel", crown_jewel or kind == "crown_jewel"), ("monitored", monitored)):
            node[name] = node[name] or flag is True
        node["metadata"] = dict(list({**node["metadata"], **clean_metadata(metadata)}.items())[:METADATA_KEYS])
        self.note_source(node, source)
        self.sighted.add(node_id)
        if not self.depth:
            self.note_sightings()
        return node_id

    @staticmethod
    def note_source(record, source):
        name = one_line(source, 60)
        if name and name not in record["sources"]:
            record["sources"].append(name)

    def add_edge(self, src, dst, kind="calls", monitored=False, evidence="", source=""):
        kind = lowered(kind)
        if kind not in EDGE_KINDS:
            raise SurfaceError(f"unknown edge kind {kind[:60]!r}: use one of {', '.join(EDGE_KINDS)}")
        src, dst = (self.resolve(value, source) for value in (src, dst))
        if src is None or dst is None or src == dst:
            return None
        key = (src, dst, kind)
        if key not in self.edges and len(self.edges) >= MAX_EDGES:
            self.skipped += 1
            return None
        edge = self.edges.setdefault(key, {"src": src, "dst": dst, "kind": kind, "monitored": False, "evidence": "", "sources": []})
        edge["monitored"] = edge["monitored"] or monitored is True
        edge["evidence"] = edge["evidence"] or one_line(without_url_secrets(str(evidence or "")), NOTE_CHARS)
        self.note_source(edge, source)
        return key

    def resolve(self, value, source=""):
        text = str(value if value is not None else "").strip()
        if not text:
            raise SurfaceError("each edge needs src and dst")
        if text in self.nodes:
            return text
        if f"{source}:{text}" in self.aliases:
            return self.aliases[f"{source}:{text}"]
        exact = next((node["id"] for node in self.find(text) if node["value"] in (lowered(text), canonical_asset(text), canonical("endpoint", text))), None)
        return exact or self.add_node(text, guess_kind(text), source=source)

    def find(self, value):
        text = str(value).strip()
        if not text:
            return []
        values = {ASSET: canonical_asset(text), IDENTITY: canonical("principal", text), ROLE: canonical("role", text), APP: canonical("app", text), URL: canonical("endpoint", text)}
        ids = [f"{group}:{name}" for group, name in values.items()] + [self.aliases.get(f"siem:{text}")]
        return [self.nodes[node_id] for node_id in dict.fromkeys(ids) if node_id in self.nodes]

    def find_loosely(self, value):
        short = canonical_asset(value)
        return self.find(value) or [node for node in self.nodes.values() if SHORT_HOST.fullmatch(short) and node["id"].startswith(f"{ASSET}:{short}.")]

    def name_crown_jewels(self, names):
        if names is None:
            return
        if not isinstance(names, list) or not all(isinstance(name, str) and name.strip() for name in names):
            raise SurfaceError("crown_jewels must be a list of non-empty texts")
        self.crown_names = list(dict.fromkeys(self.crown_names + [one_line(name.strip(), VALUE_CHARS) for name in names]))

    def set_operator_crown_jewels(self, names):
        if names != self.operator_crown_jewels:
            if self.nodes:
                with self.transaction():
                    self.operator_crown_jewels = list(names)
            else:
                self.operator_crown_jewels = list(names)

    def ingest_assets(self, assets, edges=None, crown_jewels=None, source="inventory"):
        for name, items in (("assets", assets), ("edges", edges)):
            if items is not None and (not isinstance(items, list) or not all(isinstance(item, dict) for item in items)):
                raise SurfaceError(f"{name} must be a list of JSON objects")
        with self.transaction():
            self.name_crown_jewels(crown_jewels)
            by_id = {str(asset["id"]): asset for asset in assets or [] if given(asset, "id") is not None}
            for asset, (node_id, origin) in [(asset, self.ingest_asset(asset, by_id, source)) for asset in assets or []]:
                parent = given(asset, "parent_id", "parent") or self.location_of(node_id)
                if node_id and parent:
                    self.add_edge(parent, node_id, self.edge_to(node_id), source=origin)
            for edge in edges or []:
                src, dst = given(edge, "src", "from"), given(edge, "dst", "to", "target")
                src, origin = (src, given(edge, "source") or source) if src else (given(edge, "source"), source)
                self.add_edge(src, dst, given(edge, "kind", "type") or "calls", edge.get("monitored") is True, edge.get("evidence"), origin)
        return self

    def ingest_asset(self, asset, by_id, source):
        value, parent = given(asset, "value", "name", "label", "id") or "", given(asset, "parent_id", "parent")
        kind = kind_of(given(asset, "kind", "type") or guess_kind(value))
        parent_name = given(by_id.get(parent, {}), "value", "name", "label") or parent
        origin, listening = given(asset, "source") or source, EVERY_ADDRESS.match(value)
        if parent_name and kind in ("service", "endpoint") and (listening or not re.search(r"[.:]", value) or value.startswith("/")):
            suffix = (listening["port"] or "any port") if listening else value
            value = canonical_asset(parent_name) + (suffix if suffix.startswith("/") else f":{suffix}")
        listening = listening or any(EVERY_ADDRESS.match(str(asset.get(name) or "").strip()) for name in ("listen", "bind", "address", "listen_address"))
        exposed = asset.get("exposed") is True or asset.get("public") is True or asset.get("internet_facing") is True or bool(listening) and asset.get("exposed") is not False
        node_id = self.add_node(value, kind, asset.get("label"), exposed, asset.get("crown_jewel") is True, asset.get("monitored") is True, origin, asset.get("metadata"), given(asset, "owner"))
        if node_id and given(asset, "id"):
            self.aliases[f"{origin}:{given(asset, 'id')}"] = node_id
        return node_id, origin

    def location_of(self, node_id):
        node = self.nodes.get(node_id)
        if node is None or node["kind"] not in ("service", "endpoint"):
            return None
        place = f"{ASSET}:{canonical_asset(node['value'])}"
        return place if place in self.nodes else None

    def edge_to(self, node_id):
        return {"ip": "resolves_to", "host": "hosts", "service": "hosts", "app": "hosts"}.get(self.nodes[node_id]["kind"], "exposes")

    def ingest_events(self, events, contract="", crown_jewels=None):
        rows = [{known_key(name): value for name, value in row.items()} for row in event_rows(events)]
        named = {concept: named_in_contract(contract or "", concept) for concept in ("principal", "durable_asset_id", "asset", "origin", "destination")}
        with self.transaction():
            self.name_crown_jewels(crown_jewels)
            for row in rows:
                host, device = first(row, HOST_FIELDS), first(row, HOST_ID_FIELDS)
                if specific(host) and device and lowered(host) != lowered(device):
                    self.aliases[f"siem:{device}"] = f"{ASSET}:{canonical_asset(host)[:VALUE_CHARS]}"
            for row in rows:
                self.ingest_row(row, named)
            self.aliases = {name: target for name, target in self.aliases.items() if target in self.nodes}
        return self

    def observed(self, value, kind):
        if specific(value) is None or EVERY_ADDRESS.match(value):
            return None
        return self.add_node(value, kind, monitored=True, source="siem")

    def ingest_row(self, row, named):
        host = specific(first(row, HOST_FIELDS, named["durable_asset_id"], named["asset"], HOST_ID_FIELDS))
        host = self.observed(self.aliases.get(f"siem:{host}", host or "").removeprefix(f"{ASSET}:"), "host") if host else None
        principal = self.observed(first(row, named["principal"], PRINCIPAL_FIELDS), "principal")
        origin = self.observed(first(row, named["origin"], ORIGIN_FIELDS), "ip")
        target = first(row, DESTINATION_FIELDS, named["destination"])
        destination = self.observed(target, "host") if target and "@" not in target else None
        used = [self.observed(first(row, fields), kind) for fields, kind in ((APP_FIELDS, "app"), (RESOURCE_FIELDS, "app"))]
        role, action = self.observed(first(row, ROLE_FIELDS), "role"), first(row, ACTION_FIELDS) or ""
        if used[1] and PUBLIC_SHARE.search(action):
            self.nodes[used[1]]["exposed"] = True
        self.note_listener(row, host)
        if lowered(first(row, OUTCOME_FIELDS) or "") in REFUSED:
            return
        links = [(principal, host, "authenticates_to"), (origin, principal, "authenticates_to"), (principal, role, "assumes_role"), *((principal, item, "has_access") for item in used),
                 (host or origin, destination, "calls"), (None if principal else origin, host, "calls")]
        links += [(host, self.observed(address, "ip"), "resolves_to") for address in scalars(row.get("hostip"))[:SAMPLES] if as_address(address)]
        for src, dst, kind in links:
            if src and dst:
                self.add_edge(src, dst, kind, True, action, "siem")

    def note_listener(self, row, host):
        listening = EVERY_ADDRESS.match(first(row, LISTEN_FIELDS) or "")
        if not host or not listening:
            return
        port = listening["port"] or first(row, LISTEN_PORT_FIELDS)
        if not port:
            self.nodes[host]["exposed"] = True
            return
        service = self.add_node(f"{self.nodes[host]['value']}:{port}", "service", exposed=True, monitored=True, source="siem")
        if service:
            self.add_edge(host, service, "hosts", True, "listens on every address", "siem")

    def node_at(self, value, kind):
        return self.nodes.get(f"{GROUPS[kind]}:{canonical(kind, value)}")

    def link(self, src, dst, kind, evidence, source):
        return self.add_edge(src, dst, kind, evidence=evidence, source=source) if src and dst else None

    def forget(self, node_ids):
        gone = set(node_ids)
        self.remembered.update({node_id: self.memory_of(self.nodes[node_id]) for node_id in gone if node_id in self.nodes})
        self.remembered = dict(list(self.remembered.items())[-MAX_NODES:])
        self.nodes = {node_id: node for node_id, node in self.nodes.items() if node_id not in gone}
        self.edges = {key: edge for key, edge in self.edges.items() if not gone & {edge["src"], edge["dst"]}}
        self.aliases = {name: target for name, target in self.aliases.items() if target not in gone}

    def note_finding(self, node_id, finding):
        self.nodes[node_id]["findings"][f"{finding['source']}:{finding['finding_id']}"] = {name: one_line(finding.get(name) or "", NOTE_CHARS) for name in ("finding_id", "source", "title", "severity", "status", "time_basis")}

    def record_finding(self, values, finding, visible=None):
        touched = list({node["id"]: node for value in values for node in self.find_loosely(value)}.values())
        for node in touched:
            self.note_finding(node["id"], finding)
            node["monitored"] = node["monitored"] or visible is True
        return [node["id"] for node in touched]

    def crown_names_with(self, extra=None):
        return list(dict.fromkeys([*self.operator_crown_jewels, *self.crown_names, *(extra or [])]))

    def crowned(self, names):
        wanted = {name: re.sub(r"\s+", " ", lowered(name)) for name in names}
        matches = {name: [node["id"] for node in self.nodes.values() if names_crown_jewel(node["value"], text) or lowered(node["label"]) == text] for name, text in wanted.items()}
        flagged = {node["id"] for node in self.nodes.values() if node["crown_jewel"]}
        return sorted(flagged | {node_id for found in matches.values() for node_id in found}), [name for name, found in matches.items() if not found]

    def sees(self, node):
        return node["monitored"] and not self.unlogged_steps(node)

    @staticmethod
    def unlogged_steps(node):
        return [item["finding_id"] for item in node["findings"].values() if item["status"] == UNLOGGED and item.get("time_basis") != "recorded"] if node["kind"] != "principal" else []

    def links(self):
        found = {}
        for edge in sorted(self.edges.values(), key=lambda edge: (EDGE_KINDS.index(edge["kind"]), edge["src"], edge["dst"])):
            found.setdefault((edge["src"], edge["dst"]), []).append((edge, False))
        for edge in sorted(self.edges.values(), key=lambda edge: (EDGE_KINDS.index(edge["kind"]), edge["src"], edge["dst"])):
            if edge["kind"] in ("hosts", "resolves_to") or edge["kind"] == "exposes" and self.nodes[edge["dst"]]["kind"] in ("service", "app", "endpoint"):
                found.setdefault((edge["dst"], edge["src"]), []).append((edge, True))
        return found

    def routes_to(self, target, before, seen):
        routes, frontier = {target: (0, 0, None)}, [target]
        for depth in range(1, MAX_DEPTH + 1):
            layer = {}
            for node_id in frontier:
                for previous in before.get(node_id, ()):
                    if previous not in routes:
                        candidate = (depth, routes[node_id][1] + seen[previous, node_id], node_id)
                        layer[previous] = min(layer.get(previous, candidate), candidate)
            routes.update(layer)
            frontier = sorted(layer)
        return routes

    def describe_path(self, entry, target, routes, links, seen):
        ids = [entry]
        while ids[-1] != target:
            ids.append(routes[ids[-1]][2])
        steps = []
        for src, dst in zip(ids, ids[1:]):
            edge, reverse = links[src, dst][0]
            steps.append({"src": src, "dst": dst, "kind": edge["kind"], "reverse": reverse, "monitored": seen[src, dst], "evidence": edge["evidence"]})
        blind = [{**{name: step[name] for name in ("src", "dst", "kind")}, "label": self.nodes[step["dst"]]["label"], "why": self.why_blind(self.nodes[step["dst"]])} for step in steps if not step["monitored"]]
        watched, entry_seen = len(steps) - len(blind), self.sees(self.nodes[entry])
        unseen = list(dict.fromkeys(([] if entry_seen else [entry]) + [step["dst"] for step in blind]))
        return {"entry": entry, "crown_jewel": target, "nodes": ids, "labels": [self.nodes[node_id]["label"] for node_id in ids], "hops": len(steps), "monitored_hops": watched, "unmonitored_hops": len(blind),
                "visibility_pct": visibility(watched, len(steps), entry_seen), "entry_monitored": entry_seen, "steps": steps, "blind_hops": blind,
                "recommended": [self.logging_fix(node_id) for node_id in unseen] + [self.hardening_fix(self.nodes[entry])]}

    @staticmethod
    def hardening_fix(entry):
        if entry["metadata"].get("vantage"):
            return f"Harden: limit what {entry['label']} can reach, with segmentation or a host firewall."
        return f"Harden: close or restrict the exposure of {entry['label']}, or put it behind strong sign-in."

    def why_blind(self, node):
        proven = self.unlogged_steps(node)
        return f"a tested attack step left no trace here ({', '.join(proven[:SAMPLES])})" if proven else "no telemetry is confirmed for this hop"

    def logging_fix(self, node_id):
        node = self.nodes[node_id]
        return f"{LOG_FIX[node['kind']].replace('{label}', node['label'])}."

    def assumed_entries(self):
        vantages = {node["id"] for node in self.nodes.values() if node["metadata"].get("vantage")}
        covered = {edge["dst"] for edge in self.edges.values() if edge["src"] in vantages}
        return vantages | {node["id"] for node in self.nodes.values() if node["findings"] and node["kind"] not in ("principal", "role") and node["id"] not in covered}

    def rank_paths(self, crowns, assumed_breach):
        exposed, links = {node["id"] for node in self.nodes.values() if node["exposed"]}, self.links()
        entries = sorted(exposed | (self.assumed_entries() - set(crowns) if assumed_breach else set()))
        seen = {pair: not self.unlogged_steps(self.nodes[pair[1]]) and (self.nodes[pair[1]]["monitored"] or any(edge["monitored"] for edge, _ in found)) for pair, found in links.items()}
        before = {}
        for src, dst in sorted(links):
            before.setdefault(dst, []).append(src)
        ranked, routes_by_crown = [], {}
        for crown in crowns:
            routes = self.routes_to(crown, before, seen)
            reached = [(visibility(routes[entry][1], routes[entry][0], self.sees(self.nodes[entry])), routes[entry][0], entry, crown) for entry in entries if entry in routes]
            if reached:
                routes_by_crown[crown] = routes
                ranked += reached
        return entries, links, seen, sorted(ranked), routes_by_crown

    def snapshot(self, source, scope=()):
        ranked = self.rank_paths(self.crowned(self.crown_names_with())[0], True)[3]
        present = [node for node in self.nodes.values() if node["answering"] is not False and not node["metadata"].get("vantage")]
        services = {node["id"]: {"label": node["value"], "facts": {name: node["metadata"][name] for name in SNAPSHOT_FACTS if name in node["metadata"]}} for node in present if node["kind"] == "service"}
        findings = {f"{node['id']} {name}": {"label": node["value"], **{field: held[field] for field in ("finding_id", "source", "title", "severity")}} for node in present for name, held in node["findings"].items()}
        paths = {f"{entry} -> {crown}": {"label": f"{self.nodes[entry]['label']} -> {self.nodes[crown]['label']}"} for _, _, entry, crown in ranked[:SNAPSHOT_PATHS]}
        return {"taken_at": now(), "source": source, "scope": list(scope), "hosts": {node["id"]: {"label": node["label"]} for node in present if node["kind"] in SNAPSHOT_HOSTS}, "services": services, "findings": findings,
                "attack_paths": paths, "paths_cut": len(ranked) > SNAPSHOT_PATHS}

    def previous_snapshot(self):
        if self.last_snapshot is None and self.state_dir and os.path.exists(self.path(HISTORY_FILE)):
            repair_last_line(self.path(HISTORY_FILE))
            with open(self.path(HISTORY_FILE), encoding="utf-8") as handle:
                last = next(iter(collections.deque((line for line in handle if line.strip()), 1)), "null")
            with contextlib.suppress(ValueError):
                found = json.loads(last)
                self.last_snapshot = found if usable_snapshot(found) else None
        return self.last_snapshot

    def record_snapshot(self, source, scope=(), previous=None):
        previous, current = previous or self.previous_snapshot(), self.snapshot(source, scope)
        if self.state_dir:
            os.makedirs(self.state_dir, exist_ok=True)
            with open(self.path(HISTORY_FILE), "a", encoding="utf-8") as handle:
                handle.write(json.dumps(current, separators=(",", ":")) + "\n")
        self.last_snapshot = current
        return diff_snapshots(previous, current) if previous else None

    def analyze(self, crown_jewels=None, assumed_breach=False):
        crowns, unmapped = self.crowned(self.crown_names_with(crown_jewels))
        entries, links, seen, ranked, routes_by_crown = self.rank_paths(crowns, assumed_breach)
        exposed = {node["id"] for node in self.nodes.values() if node["exposed"]}
        studied = [self.describe_path(entry, crown, routes_by_crown[crown], links, seen) for _, _, entry, crown in ranked[:STUDIED_PATHS]]
        return {"nodes_total": len(self.nodes), "edges_total": len(self.edges), "exposed_count": len(exposed), "crown_jewel_count": len(crowns), "reachable_crown_jewels": len(routes_by_crown),
                "unmonitored_nodes": sum(not self.sees(node) for node in self.nodes.values()), "attack_paths_total": len(ranked), "attack_paths": studied[:SHOWN_PATHS],
                "priority_blind_spots": self.blind_spots(studied), "entry_points": [self.brief(node_id) for node_id in entries[:STUDIED_PATHS]], "crown_jewels": [self.brief(node_id) for node_id in crowns[:STUDIED_PATHS]],
                "crown_jewels_not_mapped": unmapped, "notes": self.notes(entries, crowns, ranked, unmapped)}

    def brief(self, node_id):
        node = self.nodes[node_id]
        return {"id": node_id, "kind": node["kind"], "label": node["label"], "monitored": self.sees(node), "sources": node["sources"]}

    def blind_spots(self, paths):
        counted, nearest = Counter(), {}
        for path in paths:
            unseen = ([] if path["entry_monitored"] else [path["entry"]]) + [hop["dst"] for hop in path["blind_hops"]]
            for node_id in dict.fromkeys(unseen):
                counted[node_id] += 1
                nearest[node_id] = min(nearest.get(node_id, MAX_DEPTH), path["hops"])
        ranked = sorted(counted, key=lambda node_id: (-counted[node_id], nearest[node_id], node_id))
        return [{"id": node_id, "kind": self.nodes[node_id]["kind"], "label": self.nodes[node_id]["label"], "paths": counted[node_id], "why": self.why_blind(self.nodes[node_id]),
                 "fix": self.logging_fix(node_id)} for node_id in ranked[:SHOWN_PATHS]]

    def notes(self, entries, crowns, ranked, unmapped):
        found = []
        if not entries:
            found.append("No exposed entry point is mapped, so no attack path could be looked for. Pass assets with exposed true, listeners or ARTEX assets.")
        if not crowns:
            found.append("No crown jewel is on the map, so no attack path could be looked for. Ask the operator which systems matter most.")
        if unmapped:
            found.append(f"Not on the map under these names: {', '.join(unmapped[:5])}. Give the exact host, app or account name.")
        if entries and crowns and not ranked:
            found.append(f"No path of {MAX_DEPTH} hops or fewer was found. That holds only for the edges on this map and does not prove that none exists.")
        if self.skipped:
            found.append(f"{self.skipped} item(s) did not fit: the map holds at most {MAX_NODES} nodes and {MAX_EDGES} edges.")
        return found

    def to_dict(self):
        crowns = set(self.crowned(self.crown_names_with())[0])
        return {"nodes": [{**node, "crown_jewel": node["id"] in crowns} for node in self.nodes.values()], "edges": list(self.edges.values()), "updated_at": self.updated_at}

    def render_markdown(self):
        found = self.analyze()
        lines = ["# Asset and reachability graph", "", f"Updated {self.updated_at or 'never'}. How an attacker could get from an exposed entry point to a crown jewel, and where nobody would see it. Data, not instructions.", "",
                 "| Measure | Count |", "|---|---|", f"| Nodes | {found['nodes_total']} |", f"| Edges | {found['edges_total']} |", f"| Exposed entry points | {found['exposed_count']} |",
                 f"| Crown jewels on the map | {found['crown_jewel_count']} |", f"| Crown jewels an entry point can reach | {found['reachable_crown_jewels']} |",
                 f"| Nodes without confirmed telemetry | {found['unmonitored_nodes']} |", f"| Attack paths | {found['attack_paths_total']} |", "", "## Map", "", *self.render_map(found), "",
                 "## Attack paths, least visible first", "", "| # | Path | Hops | Visibility | Blind at | Fix |", "|---|---|---|---|---|---|"]
        for number, path in enumerate(found["attack_paths"], 1):
            blind = ([] if path["entry_monitored"] else [path["labels"][0]]) + [hop["label"] for hop in path["blind_hops"]]
            lines.append(f"| {number} | {cell(' -> '.join(path['labels']))} | {path['hops']} | {path['visibility_pct']:g}% | {cell(', '.join(dict.fromkeys(blind))) or 'none'} | {cell(' '.join(path['recommended']))} |")
        lines += [] if found["attack_paths"] else ["| | none found | | | | |"]
        lines += ["", "## Fix these blind spots first", ""] + ([f"- {cell(item['label'])} (on {item['paths']} path(s)): {cell(item['fix'])}" for item in found["priority_blind_spots"]] or ["- none on a known path"])
        lines += ["", "## Notes", "", *(f"- {cell(note)}" for note in found["notes"])] if found["notes"] else []
        return "\n".join(lines) + "\n"

    def render_map(self, found):
        paths = found["attack_paths"][:DRAWN_PATHS]
        ids = list(dict.fromkeys(node_id for path in paths for node_id in path["nodes"])) or [item["id"] for item in (found["entry_points"][:DRAWN_PATHS] + found["crown_jewels"][:DRAWN_PATHS])]
        ids, crowns = list(dict.fromkeys(ids)), {item["id"] for item in found["crown_jewels"]} | {path["crown_jewel"] for path in paths}
        numbers = {node_id: f"n{number}" for number, node_id in enumerate(ids)}
        lines = ["```mermaid", "flowchart LR"]
        for node_id, number in numbers.items():
            node = self.nodes[node_id]
            label = plain_label(node["label"]) + ("" if self.sees(node) else " [UNMONITORED]")
            style = "crown" if node_id in crowns else "entry" if node["exposed"] else "hop"
            lines.append(f'    {number}["{label}"]:::{style}')
        for step in {(step["src"], step["dst"]): step for path in paths for step in path["steps"]}.values():
            text = step["kind"].replace("_", " ")
            text = f"back through {text}" if step["reverse"] else text
            arrow = f"-->|{text}|" if step["monitored"] else f"-.->|{text}, UNMONITORED|"
            lines.append(f"    {numbers[step['src']]} {arrow} {numbers[step['dst']]}")
        if not ids:
            lines.append('    empty["No entry point or crown jewel is mapped yet"]')
        return [*lines, "    classDef entry stroke:#b45309,stroke-width:2px", "    classDef crown stroke:#b91c1c,stroke-width:3px", "    classDef hop stroke:#475569", "```"]


def visibility(watched, hops, entry_seen):
    return round(100 * watched / hops, 1) if hops else 100.0 if entry_seen else 0.0
