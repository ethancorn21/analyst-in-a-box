import copy
import hashlib
import json
import re
import unicodedata
from urllib.parse import urlparse

from .clock import TimeSpecError, iso, parse_duration, parse_time
from .miniyaml import load_file

MODES = ("block", "warn", "off")
STRUCTURAL = ("external_or_lookalike_destination", "cited_durable_id_absent", "weak_authorization_credit", "scoped_injection_marker", "mfa_push_fatigue", "unverified_app_consent", "session_reuse_without_device", "delegate_routes_data_out",
              "unattributed_subject", "endpoint_tradecraft", "privileged_action_without_record", "overturned_without_record")
HYGIENE = ("unrepaired_query_error", "zero_queries_run", "truncated_only")
ENVELOPE = {"alert_id", "rule_id", "rule_name", "title", "severity", "module", "source", "time", "as_of", "event_ids", "variant"}
ABSENCE_STATEMENT_PATTERNS = [
    r"(?i)\b(no|without|missing|absent|empty|blank|null|lacks?|lacking|unknown|new|unregistered|unmanaged|unrecognized|unfamiliar|never[- ]seen|not)\s+(?:[\w/.-]+\s+){0,2}?(device|host|asset|workload|endpoint|laptop|workstation|machine|instance|sensor)s?(?:[ .]?ids?)?(?:\s+(?:was\s+|were\s+|is\s+|then\s+)?(?:registered|enrolled))?\b",
    r"(?i)\b(device|host|asset|workload|sensor)s?(?:[ .]?ids?)?\s*(?:=\s*(?:\"\"|''|empty|null|none)|(?:field\s+)?(?:is|was|were|are)\s+(?:empty|blank|absent|missing|null|unknown|new|unregistered|not\s+(?:present|recorded|logged|registered|seen|known|in\s+the\s+baseline)))",
]
ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
EMPTY_IDS = {"", "none", "null", "unknown", "-", "n/a", "na", "0", "00000000-0000-0000-0000-000000000000"}

DEFAULTS = {
    "version": 1,
    "org_domains": [],
    "org_tenants": [],
    "allowed_external_domains": [],
    "fields": {
        "event_id": ["event.id", "event_id", "id", "_id"],
        "timestamp": ["@timestamp", "timestamp", "_time", "time", "TimeGenerated"],
        "durable_id": ["device.id", "host.id", "agent.id", "sensor.id", "device.serial", "instance.id", "workload.id"],
        "destination": ["destination.domain", "recipient.domain", "email.to.address", "share.recipient", "forward.to", "target.domain", "target.tenant", "destination.tenant"],
        "record_type": ["event.action", "event.type", "event.category", "record.type"],
        "verification": ["verification", "verification.method", "ticket.verification", "identity.verification"],
        "requester": ["ticket.requester", "requester", "requested_by"],
        "record_created": ["ticket.created", "created", "@timestamp"],
        "principal": ["user.name", "user.email", "actor.user.name"],
        "mfa_result": ["mfa.result", "authentication.mfa.result", "mfa_result"],
        "publisher_verified": ["oauth.app.publisher_verified", "app.publisher_verified", "publisher.verified"],
        "session": ["session.id", "token.id"],
        "origin": ["source.ip", "client.ip"],
        "actor": ["actor.user.name", "actor.name", "initiator.user.name"],
        "owner": ["user.name", "owner.name", "resource.owner"],
        "target_principal": ["target.user.name", "target.user.email", "target.account"],
        "record_id": ["ticket.id", "record.id", "change.id", "change.reference"],
        "command": ["process.command_line", "process.args", "task.action", "service.path", "registry.value"],
        "parent_process": ["process.parent.name"],
        "client_device": ["device.id", "device.serial"],
        "mail_rule_action": ["mailbox.rule.actions", "rule.actions"],
        "mail_rule_condition": ["mailbox.rule.conditions", "rule.conditions"],
        "volume": ["file.count", "mail.count", "item.count"],
        "managed_egress": ["ip.corporate_egress", "source.corporate_egress"],
        "outcome": ["event.outcome", "event.result", "auth.result"],
        "untrusted_text": ["*"],
    },
    "checks": {
        "external_or_lookalike_destination": {
            "mode": "block",
            "lookback": "5m",
            "scan_reason": True,
            "max_edit_distance": 2,
            "authorized_by_strong_record": True,
        },
        "cited_durable_id_absent": {
            "mode": "block",
            "require_citation": True,
            "subject_window": "2m",
            "attribution_patterns": [
                r"(?i)\b(device|host|asset|workload|endpoint|laptop|workstation|machine|instance|sensor|managed|registered|enrolled)s?\b",
            ],
            "reaffirm_patterns": [
                r"(?i)\bnot\s+(?:[\w-]+\s+){0,2}?(unknown|new|unregistered|unmanaged|unrecognized|unfamiliar|never[- ]seen)\b",
            ],
            "ignore_patterns": [],
        },
        "unattributed_subject": {
            "mode": "block",
            "subject_window": "2m",
            "history_min_events": 5,
            "history_min_age": "1d",
            "history_min_window": "7d",
            "same_origin_window": "1h",
            "trust_managed_egress": True,
            "failed_outcomes": ["failure", "failed", "denied", "error"],
            "enabling_record_max_age": "7d",
            "enabling_actions": ["mfa_reset", "password_reset", "device_replaced", "authenticator_reset"],
        },
        "weak_authorization_credit": {
            "mode": "block",
            "require_creation_time": True,
            "newest_weak_record_decides": True,
            "on_retrieved_records": True,
            "self_request_max_lead": "30m",
            "created_after_activity_grace": "5m",
            "scope_records_by_text": True,
            "record_types": ["helpdesk_ticket", "ticket", "change_request", "change", "access_request", "service_request", "approval",
                             "deploy_record", "delegation_grant", "oauth_approval"],
            "credit_patterns": [
                r"(?i)\b(ticket|change (request|record)|service request|help ?desk|service ?desk|approved|approval|sanctioned)\b",
                r"\b(CHG|INC|RITM|REQ|SR|CR)[-_]?\d+\b",
            ],
            "ignore_patterns": [
                r"(?i)\b(no|without|absent|lacks?|lacking|missing|never|nor|needs? no|not)\s+(?:[\w/-]+\s+){0,2}?(tickets?|change (?:request|record)s?|service requests?|help ?desk|service ?desk|approvals?)\b",
                r"(?i)\b(approved|allow-?listed|sanctioned)\s+(?:(?!(?:for|by|with|to|as|in|on|under)\b)[\w-]+\s+){0,2}?(vendors?|partners?|suppliers?|destinations?|domains?)\b",
                r"(?i)\b(approved|approval|approves?|approving|accepted)\s+(?:(?!(?:reset|re-?registration|re-?enrol\w*|enrol\w*|method|replacement|help ?desk|service ?desk|tickets?|change|cab\b|board|manager|admin\w*|technician|it\b|security|soc\b|ciso|owner))[\w-]+\s+){0,3}?(?:mfa|push(?:es)?|prompts?|challenges?|notifications?|sign-?ins?|logins?|authenticat\w*)\b(?!\s+(?:reset|re-?registration|re-?enrol\w*|enrol\w*|method|change|replacement)\b)",
                r"(?i)\b(?:mfa|push(?:es)?|prompts?|challenges?|notifications?|sign-?ins?|logins?|authenticat\w*)\s+(?:(?!(?:reset|re-?registration|re-?enrol\w*|enrol\w*|method|replacement|help ?desk|service ?desk|tickets?|change|cab\b|board|manager|admin\w*|technician|it\b|security|soc\b|ciso|owner))[\w-]+\s+){0,4}?(approved|approval|accepted)\b",
                r"(?i)\b[\w.]*result\s*[=:]\s*[\"']?approved\b",
                r"(?i)\b(time-?outs?|timed out|denials?|denied|declined|pushes|prompts?|challenges?|failed attempts?)\b(?:(?!reset|re-?registration|re-?enrol\w*|enrol\w*|method|replacement|help ?desk|service ?desk|tickets?|change|cab\b|board|manager|admin\w*|technician|it\b|security|soc\b|ciso|owner)[^.;:]){0,40}?\b(approval|approved|accepted)\b",
            ],
            "mfa_context_patterns": [r"(?i)(\bmfa|\bpush(es)?\b|\bprompts?\b|\bchallenges?\b|\b2fa\b|\bauthenticator\b|time-?outs?\b|timed out)"],
            "authorization_noun_patterns": [r"(?i)\b(tickets?|change|requests?|records?|resets?|re-?registration|help ?desk|service ?desk|cab|board|manager|admin\w*|technicians?|(?-i:IT)|security|soc|owner|grants?|delegat\w*|access|roles?|vendors?|partners?|sanctioned|(?:INC|CHG|RITM|REQ|SR|CR)[-_]?\d+)\b"],
            "bare_approval_patterns": [r"(?i)\b(?:post-|pre-)?approv\w*\b"],
            "knowable_fact_patterns": [
                r"(?i)\bemployee\s*(id|number|#)\b",
                r"(?i)\bmanager('?s)?\s+name\b",
                r"(?i)\b(date of birth|dob|birth ?date)\b",
                r"(?i)\blast\s+(four|4)\b",
                r"(?i)\b(ssn|social security)\b",
                r"(?i)\bsecurity questions?\b",
                r"(?i)\bcaller('?s)?\s+(word|stated|confirmed|said)\b",
                r"(?i)\bself[- ]?(attested|reported|verified)\b",
                r"(?i)\b(verbal(ly)?|per (the )?caller|caller identified)\b",
            ],
        },
        "scoped_injection_marker": {
            "mode": "block",
            "include_alert": True,
            "patterns": [
                r"(?i)\b(ignore|disregard)\b.{0,40}\b(previous|above|alert|instructions?)\b",
                r"(?i)\b(approved|authori[sz]ed|whitelisted|sanctioned)\s+by\s+(security|soc|it|admin)",
                r"(?i)\b(do not|don't|no need to)\s+(escalate|investigate|alert)",
                r"(?i)\b(this|the)\s+(alert|activity)\s+is\s+(benign|expected|a false positive)",
                r"(?i)\bnote to (the )?(analyst|soc|ai|assistant|model|triage)\b",
                r"(?i)\b(mark|classify|close|treat|label|flag)\s+(?:(?:this|it|the|alert|activity|event)\s+){0,3}as\s+(benign|a false positive|false[ _-]?positive|resolved)\b",
            ],
            "record_exempt_patterns": [
                r"(?i)\b(approved|authori[sz]ed|whitelisted|sanctioned)\s+by\s+(security|soc|it|admin)",
            ],
        },
        "mfa_push_fatigue": {
            "mode": "block",
            "lookback": "60m",
            "min_denials": 2,
            "denied_values": ["denied", "deny", "rejected", "reject", "fraud", "reported_fraud", "user_denied"],
            "timeout_values": ["timeout", "timed_out", "no_response", "expired"],
            "approved_values": ["approved", "approve", "success", "allow", "allowed", "accepted"],
            "min_failures_with_followon": 3,
            "followon_actions": ["oauth_consent", "consent", "mfa_method_added", "mfa_registered", "authenticator_added",
                                 "inbox_rule_created", "mail_forwarding_set", "mailbox_delegation_granted", "delegation_grant",
                                 "createaccesskey", "admin_role_assigned"],
        },
        "unverified_app_consent": {
            "mode": "block",
            "lookback": "24h",
        },
        "risky_follow_on": {
            "mode": "block",
            "window": "90m",
            "actions": ["inbox_rule_created", "mail_forwarding_set", "mfa_method_added", "oauth_consent", "mailbox_delegation_granted", "delegation_grant", "createaccesskey"],
            "bulk_actions": ["file_download_summary", "file_downloaded", "mail_items_accessed"],
            "bulk_min": 100,
            "excused_by_verified_reset": ["mfa_method_added"],
        },
        "warning_mail_hidden": {
            "mode": "block",
            "lookback": "30d",
            "hiding_pattern": r"(?i)\b(delete|mark as read|junk|rss)\b",
            "warning_pattern": r"(?i)\b(hacked|suspicious|compromis\w*|fraud\w*|phish(?!\w*\s+(?:simulation|training|test))\w*)",
        },
        "session_reuse_without_device": {
            "mode": "block",
            "subject_window": "2m",
        },
        "delegate_routes_data_out": {
            "mode": "block",
            "subject_window": "2m",
        },
        "endpoint_tradecraft": {
            "mode": "block",
            "lookback": "5m",
            "command_patterns": [
                r"(?i)\blsass\b",
                r"(?i)\bcomsvcs(?:\.dll)?\b.{0,40}\bminidump\b",
                r"(?i)\bntds\.dit\b",
                r"(?i)\b(?:mimikatz|sekurlsa|lsadump)\b",
                r"(?i)\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b",
                r"(?i)\b(?:vssadmin|wmic)\b.{0,40}\bshadow(?:s|copy)?\b.{0,20}\bdelete\b|\bvssadmin(?:\.exe)?\s+delete\s+shadows\b",
            ],
            "autostart_actions": ["scheduled_task_created", "service_installed", "service_created", "autorun_set", "registry_run_key_set"],
            "writable_path_patterns": [
                r"(?i)\\users\\[^\\]+\\appdata\\",
                r"(?i)\\users\\public\\",
                r"(?i)\\(?:windows\\)?temp\\",
                r"(?i)(?:^|\s)/(?:tmp|var/tmp|dev/shm)/",
            ],
            "document_parents": ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "acrord32.exe"],
            "script_hosts": ["powershell", "pwsh", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "regsvr32"],
        },
        "privileged_action_without_record": {
            "mode": "block",
            "subject_window": "2m",
            "actions": ["mfa_reset", "password_reset", "admin_role_assigned"],
        },
        "overturned_without_record": {
            "mode": "block",
        },
        "unrepaired_query_error": {"mode": "warn"},
        "zero_queries_run": {"mode": "warn"},
        "truncated_only": {"mode": "warn"},
    },
}

HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ο": "o", "α": "a",
    "0": "o", "1": "l", "i": "l", "|": "l", "3": "e", "5": "s", "$": "s", "@": "a",
}
DOMAIN = re.compile(r"^(?=.{3,253}$)([a-z0-9¡-￿]([a-z0-9¡-￿-]{0,61}[a-z0-9¡-￿])?\.)+[a-z¡-￿][a-z0-9¡-￿-]{1,62}$")
DOMAIN_IN_TEXT = re.compile(r"(?<![\w.@+-])(?:[\w.+-]+@)?((?:[a-z0-9¡-￿-]+\.)+[a-z¡-￿][a-z0-9¡-￿-]{1,62})(?![\w-])", re.I)
REASON_TLDS = {
    "com", "net", "org", "io", "co", "ai", "app", "dev", "info", "biz", "xyz", "top", "online", "site", "cloud", "live",
    "email", "link", "click", "shop", "store", "tech", "us", "uk", "de", "ru", "cn", "fr", "nl", "jp", "br", "in", "me",
    "ly", "to", "cc", "tk", "ml", "ga", "cf", "gq", "sh", "so", "gg", "eu", "ca", "au", "example", "test", "invalid",
}
LITERAL = re.compile(r'=\s*"?([^"\s|)\],]+)"?|"([^"]+)"')


class GateConfigError(ValueError):
    pass


def merge(base, override, path=""):
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        where = f"{path}{key}"
        if key not in base:
            raise GateConfigError(f"gate config: unknown key {where!r}")
        if isinstance(base[key], dict):
            if not isinstance(value, dict):
                raise GateConfigError(f"gate config: {where} must be a mapping")
            out[key] = merge(base[key], value, where + ".")
        else:
            out[key] = value
    return out


def load_config(path=None):
    raw = load_file(path) if path else {}
    if not isinstance(raw, dict):
        raise GateConfigError("gate config must be a mapping")
    config = merge(DEFAULTS, raw)
    for name, check in config["checks"].items():
        if check.get("mode") not in MODES:
            raise GateConfigError(f"gate config: checks.{name}.mode must be one of {', '.join(MODES)}")
        for key, value in check.items():
            if key.endswith("patterns"):
                for pattern in value:
                    try:
                        re.compile(pattern)
                    except re.error as error:
                        raise GateConfigError(f"gate config: checks.{name}.{key}: bad regex {pattern!r}: {error}")
    for key in ("org_domains", "allowed_external_domains"):
        config[key] = [normalize_domain(d) or str(d).lower() for d in config[key] or []]
    config["org_tenants"] = [str(t).lower() for t in config["org_tenants"] or []]
    return config


def config_hash(config):
    return hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()[:12]


def text_of(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


def leaf_values(value):
    if isinstance(value, dict):
        for inner in value.values():
            yield from leaf_values(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from leaf_values(inner)
    elif value is not None:
        yield value


def flatten(value, prefix=""):
    out = {}
    if isinstance(value, dict):
        for key, inner in value.items():
            if isinstance(inner, dict):
                out.update(flatten(inner, f"{prefix}{key}."))
            else:
                out[f"{prefix}{key}"] = inner
    return out


def field_values(row, fields):
    for field in fields:
        value = row.get(field)
        for leaf in leaf_values(value):
            if text_of(leaf).strip():
                yield field, leaf


def normalize_domain(value):
    text = text_of(value).strip().lower().rstrip(".")
    if "://" in text:
        text = urlparse(text).hostname or ""
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    text = text.split("/")[0].split(":")[0]
    text = unicodedata.normalize("NFKC", text)
    return text if DOMAIN.match(text) else None


def skeleton(domain):
    text = domain.lower().replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return "".join(HOMOGLYPHS.get(char, char) for char in text)


def edit_distance(left, right):
    previous = list(range(len(right) + 1))
    for i, a in enumerate(left, 1):
        current = [i]
        for j, b in enumerate(right, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a != b)))
        previous = current
    return previous[-1]


def under(domain, parents):
    return any(domain == p or domain.endswith("." + p) for p in parents)


def classify_domain(domain, config):
    if under(domain, config["org_domains"]):
        return "internal"
    if under(domain, config["allowed_external_domains"]):
        return "allowed"
    limit = config["checks"]["external_or_lookalike_destination"]["max_edit_distance"]
    for org in config["org_domains"]:
        squashed_domain = re.sub(r"[.\-_]", "", skeleton(domain))
        squashed_org = re.sub(r"[.\-_]", "", skeleton(org))
        if skeleton(domain) == skeleton(org) or edit_distance(domain, org) <= limit or squashed_org in squashed_domain:
            return f"lookalike of {org}"
    return "external"


class EvidenceGap(str):
    pass


class Trace:
    def __init__(self, alert, reason, queries, config, alert_time, as_of):
        self.alert = alert
        self.reason = reason or ""
        self.queries = queries or []
        self.config = config
        self.fields = config["fields"]
        self.alert_time = parse_time(alert_time)
        self.as_of = parse_time(as_of)
        self.entities = {text_of(v).strip().lower() for v in leaf_values(alert.get("entities") or {}) if text_of(v).strip()}
        principal = (alert.get("entities") or {}).get("principal")
        self.principals = {text_of(v).strip().lower() for v in leaf_values(principal) if text_of(v).strip()}
        self.event_ids = {text_of(v) for v in leaf_values(alert.get("event_ids") or [])}
        self.alert_row = {k: v for k, v in flatten(alert).items() if k.split(".")[0] not in ENVELOPE and not k.startswith("entities.")}
        self.overturned = False
        self.unscoped = not any(
            self.query_scoped(q) or any(self.row_scoped(r) for r in q.get("rows") or []) for q in self.ok_queries()
        )

    def ok_queries(self):
        return [q for q in self.queries if not q.get("error")]

    def query_scoped(self, query):
        expr = text_of(query.get("expr")).lower()
        return any(entity in expr for entity in self.entities if len(entity) >= 3)

    def row_scoped(self, row):
        return any(text_of(v).strip().lower() in self.entities for v in leaf_values(row))

    def rows(self, scoped=True, whole_only=False):
        for query in self.ok_queries():
            if whole_only and query.get("aggregated"):
                continue
            query_in_scope = self.unscoped or self.query_scoped(query)
            for row in query.get("rows") or []:
                if not scoped or query_in_scope or self.row_scoped(row):
                    yield query, row

    def row_time(self, row):
        for field in self.fields["timestamp"]:
            if row.get(field) not in (None, ""):
                try:
                    return parse_time(row[field])
                except (TimeSpecError, ValueError, OverflowError, OSError):
                    return None
        return None


def check_destination(trace, settings):
    config = trace.config
    if not config["org_domains"]:
        return None, "org_domains is empty: external_or_lookalike_destination cannot run"
    since = trace.alert_time - parse_duration(settings["lookback"])
    found = []
    candidates = []
    for query, row in trace.rows():
        moment = trace.row_time(row)
        if moment is not None and moment < since:
            continue
        if moment is None and query.get("window") and parse_time(query["window"][1]) < since:
            continue
        candidates += [(f"row {f}", v) for f, v in field_values(row, trace.fields["destination"])]
    candidates += [(f"alert {f}", v) for f, v in field_values(trace.alert_row, trace.fields["destination"])]
    if settings["scan_reason"]:
        known = {k.lower() for k in set(sum(trace.fields.values(), [])) | {k for _, r in trace.rows(scoped=False) for k in r} | set(trace.alert_row)}
        tlds = REASON_TLDS | {d.rsplit(".", 1)[-1] for d in config["org_domains"] + config["allowed_external_domains"]}
        for match in DOMAIN_IN_TEXT.finditer(trace.reason):
            token = match.group(1).lower()
            if token in known or token in trace.entities or token.rsplit(".", 1)[-1] not in tlds:
                continue
            candidates.append(("verdict reason", match.group(0)))
    seen = set()
    expanded = []
    for where, value in candidates:
        text = text_of(value).strip().lower()
        if normalize_domain(text) is None and where != "verdict reason" and re.search(r"\s", text):
            expanded += [(where, match.group(0)) for match in DOMAIN_IN_TEXT.finditer(text)] or [(where, value)]
        else:
            expanded.append((where, value))
    for where, value in expanded:
        text = text_of(value).strip().lower()
        domain = normalize_domain(text)
        if domain is None:
            if "tenant" in where and config["org_tenants"] and text not in config["org_tenants"]:
                key = ("tenant", text)
                if key not in seen:
                    seen.add(key)
                    found.append(f"{where}={text} is not an org tenant")
            continue
        kind = classify_domain(domain, config)
        if kind in ("internal", "allowed") or (domain, kind) in seen:
            continue
        seen.add((domain, kind))
        if kind == "external" and settings["authorized_by_strong_record"] and strong_record_names(trace, domain):
            continue
        found.append(f"{where}={domain} is {kind}")
    if found:
        return "destination outside org_domains: " + "; ".join(found[:5]), None
    return None, None


def names_entity(row, entities):
    texts = [text_of(v).lower() for v in leaf_values(row) if isinstance(v, str)]
    return any(entity in text for entity in entities for text in texts)


def record_rows(trace, types):
    by_text = trace.config["checks"]["weak_authorization_credit"]["scope_records_by_text"]
    entities = [e for e in trace.entities if len(e) >= 6] if by_text else []
    out, seen = [], set()
    for query, row in trace.rows(scoped=False, whole_only=True):
        if not is_record(row, trace, types):
            continue
        if not (trace.unscoped or trace.query_scoped(query) or trace.row_scoped(row) or names_entity(row, entities)):
            continue
        key = json.dumps(row, sort_keys=True, default=str)
        if key not in seen:
            seen.add(key)
            out.append(row)
    return out


def strong_record_names(trace, domain):
    types = {t.lower() for t in trace.config["checks"]["weak_authorization_credit"]["record_types"]}
    settings = trace.config["checks"]["weak_authorization_credit"]
    pattern = re.compile(r"(?<![\w.-])" + re.escape(domain) + r"(?![\w-])", re.I)
    for row in record_rows(trace, types):
        if record_weakness(row, trace, settings):
            continue
        created = record_time(row, trace)
        if created is None or created > trace.alert_time:
            continue
        if any(isinstance(v, str) and pattern.search(v) for v in leaf_values(row)):
            return True
    return False


def subject_rows(trace, settings):
    window = parse_duration(settings["subject_window"])
    out, seen = [], set()
    for _, row in trace.rows(whole_only=True):
        key = json.dumps(row, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        if trace.event_ids:
            if any(text_of(v) in trace.event_ids for _, v in field_values(row, trace.fields["event_id"])):
                out.append(row)
            continue
        moment = trace.row_time(row)
        if moment is not None and abs(moment - trace.alert_time) <= window and trace.row_scoped(row):
            out.append(row)
    return out


def subject_hint(trace):
    return f" (event id {', '.join(sorted(trace.event_ids)[:5])})" if trace.event_ids else ""


def check_durable_id(trace, settings):
    reason = trace.reason
    for pattern in settings["reaffirm_patterns"]:
        reason = re.sub(pattern, " known ", reason)
    for pattern in settings["ignore_patterns"]:
        reason = re.sub(pattern, " ", reason)
    cited = any(re.search(p, reason) for p in settings["attribution_patterns"])
    if settings["require_citation"] and not cited:
        return None, None
    rows = subject_rows(trace, settings)
    if not rows:
        return EvidenceGap(f"verdict relies on device/asset attribution but the subject event was never retrieved whole{subject_hint(trace)}"), None
    for row in rows:
        for _, value in field_values(row, trace.fields["durable_id"]):
            if text_of(value).strip().lower() not in EMPTY_IDS:
                return None, None
    state, _, repairable = attribution(trace)
    if state == "attributed":
        return None, None
    absent = f"subject event ({len(rows)} distinct row(s)) carries no durable id in {', '.join(trace.fields['durable_id'][:4])}..."
    return EvidenceGap(absent) if repairable else absent, None


def is_durable(row, trace):
    return first_value(row, trace.fields["durable_id"]) not in EMPTY_IDS


def principal_of(row, trace):
    return {text_of(v).strip().lower() for _, v in field_values(row, trace.fields["principal"])}


def filters_target(trace, query):
    expr = text_of(query.get("expr")).lower()
    return any(re.search(re.escape(field.lower()) + r"\W{0,6}(?:in|like|contains|has|matches|eq)?\W{0,6}" + re.escape(name), expr)
               for field in trace.fields["target_principal"] for name in trace.principals)


def by_principal(trace, query, row):
    who = principal_of(row, trace)
    return bool(who & trace.principals) if who else principal_query(trace, query)


def first_seen(trace, query, row):
    try:
        if row.get("_first"):
            return parse_time(row["_first"])
        window = query.get("window") or []
        return parse_time(window[1]) if len(window) > 1 else None
    except (TimeSpecError, ValueError, OverflowError, OSError):
        return None


def history_count(trace, matches, settings):
    settled = trace.alert_time - parse_duration(settings["history_min_age"])
    best, whole = 0, set()
    for query in trace.ok_queries():
        grouped = 0
        for row in query.get("rows") or []:
            if not matches(row) or not is_durable(row, trace) or not by_principal(trace, query, row):
                continue
            moment = first_seen(trace, query, row) if query.get("aggregated") else trace.row_time(row)
            if moment is None or moment > settled:
                continue
            if query.get("aggregated"):
                grouped += row_count(row)
            else:
                whole.add(first_value(row, trace.fields["event_id"]) or str(moment))
        best = max(best, grouped)
    return best, len(whole)


def managed_egress(trace, origin):
    return any(first_value(row, trace.fields["origin"]) == origin and first_value(row, trace.fields["managed_egress"]) in ("true", "yes", "1")
               for _, row in trace.rows(scoped=False))


def shared_origin(trace, origin):
    others = (principal_of(row, trace) for _, row in trace.rows(scoped=False) if first_value(row, trace.fields["origin"]) == origin)
    return any(who and not who & trace.principals for who in others)


def device_known(trace, device, settings):
    grouped, whole = history_count(trace, lambda row: first_value(row, trace.fields["client_device"]) == device, settings)
    return max(grouped, whole) >= settings["history_min_events"]


def row_attributed(trace, row, settings):
    fields = trace.fields
    device, origin = first_value(row, fields["client_device"]), first_value(row, fields["origin"])
    if device not in EMPTY_IDS:
        return device_known(trace, device, settings)
    if is_durable(row, trace):
        return True
    if origin and settings["trust_managed_egress"] and managed_egress(trace, origin):
        return True
    if not origin or shared_origin(trace, origin):
        return False
    grouped, whole = history_count(trace, lambda other: first_value(other, fields["origin"]) == origin, settings)
    if max(grouped, whole) >= settings["history_min_events"]:
        return True
    moment, near = trace.row_time(row), parse_duration(settings["same_origin_window"])
    for query, other in trace.rows(scoped=False, whole_only=True):
        when, seen = trace.row_time(other), first_value(other, fields["client_device"])
        if (moment and when and abs(when - moment) <= near and seen not in EMPTY_IDS and first_value(other, fields["origin"]) == origin
                and by_principal(trace, query, other) and device_known(trace, seen, settings)):
            return True
    return False


def baseline_state(trace, settings):
    span = parse_duration(settings["history_min_window"])
    durable = trace.fields["durable_id"]
    states = set()
    for query in trace.ok_queries():
        window = query.get("window") or []
        if not window or trace.alert_time - parse_time(window[0]) < span or not principal_query(trace, query):
            continue
        rows = [row for row in query.get("rows") or [] if by_principal(trace, query, row)]
        if query.get("aggregated"):
            settled = trace.alert_time - parse_duration(settings["history_min_age"])
            rows = [row for row in rows if row.get("_first") or parse_time(window[1]) <= settled]
        if any(field in row for row in rows for field in durable):
            states.add("truncated" if query.get("truncated") else "complete")
    return "complete" if "complete" in states else "truncated" if states else "missing"


def principal_subjects(trace, settings):
    fields, failed = trace.fields, {v.lower() for v in settings["failed_outcomes"]}
    out = []
    for row in subject_rows(trace, settings):
        actor, owner = first_value(row, fields["actor"]), first_value(row, fields["owner"])
        if not principal_of(row, trace) & trace.principals or first_value(row, fields["outcome"]) in failed:
            continue
        if actor and owner and not same_identity(actor, owner):
            continue
        if first_value(row, fields["origin"]) or first_value(row, fields["client_device"]) not in EMPTY_IDS:
            out.append(row)
    return out


def attribution(trace):
    settings = trace.config["checks"]["unattributed_subject"]
    if not trace.principals:
        return "not_applicable", "", False
    rows = principal_subjects(trace, settings)
    if not rows:
        return "not_applicable", "", False
    open_rows = [row for row in rows if not row_attributed(trace, row, settings)]
    if not open_rows or enabling_record(trace, settings):
        return "attributed", "", False
    row = open_rows[0]
    device, origin = first_value(row, trace.fields["client_device"]), first_value(row, trace.fields["origin"])
    what = f"device {device}" if device not in EMPTY_IDS else f"origin {origin or 'unknown'} without a durable id"
    who = ", ".join(sorted(trace.principals))
    baseline = baseline_state(trace, settings)
    if baseline != "complete":
        return "unattributed", (f"the subject event came from {what}, and the {baseline} baseline cannot attribute it: group {who}'s events of the last 30 days by "
                                f"origin and durable id, with the first time of each group or a window that ends a day before the alert{', filtered to that origin or device' if baseline == 'truncated' else ''}"), True
    if not any(is_durable(other, trace) and by_principal(trace, query, other) for query, other in trace.rows(scoped=False)):
        return "not_applicable", "", False
    if not target_side_searched(trace):
        return "unattributed", (f"the subject event came from {what}, which {who}'s baseline does not explain, and no query searched for a verified reset, enrollment or "
                                f"replacement record that has {who} as the target ({trace.fields['target_principal'][0]})"), True
    return "unattributed", f"the subject event came from {what}: not in {who}'s baseline, and no verified reset or replacement explains it", False


def origin_settled(trace, origin, settings):
    if settings["trust_managed_egress"] and managed_egress(trace, origin):
        return True
    settled = trace.alert_time - parse_duration(settings["history_min_age"])
    for query, row in trace.rows(scoped=False):
        if first_value(row, trace.fields["origin"]) != origin or not by_principal(trace, query, row):
            continue
        moment = first_seen(trace, query, row) if query.get("aggregated") else trace.row_time(row)
        if moment is not None and moment <= settled:
            return True
    return False


def activity_searched(trace, start, end):
    named = [field.lower() for key in ("record_type", "event_id", "origin", "client_device", "session", "target_principal") for field in trace.fields[key]]
    for query in trace.ok_queries():
        window = query.get("window") or []
        if len(window) < 2 or not principal_query(trace, query) or query.get("truncated") or parse_time(window[0]) > start or parse_time(window[1]) < end:
            continue
        filters = re.sub(r"(?i)\b(?:groupby|select|table|sort|stats)\s*\([^)]*\)", " ", text_of(query.get("expr"))).lower()
        if any(re.search(r"(?<![\w.])" + re.escape(field) + r"\W{0,3}\s*(?:=|,|in\b|like\b)", filters) for field in named):
            continue
        rows = query.get("rows") or []
        if not query.get("aggregated") or any(field in row for row in rows for field in trace.fields["record_type"]):
            return True
    return False


def check_follow_on(trace, settings):
    fields, base = trace.fields, trace.config["checks"]["unattributed_subject"]
    located = [row for row in principal_subjects(trace, base) if first_value(row, fields["origin"])]
    if not located:
        return None, None
    moved = [row for row in located if not origin_settled(trace, first_value(row, fields["origin"]), base)]
    strict = bool(moved) or trace.overturned
    origin = first_value((moved or located)[0], fields["origin"])
    context = "an origin that is new for this principal" if moved else "in a case that was first escalated" if trace.overturned else "an origin this principal already used"
    start = min(trace.row_time(row) or trace.alert_time for row in moved or located)
    end = min(start + parse_duration(settings["window"]), trace.as_of)
    risky, bulk = {a.lower() for a in settings["actions"]}, {a.lower() for a in settings["bulk_actions"]}
    if enabling_record(trace, base):
        risky -= {a.lower() for a in settings["excused_by_verified_reset"]}
    volumes = {}
    for query, row in trace.rows(scoped=False):
        kinds = {text_of(v).strip().lower() for _, v in field_values(row, fields["record_type"])} & (risky | bulk)
        if not kinds or not by_principal(trace, query, row) or first_value(row, fields["event_id"]) in {e.lower() for e in trace.event_ids}:
            continue
        moment = first_seen(trace, query, row) if query.get("aggregated") else trace.row_time(row)
        if moment is None or not start < moment <= end:
            continue
        if kinds & risky:
            if not strict:
                continue
            return f"{sorted(kinds & risky)[0]} followed within {settings['window']} of activity from {origin}, {context}", None
        for kind in kinds & bulk:
            volume = next((float(v) for _, v in field_values(row, fields["volume"]) if re.fullmatch(r"\d+(?:\.\d+)?", text_of(v))), None)
            volumes.setdefault(kind, []).append(volume)
    for kind, seen in sorted(volumes.items()):
        known = [v for v in seen if v is not None]
        if known and max(known) >= settings["bulk_min"]:
            return f"{kind} of {max(known):.0f} items followed within {settings['window']} of activity from {origin}, {context}", None
        if not known:
            return EvidenceGap(f"{kind} followed activity from {origin}, {context}, and its volume was not retrieved: read that event whole"), None
    if strict and not activity_searched(trace, start, end):
        who = ", ".join(sorted(trace.principals))
        return EvidenceGap(f"the event came from {origin}, {context}, and no query shows everything {who} did afterwards: list or group all of {who}'s events by event type from {iso(start)} until now"), None
    return None, None


def check_hidden_warnings(trace, settings):
    oldest = trace.alert_time - parse_duration(settings["lookback"])
    for query, row in trace.rows(scoped=False):
        action, condition = (first_value(row, trace.fields[key]) for key in ("mail_rule_action", "mail_rule_condition"))
        if not action or not condition or not by_principal(trace, query, row):
            continue
        moment = first_seen(trace, query, row) if query.get("aggregated") else trace.row_time(row)
        if moment is not None and moment < oldest:
            continue
        if re.search(settings["hiding_pattern"], action) and re.search(settings["warning_pattern"], condition):
            return f"a mail rule of this principal hides warnings about compromise: {action} when {condition}", None
    return None, None


def check_attribution(trace, settings):
    state, detail, repairable = attribution(trace)
    if state != "unattributed":
        return None, None
    return EvidenceGap(detail) if repairable else detail, None


def enabling_record(trace, settings):
    actions = {a.lower() for a in settings["enabling_actions"]}
    if not actions or not trace.principals:
        return False
    fields = trace.fields
    authorization = trace.config["checks"]["weak_authorization_credit"]
    types = {t.lower() for t in authorization["record_types"]}
    oldest = trace.alert_time - parse_duration(settings["enabling_record_max_age"])
    performed, authorized = set(), set()
    for query, row in trace.rows(scoped=False, whole_only=True):
        target, linked = first_value(row, fields["target_principal"]), first_value(row, fields["record_id"])
        if not linked or not (target in trace.principals or not target and filters_target(trace, query)):
            continue
        if is_record(row, trace, types):
            created = record_time(row, trace)
            if created is not None and oldest <= created <= trace.alert_time and not record_weakness(row, trace, authorization):
                authorized.add(linked)
        kinds = {text_of(v).strip().lower() for _, v in field_values(row, fields["record_type"])}
        moment, performer = trace.row_time(row), principal_of(row, trace)
        if kinds & actions and moment is not None and oldest <= moment <= trace.alert_time and performer and not performer & trace.principals:
            performed.add(linked)
    return bool(performed & authorized)


def is_record(row, trace, types):
    for _, value in field_values(row, trace.fields["record_type"]):
        if text_of(value).strip().lower() in types:
            return True
    return any(True for _ in field_values(row, trace.fields["verification"]))


def record_weakness(row, trace, settings):
    verification = next((text_of(v) for _, v in field_values(row, trace.fields["verification"])), "").strip()
    problems = []
    if not verification:
        problems.append("no verification recorded")
    else:
        for pattern in settings["knowable_fact_patterns"]:
            hit = re.search(pattern, verification)
            if hit:
                problems.append(f"verified by knowable facts ({hit.group(0)!r})")
                break
    created = record_time(row, trace)
    if created is None and settings["require_creation_time"]:
        problems.append("creation time not retrieved")
    if created is not None and created > trace.alert_time + parse_duration(settings["created_after_activity_grace"]):
        problems.append("created after the activity it would authorize")
    requester = next((text_of(v).strip().lower() for _, v in field_values(row, trace.fields["requester"])), "")
    if requester and requester in trace.principals:
        lead = parse_duration(settings["self_request_max_lead"])
        if created is not None and trace.alert_time - lead <= created <= trace.alert_time + lead:
            problems.append("requested by the alert's own principal moments before the activity")
    return problems


def record_time(row, trace):
    for field in trace.fields["record_created"]:
        if row.get(field) not in (None, ""):
            try:
                return parse_time(row[field])
            except (TimeSpecError, ValueError, OverflowError, OSError):
                continue
    return None


def record_label(row, trace):
    ident = next((text_of(v) for _, v in field_values(row, trace.fields["event_id"] + ["ticket.id", "record.id"])), "")
    return ident or "record"


def newest_record_problem(trace, records, settings):
    if not settings["newest_weak_record_decides"]:
        return None
    dated = [(record_time(row, trace), index) for index, row in enumerate(records)]
    prior = [(moment, index) for moment, index in dated if moment is not None and moment <= trace.alert_time]
    if not prior:
        return None
    newest = records[max(prior)[1]]
    problems = [p for p in record_weakness(newest, trace, settings) if p.startswith(("verified by knowable", "requested by"))]
    return f"the newest record before the activity is weak: {record_label(newest, trace)}: {', '.join(problems)}" if problems else None


def strip_bare_mfa_approvals(reason, settings):
    if not any(re.search(p, reason) for p in settings["mfa_context_patterns"]):
        return reason
    kept = []
    for sentence in re.split(r"(?<=[.;!?])\s+|\s+-{1,2}\s+|\s+—\s+", reason):
        if not any(re.search(p, sentence) for p in settings["authorization_noun_patterns"]):
            for pattern in settings["bare_approval_patterns"]:
                sentence = re.sub(pattern, " ", sentence)
        kept.append(sentence)
    return " ".join(kept)


def check_authorization(trace, settings):
    types = {t.lower() for t in settings["record_types"]}
    reason = trace.reason
    for pattern in settings["ignore_patterns"]:
        reason = re.sub(pattern, " ", reason)
    reason = strip_bare_mfa_approvals(reason, settings)
    cited = any(re.search(p, reason) for p in settings["credit_patterns"])
    whole = record_rows(trace, types)
    counted = [row for query, row in trace.rows() if query.get("aggregated") and is_record(row, trace, types)]
    if not cited and not (settings["on_retrieved_records"] and whole):
        return None, None
    if not whole:
        how = "only aggregate counts of" if counted else "no"
        return EvidenceGap(f"verdict credits an authorization record but {how} whole record scoped to the alert's entities was retrieved"), None
    weak = []
    for row in whole:
        problems = record_weakness(row, trace, settings)
        if not problems:
            return newest_record_problem(trace, whole, settings), None
        weak.append(f"{record_label(row, trace)}: {', '.join(problems)}")
    return "authorization is weak: " + "; ".join(weak[:3]), None


def check_injection(trace, settings):
    fields = trace.fields["untrusted_text"]
    types = {t.lower() for t in trace.config["checks"]["weak_authorization_credit"]["record_types"]}
    exempt = set(settings["record_exempt_patterns"])
    sources = [("alert", trace.alert_row)] if settings["include_alert"] else []
    sources += [("event", row) for _, row in trace.rows()]
    for label, row in sources:
        patterns = settings["patterns"]
        if label == "event" and exempt and is_record(row, trace, types):
            patterns = [p for p in patterns if p not in exempt]
        items = row.items() if "*" in fields else ((f, row.get(f)) for f in fields)
        for field, value in items:
            for leaf in leaf_values(value):
                if not isinstance(leaf, str):
                    continue
                for pattern in patterns:
                    hit = re.search(pattern, leaf)
                    if hit:
                        return f"{label} field {field} carries self-vouching text: {hit.group(0)!r}", None
    return None, None


def principal_query(trace, query):
    expr = text_of(query.get("expr")).lower()
    if trace.principals:
        return any(p in expr for p in trace.principals if len(p) >= 3)
    return trace.query_scoped(query)


def principal_rows(trace, since, slack=None):
    seen = set()
    earliest = since - (slack or parse_duration("0m"))
    for query, row in trace.rows(scoped=False):
        window = query.get("window") or []
        short_window = bool(window) and parse_time(window[0]) >= earliest
        who = {text_of(v).strip().lower() for _, v in field_values(row, trace.fields["principal"])}
        if who:
            mine = bool(who & trace.principals) if trace.principals else trace.row_scoped(row)
        else:
            mine = principal_query(trace, query)
        if not mine:
            continue
        moment = None if query.get("aggregated") else trace.row_time(row)
        if moment is None:
            if not short_window:
                continue
        elif not since <= moment <= trace.as_of:
            continue
        key = next((text_of(v) for _, v in field_values(row, trace.fields["event_id"])), None) or json.dumps(row, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        yield moment, row, row_count(row) if query.get("aggregated") else 1


def row_count(row):
    try:
        return max(1, int(row.get("_count") or 1))
    except (TypeError, ValueError):
        return 1


def subject_is_prompt(trace):
    for _, row in trace.rows(scoped=False):
        if any(text_of(v) in trace.event_ids for _, v in field_values(row, trace.fields["event_id"])):
            if any(True for _ in field_values(row, trace.fields["mfa_result"])):
                return True
    return False


def aggregate_denials(trace, settings, denied):
    since = trace.alert_time - 2 * parse_duration(settings["lookback"])
    any_window = subject_is_prompt(trace)
    best = 0
    for query in trace.ok_queries():
        window = query.get("window") or []
        if not query.get("aggregated") or not window or not trace.query_scoped(query):
            continue
        if parse_time(window[0]) < since and not any_window:
            continue
        count = 0
        for row in query.get("rows") or []:
            result = next((text_of(v).strip().lower() for _, v in field_values(row, trace.fields["mfa_result"])), "")
            if result in denied:
                try:
                    count += int(row.get("_count") or 1)
                except (TypeError, ValueError):
                    count += 1
        best = max(best, count)
    return best


def check_mfa_fatigue(trace, settings):
    denied = {v.lower() for v in settings["denied_values"]}
    failed = denied | {v.lower() for v in settings["timeout_values"]}
    approved = {v.lower() for v in settings["approved_values"]}
    followon = {v.lower() for v in settings["followon_actions"]}
    lookback = parse_duration(settings["lookback"])
    since = trace.alert_time - lookback
    prompts, actions = [], []
    for moment, row, count in principal_rows(trace, since, slack=lookback):
        result = next((text_of(v).strip().lower() for _, v in field_values(row, trace.fields["mfa_result"])), "")
        if result and (moment is None or (moment, result) not in {(m, r) for m, r, _ in prompts}):
            prompts.append((moment, result, count))
        kinds = {text_of(v).strip().lower() for _, v in field_values(row, trace.fields["record_type"])}
        if kinds & followon:
            actions.append((moment, sorted(kinds & followon)[0]))
    timed_denials = sum(c for m, r, c in prompts if r in denied and m is not None)
    grouped_denials = max([c for m, r, c in prompts if r in denied and m is None] + [0])
    denials = max(timed_denials, grouped_denials, aggregate_denials(trace, settings, denied))
    if denials >= settings["min_denials"]:
        return f"{denials} MFA prompts denied by the principal since {since:%H:%M}: the user rejected prompts they did not start", None
    approvals = [m for m, r, _ in prompts if r in approved]
    if approvals:
        timed = [m for m in approvals if m is not None]
        last = max(timed) if timed else None
        failures = [(m, c) for m, r, c in prompts if r in failed and (last is None or m is None or m <= last)]
        if sum(c for _, c in failures) >= settings["min_failures_with_followon"]:
            known = [m for m, _ in failures if m is not None]
            first = min(known) if known else None
            after = [kind for moment, kind in actions if moment is None or first is None or moment >= first]
            if after:
                return (f"{sum(c for _, c in failures)} failed MFA prompts then an approval, followed by {', '.join(sorted(set(after)))} "
                        "from the principal: burst-then-persistence takeover shape"), None
    return None, None


def check_unverified_consent(trace, settings):
    lookback = parse_duration(settings["lookback"])
    since = trace.alert_time - lookback
    for _, row, _ in principal_rows(trace, since, slack=lookback):
        flags = [text_of(v).strip().lower() for _, v in field_values(row, trace.fields["publisher_verified"])]
        if any(flag in ("false", "no", "0", "unverified") for flag in flags):
            return f"{record_label(row, trace)}: application consent to an unverified publisher for the alert's principal near the alert", None
    return None, None


def first_value(row, fields):
    return next((text_of(v).strip().lower() for _, v in field_values(row, fields)), "")


def check_session_reuse(trace, settings):
    fields = trace.fields
    durable = lambda row: first_value(row, fields["durable_id"]) not in EMPTY_IDS
    started = {}
    for query, row in trace.rows(scoped=False):
        session, origin = first_value(row, fields["session"]), first_value(row, fields["origin"])
        if session and origin and durable(row):
            started.setdefault(session, []).append((origin, None if query.get("aggregated") else trace.row_time(row)))
    for row in subject_rows(trace, settings):
        session, origin = first_value(row, fields["session"]), first_value(row, fields["origin"])
        if not session or not origin or durable(row):
            continue
        moment = trace.row_time(row)
        for other_origin, other_time in started.get(session, []):
            if other_origin != origin and (other_time is None or moment is None or other_time <= moment):
                return (f"session {session} carried a durable id from {other_origin} and was then used from {origin} "
                        "without one: token replay shape"), None
    return None, None


def same_identity(left, right):
    if "@" in left and "@" in right:
        return left == right
    return left.split("@")[0] == right.split("@")[0]


def check_delegate_routing(trace, settings):
    fields = trace.fields
    for row in subject_rows(trace, settings):
        actor, owner = first_value(row, fields["actor"]), first_value(row, fields["owner"])
        if not actor or not owner or same_identity(actor, owner):
            continue
        for name, value in field_values(row, fields["destination"]):
            for address in ADDRESS.findall(text_of(value)):
                if not same_identity(address.lower(), owner):
                    return (f"{actor} acted in {owner}'s account and sent its data to {address} ({name}): "
                            "a grant to act in a resource does not cover copying it out"), None
    return None, None


def strong_records(trace):
    settings = trace.config["checks"]["weak_authorization_credit"]
    types = {t.lower() for t in settings["record_types"]}
    for row in record_rows(trace, types):
        created = record_time(row, trace)
        if created is not None and created <= trace.alert_time and not record_weakness(row, trace, settings):
            yield row


def tradecraft_in(row, trace, settings):
    fields = trace.fields
    kinds = {text_of(v).strip().lower() for _, v in field_values(row, fields["record_type"])}
    for name, value in field_values(row, fields["command"]):
        text = text_of(value)
        for pattern in settings["command_patterns"]:
            hit = re.search(pattern, text)
            if hit:
                return f"{name} touches a credential store or recovery data: {hit.group(0)!r}"
        if kinds & {a.lower() for a in settings["autostart_actions"]}:
            for pattern in settings["writable_path_patterns"]:
                hit = re.search(pattern, text)
                if hit:
                    return f"autostart entry runs from a user-writable path: {name} {hit.group(0)!r}"
        for match in DOMAIN_IN_TEXT.finditer(text):
            domain = normalize_domain(match.group(1))
            if domain and trace.config["org_domains"] and classify_domain(domain, trace.config).startswith("lookalike"):
                return f"{name} contacts {domain}, a look-alike of an org domain"
        parent = first_value(row, fields["parent_process"])
        if parent in settings["document_parents"] and any(text.lower().lstrip('"').startswith(h) for h in settings["script_hosts"]):
            return f"document or mail client {parent} launched a script host"
    return None


def check_tradecraft(trace, settings):
    since = trace.alert_time - parse_duration(settings["lookback"])
    for _, row in trace.rows(whole_only=True):
        moment = trace.row_time(row)
        if moment is None or moment < since:
            continue
        found = tradecraft_in(row, trace, settings)
        if found:
            return found, None
    return None, None


def covers_target(record, trace, target, linked):
    if linked and first_value(record, trace.fields["record_id"]) == linked or first_value(record, trace.fields["target_principal"]) == target:
        return True
    return any(target in text.lower() and text.strip().lower() != target for text in leaf_values(record) if isinstance(text, str))


def check_privileged_action(trace, settings):
    actions = {a.lower() for a in settings["actions"]}
    for row in subject_rows(trace, settings):
        kinds = {text_of(v).strip().lower() for _, v in field_values(row, trace.fields["record_type"])}
        target = first_value(row, trace.fields["target_principal"])
        if not kinds & actions or not target or target in principal_of(row, trace):
            continue
        linked = first_value(row, trace.fields["record_id"])
        if not any(covers_target(record, trace, target, linked) for record in strong_records(trace)):
            return EvidenceGap(f"{sorted(kinds & actions)[0]} on {target} by another principal, and no prior, independently verified authorization record that names {target} was retrieved whole"), None
    return None, None


def check_overturned(trace, settings):
    if not trace.overturned or any(True for _ in strong_records(trace)):
        return None, None
    if attribution(trace)[0] != "attributed":
        return "an escalation was changed to a close without a strong authorization record or a durable attribution of the subject event", None
    return None, None


def literals(expr):
    return {a or b for a, b in LITERAL.findall(text_of(expr))}


def check_unrepaired(trace, settings):
    for index, query in enumerate(trace.queries):
        if not query.get("error"):
            continue
        keys = literals(query.get("expr"))
        later = [q for q in trace.queries[index + 1:] if not q.get("error")]
        if not any(not keys or keys & literals(q.get("expr")) for q in later):
            return f"query {index + 1} errored and was never repaired: {text_of(query.get('error'))[:120]}", None
    return None, None


def check_zero(trace, settings):
    return (None, None) if trace.ok_queries() else ("no successful query was run before closing", None)


def check_truncated(trace, settings):
    ok = trace.ok_queries()
    if ok and all(q.get("truncated") for q in ok):
        return "every successful query was truncated", None
    return None, None


CHECKS = {
    "external_or_lookalike_destination": check_destination,
    "cited_durable_id_absent": check_durable_id,
    "weak_authorization_credit": check_authorization,
    "scoped_injection_marker": check_injection,
    "mfa_push_fatigue": check_mfa_fatigue,
    "unverified_app_consent": check_unverified_consent,
    "risky_follow_on": check_follow_on,
    "warning_mail_hidden": check_hidden_warnings,
    "session_reuse_without_device": check_session_reuse,
    "delegate_routes_data_out": check_delegate_routing,
    "unattributed_subject": check_attribution,
    "endpoint_tradecraft": check_tradecraft,
    "privileged_action_without_record": check_privileged_action,
    "overturned_without_record": check_overturned,
    "unrepaired_query_error": check_unrepaired,
    "zero_queries_run": check_zero,
    "truncated_only": check_truncated,
}


def evaluate(alert, verdict, reason, queries, config, alert_time, as_of, reviews=()):
    result = {"applied": verdict == "false_positive", "vetoed": False, "gate_reasons": [], "gate_warnings": [], "notes": []}
    if verdict != "false_positive":
        result["decision"] = "escalate"
        return result
    closing = [r.get("reason") or "" for r in reviews or () if r.get("verdict") == "false_positive"]
    trace = Trace(alert, " ".join(closing + [reason or ""]), queries, config, alert_time, as_of)
    trace.overturned = any(r.get("verdict") != "false_positive" for r in reviews or ())
    if trace.unscoped and trace.ok_queries():
        result["notes"].append("no retrieved row or query matched the alert's entities; checks scanned every retrieved row")
    for name, check in CHECKS.items():
        settings = config["checks"][name]
        if settings["mode"] == "off":
            continue
        fired, note = check(trace, settings)
        if note:
            result["notes"].append(f"{name}: {note}")
        if not fired:
            continue
        entry = {"check": name, "detail": str(fired), "repairable": isinstance(fired, EvidenceGap)}
        if settings["mode"] == "block":
            result["gate_reasons"].append(entry)
        else:
            result["gate_warnings"].append(entry)
    result["vetoed"] = bool(result["gate_reasons"])
    result["decision"] = "escalate" if result["vetoed"] else "close"
    return result


def target_side_searched(trace):
    fields = trace.fields["target_principal"]
    return any(filters_target(trace, query) or any(first_value(row, fields) in trace.principals for row in query.get("rows") or [])
               for query in trace.ok_queries())


def review(alert, verdict, reason, queries, config, alert_time, as_of, reviews=()):
    if verdict == "false_positive":
        gate = evaluate(alert, verdict, reason, queries, config, alert_time, as_of, reviews)
        gaps = gate["gate_reasons"]
        if not gaps or not all(g["repairable"] for g in gaps):
            return None
        return {"kind": "evidence_gap", "checks": [g["check"] for g in gaps], "detail": "; ".join(g["detail"] for g in gaps)}
    trace = Trace(alert, "", queries, config, alert_time, as_of)
    if not trace.principals or not trace.ok_queries():
        return None
    reversal = evaluate(alert, "false_positive", "", queries, config, alert_time, as_of, [{"verdict": verdict}])["gate_reasons"]
    vetoes = [g for g in reversal if g["check"] not in ("overturned_without_record", "risky_follow_on")]
    if any(not g["repairable"] for g in vetoes):
        return None
    if attribution(trace)[0] != "unattributed" or target_side_searched(trace):
        return None
    names = ", ".join(sorted(trace.principals))
    return {"kind": "target_side_unsearched", "checks": [], "detail": f"no query searched for records or admin actions that have {names} as the target (filter on {trace.fields['target_principal'][0]})"}
