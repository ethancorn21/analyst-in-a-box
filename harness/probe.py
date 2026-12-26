import re
from datetime import datetime, timedelta, timezone

from .adapter import AdapterError, describe_rows
from .clock import iso, parse_duration
from .dossier import strip_comments
from .query import flatten

WRITE_QUERIES = ("* | delete", ".drop table events", "DELETE FROM events")
EXAMPLE = re.compile(r"^\s*(?:[-*]\s*)?Example[^:`\n]*:\s*(`+)(.+?)\1", re.I | re.M)
OVERSHOOT = timedelta(hours=1)
UNSAFE_NAME = re.compile(r"[^\w .:#@$/()+,&=-]")
NAME_CHARS = 64
NAME_WORDS = 6
MAX_MODULES = 40
MAX_ACTIONS = 40
CANDIDATES_SHOWN = 4
PLACEHOLDER = re.compile(r"\{\{.*?\}\}")
MODULE_ROW = "| {{module id"
EVENT_TYPE_FIELDS = ("event.action", "event.type", "event.category", "eventType", "operationName", "Operation")
NOT_EVENT_IDS = ("EventID", "EventId")
SHARED_KEYS = {
    "event id": ("event.id", "event_id", "eventId", "alert.id", "uuid", "id", "_id"),
    "principal": ("user.name", "user.email", "actor.user.name", "userPrincipalName", "account.name", "user.id", "user"),
    "asset": ("device.id", "host.id", "agent.id", "instance.id", "workload.id", "host.name", "hostname", "computerName"),
    "session": ("session.id", "token.id", "session"),
    "origin": ("source.ip", "client.ip", "src_ip", "ipAddress", "sourceIPAddress", "client.address"),
    "client": ("user_agent.original", "userAgent", "process.name", "application.name", "client.name"),
    "resource": ("resource.name", "resource.id", "file.path", "object.name", "setting.name"),
    "target": ("target.user.name", "target.resource", "target.name", "target.host", "target.id"),
    "destination": ("destination.domain", "destination.ip", "share.recipient", "destination.address", "dest_ip"),
    "authorization record": ("ticket.id", "change.id", "change.reference", "approval.id", "ticket.requester", "ticket.approver"),
}


def key_of(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def clean_name(value):
    text = str(value).strip()
    usable = text and len(text) <= NAME_CHARS and len(text.split()) <= NAME_WORDS and not UNSAFE_NAME.search(text)
    return text if usable else None


def clean_names(values, limit):
    return [name for name in (clean_name(value) for value in values) if name][:limit]


def example_query(contract):
    for match in EXAMPLE.finditer(strip_comments(contract)):
        if "{{" not in match.group(2):
            return match.group(2).strip()
    return None


def check_writes_refused(adapter):
    accepted = []
    for query in WRITE_QUERIES:
        try:
            adapter.check_read_only(query)
            accepted.append(query)
        except AdapterError:
            continue
    return {"passed": not accepted, "tried": list(WRITE_QUERIES), "accepted": accepted}


def run_query(adapter, expr, start, now):
    report = {"query": expr, "error": None, "rows": 0, "timed": None}
    try:
        result = adapter.guarded_query(expr, start, now + OVERSHOOT, now)
    except Exception as error:
        report["error"] = str(error) if isinstance(error, AdapterError) else f"{type(error).__name__}: {error}"
        return report, []
    rows = [flatten(row) for row in result["rows"]]
    timed = None if result["aggregated"] or not rows else result["untimed_rows"] == 0
    report.update(rows=len(rows), timed=timed, fields=sorted({key for row in rows for key in row}))
    report.update({key: result[key] for key in ("aggregated", "truncated", "clamped", "untimed_rows", "future_rows_dropped", "window")})
    return report, rows


def query_findings(label, report):
    if report["error"]:
        return [f"{label} failed: {report['error']}"], []
    problems, notes = [], []
    if report["timed"] is False:
        problems.append(f"{label}: {report['untimed_rows']} row(s) have no readable top-level timestamp, so rows after the clock cannot be dropped")
    if not report["clamped"]:
        problems.append(f"{label}: a window ending after the clock was not clamped")
    if report["future_rows_dropped"]:
        problems.append(f"{label}: {report['future_rows_dropped']} row(s) stamped after the requested end came back; the adapter may ignore the time window")
    if not report["rows"] and not report["future_rows_dropped"]:
        notes.append(f"{label}: ran without error but matched nothing in this window; use a longer --window to check timestamps")
    if report["aggregated"] and report["rows"]:
        notes.append(f"{label}: aggregate rows carry no event time, so timestamps were not checked")
    return problems, notes


def names_in(value):
    if isinstance(value, dict):
        return [str(key) for key in value]
    if isinstance(value, list):
        return [str(item.get("name")) if isinstance(item, dict) else str(item) for item in value if not isinstance(item, dict) or item.get("name")]
    return []


def modules_in(value):
    if isinstance(value, dict):
        return {str(key): names_in(actions) for key, actions in value.items()}
    return {name: [] for name in names_in(value)}


def merge_facts(schema, rows):
    listed = {"fields": schema} if isinstance(schema, list) else schema if isinstance(schema, dict) else {}
    seen = describe_rows(rows)
    fields = sorted(set(names_in(listed.get("fields"))) | set(seen["fields"]))
    modules = modules_in(listed.get("modules"))
    for module, actions in seen["modules"].items():
        modules[module] = sorted(set(modules.get(module, [])) | set(actions))
    return fields, dict(sorted(modules.items()))


def candidates(fields, wanted, excluded=()):
    by_key = {}
    for field in fields:
        if field not in excluded and clean_name(field):
            by_key.setdefault(key_of(field), field)
    keys = dict.fromkeys(key_of(name) for name in wanted)
    return [by_key[key] for key in keys if key in by_key][:CANDIDATES_SHOWN]


def shared_keys(fields):
    return {concept: candidates(fields, wanted, NOT_EVENT_IDS if concept == "event id" else ()) for concept, wanted in SHARED_KEYS.items()}


def discover(adapter):
    try:
        return adapter.discover_schema(), None
    except Exception as error:
        return None, f"{type(error).__name__}: {error}"


def probe(adapter, contract=None, sample_query=None, window="24h", now=None):
    now = now or datetime.now(timezone.utc)
    span = parse_duration(window)
    if span <= timedelta(0):
        raise ValueError(f"--window {window!r}: use a positive duration such as 24h")
    schema, schema_error = discover(adapter)
    writes = check_writes_refused(adapter)
    problems, notes, rows, queries = [], [], [], {"sample": None, "contract_example": None}
    if schema_error:
        problems.append(f"discover_schema failed: {schema_error}")
    if not writes["passed"]:
        problems.append(f"the read-only guard accepted write queries: {writes['accepted']}")
    example = example_query(contract) if contract is not None else None
    if contract is not None and example is None:
        notes.append("the contract has no filled-in Example: `query` line to check")
    for label, expr in (("sample", sample_query), ("contract_example", example)):
        if expr is None:
            continue
        queries[label], found = run_query(adapter, expr, now - span, now)
        rows += found
        more_problems, more_notes = query_findings(label.replace("_", " "), queries[label])
        problems += more_problems
        notes += more_notes
    if schema is None and not schema_error and sample_query is None:
        notes.append("the adapter lists no schema; pass --sample-query to read field names from real rows")
    fields, modules = merge_facts(schema, rows)
    if schema is not None and not fields:
        notes.append('the schema has no readable "fields"; expected {"fields": [...], "modules": {"<module>": ["<event type>"]}}')
    return {
        "ok": not problems, "adapter": type(adapter).__name__, "dialect": adapter.dialect, "max_rows": adapter.max_rows,
        "window": [iso(now - span), iso(now)], "read_only": writes, "schema_discovered": schema is not None, "fields": fields, "modules": modules,
        "event_type_fields": candidates(fields, EVENT_TYPE_FIELDS), "timestamp_fields": [f for f in adapter.timestamp_fields if f in fields],
        "shared_keys": shared_keys(fields), **queries, "problems": problems, "notes": notes,
    }


def working_example(report):
    for label in ("contract_example", "sample"):
        query = report[label]
        if query and not query["error"] and "`" not in query["query"] and "\n" not in query["query"]:
            return query["query"]
    return None


def module_rows(report):
    kind = report["event_type_fields"][0] if report["event_type_fields"] else "{{field}}"
    rows = []
    for module in clean_names(report["modules"], MAX_MODULES):
        actions = ", ".join(clean_names(report["modules"].get(module, []), MAX_ACTIONS)) or "{{event types}}"
        rows.append(f"| {module} | {{{{one phrase}}}} | {kind} | {actions} |")
    return rows


def key_row(line, shared):
    cells = line.split("|")
    concept = next((name for name in shared if cells[1].strip().startswith(name)), None)
    if concept is None or not shared[concept]:
        return line
    cells[2] = f" {', '.join(shared[concept])} "
    return "|".join(cells)


def fill_line(line, start, value):
    return PLACEHOLDER.sub(lambda _: value, line, count=1) if value and line.startswith(start) else line


def draft_contract(template, report):
    dialect = " ".join(report["dialect"].split())
    stamp = next(iter(report["timestamp_fields"]), None)
    lines = []
    for line in template.splitlines():
        if line.startswith(MODULE_ROW):
            lines += module_rows(report) or [line]
            continue
        line = key_row(line, report["shared_keys"]) if line.startswith("| ") and line.count("|") == 4 else line
        for start, value in (("- Dialect:", dialect), ("- Row cap:", str(report["max_rows"])), ("- Example:", working_example(report)),
                             ("- Timestamps are UTC", stamp)):
            line = fill_line(line, start, value)
        lines.append(line)
    return "\n".join(lines) + "\n"


def describe_query(label, query):
    if query["error"]:
        return f"{label}: ERROR {query['error']}"
    timed = {True: "all timed", False: f"{query['untimed_rows']} untimed", None: "timestamps not checked"}[query["timed"]]
    return f"{label}: {query['rows']} row(s), {timed}, clamped to the clock: {'yes' if query['clamped'] else 'no'}"


def render(report):
    lines = [f"adapter: {report['adapter']}  row cap: {report['max_rows']}  window: {report['window'][0]} .. {report['window'][1]}",
             f"dialect: {' '.join(report['dialect'].split()) or '(not stated)'}",
             f"read-only guard: {'refused every write query' if report['read_only']['passed'] else 'ACCEPTED A WRITE QUERY'}",
             f"schema: {len(report['fields'])} field(s), {len(report['modules'])} module(s)"]
    lines += [f"  {module}: {', '.join(actions[:8])}{' ...' if len(actions) > 8 else ''}" for module, actions in report["modules"].items()]
    lines += [f"  {concept}: {', '.join(found)}" for concept, found in report["shared_keys"].items() if found]
    lines += [describe_query(label.replace("_", " "), report[label]) for label in ("sample", "contract_example") if report[label]]
    lines += [f"note: {text}" for text in report["notes"]] + [f"PROBLEM: {text}" for text in report["problems"]]
    if report.get("contract_written"):
        lines.append(f"draft contract written to {report['contract_written']}: check every candidate field and fill in each {{{{...}}}}")
    lines.append("probe passed" if report["ok"] else "probe FAILED")
    return "\n".join(lines)
