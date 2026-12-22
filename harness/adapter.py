import bisect
import importlib
import json
import re

from .clock import TimeSpecError, iso, parse_time
from .query import DIALECT, IndexedRow, QueryError, execute, flatten

WRITE_PATTERNS = (
    r"\|\s*(delete|outputlookup|outputcsv|collect|sendemail|sendalert|mcollect|meventcollect|tscollect|dbxoutput|script|run)\b",
    r"(^|\s)\.(set|append|drop|delete|ingest|create|alter|rename|purge|set-or-append|set-or-replace)\b",
    r"_delete_by_query|_update_by_query|_bulk\b|_reindex\b",
    r"\b(writeJson|createEvents)\b",
    r"(?i)^\s*(insert|update|delete|drop|alter|create|truncate|merge|grant|revoke)\b",
)
AGGREGATE_PATTERN = re.compile(
    r"(?i)\b(groupBy|stats|eventstats|streamstats|summarize|timechart|chart|top|rare|count\s*\(|distinct|STATS\s+|aggs|terms)\b"
)
TIMESTAMP_FIELDS = ("@timestamp", "timestamp", "_time", "time", "TimeGenerated", "event.created")


class AdapterError(ValueError):
    pass


class Exclusion:
    def __init__(self, values, after, field="event.action"):
        self.values = {str(v) for v in values}
        self.after = parse_time(after)
        self.field = field

    def hides(self, moment, row):
        return moment > self.after and str(row.get(self.field)) in self.values

    def describe(self):
        return {"field": self.field, "values": sorted(self.values), "after": iso(self.after)}


class SIEMAdapter:
    name = "siem"
    dialect = ""
    max_rows = 50
    supports_exclusion = False
    write_patterns = WRITE_PATTERNS
    timestamp_fields = TIMESTAMP_FIELDS

    def __init__(self, max_rows=None, **options):
        if max_rows is not None:
            self.max_rows = int(max_rows)
        self.options = options

    def query(self, expr, start, end, limit):
        raise NotImplementedError("subclass SIEMAdapter and implement query(expr, start, end, limit)")

    def discover_schema(self):
        return None

    def check_read_only(self, expr):
        for pattern in self.write_patterns:
            if re.search(pattern, expr):
                raise AdapterError(f"refused: the query looks like a write or side-effect operation ({pattern})")

    def guarded_query(self, expr, start, end, as_of, limit=None, exclude=None):
        if exclude is not None and not self.supports_exclusion:
            raise AdapterError(f"{type(self).__name__} cannot hide events before a query runs; exclusion needs an adapter with supports_exclusion")
        expr = str(expr or "").strip()
        if not expr:
            raise AdapterError("empty query")
        self.check_read_only(expr)
        start, end, as_of = parse_time(start), parse_time(end), parse_time(as_of)
        clamped = end > as_of
        if clamped:
            end = as_of
        if start >= as_of:
            raise AdapterError(f"refused: window starts at {iso(start)}, at or after the investigation clock as_of={iso(as_of)}; nothing later is visible")
        if start >= end:
            raise AdapterError(f"empty window: start {iso(start)} is not before end {iso(end)}")
        cap = min(int(limit or self.max_rows), self.max_rows)
        raw = self.query(expr, start, end, cap + 1) if exclude is None else self.query(expr, start, end, cap + 1, exclude=exclude)
        result = normalize(raw, expr)
        rows, hidden, untimed = [], 0, 0
        for row in result["rows"]:
            moment = self.row_time(row)
            if moment is None and not result["aggregated"]:
                untimed += 1
            if moment is not None and moment > as_of:
                hidden += 1
                continue
            rows.append(row)
        truncated = result["truncated"] or len(rows) > cap
        total = result["total_hint"]
        if total is None and not truncated:
            total = len(rows)
        return {
            "rows": rows[:cap],
            "truncated": truncated,
            "total_hint": total,
            "aggregated": result["aggregated"],
            "clamped": clamped,
            "future_rows_dropped": hidden,
            "untimed_rows": untimed,
            "window": [iso(start), iso(end)],
        }

    def row_time(self, row):
        if not isinstance(row, dict):
            return None
        for field in self.timestamp_fields:
            if row.get(field) not in (None, ""):
                try:
                    return parse_time(row[field])
                except (TimeSpecError, ValueError, OverflowError, OSError):
                    return None
        return None


def normalize(raw, expr):
    if isinstance(raw, list):
        raw = {"rows": raw}
    if not isinstance(raw, dict) or not isinstance(raw.get("rows"), list):
        raise AdapterError("adapter.query must return a list of rows or {'rows': [...], 'truncated': bool, 'total_hint': int|None}")
    rows = [r if isinstance(r, dict) else {"value": r} for r in raw["rows"]]
    aggregated = raw.get("aggregated")
    if aggregated is None:
        aggregated = bool(AGGREGATE_PATTERN.search(expr))
    return {"rows": rows, "truncated": bool(raw.get("truncated")), "total_hint": raw.get("total_hint"), "aggregated": bool(aggregated)}


class JsonlReplayAdapter(SIEMAdapter):
    name = "jsonl"
    dialect = DIALECT
    supports_exclusion = True

    def __init__(self, path=None, events=None, timestamp_field="@timestamp", **options):
        super().__init__(**options)
        self.timestamp_field = timestamp_field
        loaded = list(events or [])
        if path:
            with open(path, encoding="utf-8") as handle:
                loaded += [json.loads(line) for line in handle if line.strip()]
        self.events = []
        for event in loaded:
            row = IndexedRow(flatten(event))
            if row.get(timestamp_field) in (None, ""):
                raise AdapterError(f"event without {timestamp_field}: {json.dumps(event)[:200]}")
            self.events.append((parse_time(row[timestamp_field]), row))
        self.events.sort(key=lambda pair: pair[0])
        self.moments = [moment for moment, _ in self.events]

    def query(self, expr, start, end, limit, exclude=None):
        first, last = bisect.bisect_left(self.moments, start), bisect.bisect_right(self.moments, end)
        window = [row for moment, row in self.events[first:last] if exclude is None or not exclude.hides(moment, row)]
        try:
            rows, aggregated = execute(window, expr, self.timestamp_field)
        except QueryError as error:
            raise AdapterError(str(error))
        return {"rows": rows[:limit], "truncated": len(rows) > limit, "total_hint": len(rows), "aggregated": aggregated}

    def discover_schema(self):
        fields, modules = {}, {}
        for _, row in self.events:
            for key in row:
                fields[key] = fields.get(key, 0) + 1
            module = str(row.get("module") or row.get("event.module") or "unknown")
            action = row.get("event.action") or row.get("event.type") or row.get("event.category")
            if action is not None:
                modules.setdefault(module, set()).add(str(action))
        return {
            "events": len(self.events),
            "fields": dict(sorted(fields.items())),
            "modules": {k: sorted(v) for k, v in sorted(modules.items())},
            "first": iso(self.events[0][0]) if self.events else None,
            "last": iso(self.events[-1][0]) if self.events else None,
        }


class MockSIEMAdapter(SIEMAdapter):
    name = "mock"
    dialect = "Any text. The mock adapter returns canned rows for each query it is given."

    def __init__(self, responses=None, default=None, **options):
        super().__init__(**options)
        self.responses = responses or {}
        self.default = default if default is not None else []
        self.calls = []

    def query(self, expr, start, end, limit):
        self.calls.append({"expr": expr, "start": start, "end": end, "limit": limit})
        if callable(self.responses):
            return self.responses(expr, start, end, limit)
        for needle, rows in self.responses.items():
            if needle in expr:
                return rows
        return self.default


def load_adapter(spec, options=None):
    options = dict(options or {})
    if spec == "mock":
        return MockSIEMAdapter(**options)
    if spec.startswith("jsonl:"):
        return JsonlReplayAdapter(path=spec[len("jsonl:"):], **options)
    if ":" not in spec:
        raise AdapterError(f"adapter {spec!r}: use mock, jsonl:<events.jsonl>, or <module.path>:<ClassName>")
    module_name, class_name = spec.rsplit(":", 1)
    try:
        module = importlib.import_module(module_name)
    except ImportError as error:
        raise AdapterError(f"cannot import adapter module {module_name!r}: {error}")
    cls = getattr(module, class_name, None)
    if not (isinstance(cls, type) and issubclass(cls, SIEMAdapter)):
        raise AdapterError(f"{spec}: {class_name} is not a SIEMAdapter subclass")
    return cls(**options)
