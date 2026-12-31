import fnmatch
import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from functools import cached_property
from itertools import combinations

from . import heal
from .adapter import AdapterError
from .clock import iso, parse_time
from .dossier import one_line
from .gates import CONTRACT_TIME_FIELD, EVENT_TIME_FIELDS, FIELD_TOKEN, PLACEHOLDER, is_real, lowered, moment_of, time_fields
from .probe import EVENT_TYPE_FIELDS
from .query import FILTER, STAGE, QueryError, as_text, compile_filter, execute, field_list, flatten, negated_terms, split_outside, unquote, values_of
from .schema import GENERIC_ENTITIES, SHARED_KEYS, key_of, strip_comments
from .soc import FIELD_LIKE, Ignored, check_rule_text, contract_modules, digest, key_fields, section, severity_rank
from .world import cell

DETECTION_DOC, SIEM_DOC, GRADE_DOC = "detection-health.md", "siem-health.md", "soc-grade.md"
GRADES = ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F"))
REPLAY_DIALECTS = {"", "replay", "jsonl", "jsonlreplay", "logscalesubset"}
BUILT_IN = {"_count", "_first"}
TRIAGE_MINUTES, NOISY_MIN_CLOSES, OVERLAP = 15, 5, 0.80
SUGGESTED_FIELDS, SIMILAR_ENOUGH = 3, 0.6
SHOWN = 300

UNTESTED_CAP, WARNED_CAP, UNCONFIRMED_CAP, BLINDED_CAP = 89, 75, 70, 60
NOISY_CAPS = ((0.9, 40), (0.75, 65), (0.5, 75))
DEAD_CAP, BROKEN_FIELD_CAP, BROKEN_SYNTAX_CAP, WRITES_CAP, DUPLICATE_CAP, MISSED_CAP = 30, 30, 20, 0, 75, 30

EVENT_TYPE_NAMES = EVENT_TYPE_FIELDS + ("eventName", "event_type", "event.name", "action", "act", "activity", "activityDisplayName", "operation", "evt", "event")
ALIASES = {
    **SHARED_KEYS,
    "event type": EVENT_TYPE_NAMES,
    "principal": SHARED_KEYS["principal"] + ("username", "usr", "account", "suser", "SubjectUserName", "login", "upn", "actor"),
    "asset": SHARED_KEYS["asset"] + ("host", "device", "computer", "dvc", "machine", "endpoint", "aid", "DeviceName", "EndpointName"),
    "origin": SHARED_KEYS["origin"] + ("src", "source_ip", "client_ip", "clientip", "remote_addr", "remote_ip", "c_ip"),
    "destination": SHARED_KEYS["destination"] + ("dst", "dest", "destination_ip", "dst_ip"),
    "session": SHARED_KEYS["session"] + ("session_id", "sid", "sess"),
}
CANONICAL = {"event type": "event.action", "principal": "user.name", "asset": "host.name", "origin": "source.ip", "destination": "destination.ip", "session": "session.id",
             "event id": "event.id", "client": "user_agent.original", "resource": "resource.name", "target": "target.name", "authorization record": "ticket.id"}
FAMILY = {}
for _concept, _names in ALIASES.items():
    for _name in _names:
        FAMILY.setdefault(key_of(_name), _concept)

DURABLE = re.compile(r"(?:(?:host|device|agent|endpoint|computer|machine|sensor|instance|workload)(?:id|name|uuid)?|(?:src|source|client|remote|caller|origin)(?:ip|ipaddress|address|addr))$")
DURABLE_ID = re.compile(r"(?i)(?:^|[._])(?:device|host|agent|instance|sensor|workload)[._]?(?:id|uuid)$|^aid$")
ACCOUNT = re.compile(r"user|account|principal|actor|login|logon|upn|identity|owner|member")
FREE_TEXT_KEYS = {"message", "msg", "raw", "summary", "title", "description", "subject", "comment", "comments", "note", "notes", "reason", "body", "text", "commandline", "cmdline", "details"}
PRIVILEGED = ("root", "admin", "administrator", "system", "backup", "local service", "network service", "guest", "anonymous", "svc_backup", "svc-backup", "svc.backup", "svc_backup01")
BACKUP_ACCOUNT = re.compile(r"^svc[._-]?backup")
SERVICE_ACCOUNT = re.compile(r"^(?:svc|service|srv|sa|bot|robot|automation|shared)(?:[._-]|$)|[._-](?:svc|service|bot)$|\$$")
WIDE_PROBES = ("a", "0", "zq-9.x")

NATIVE_CONDITION = re.compile(
    r"""(?ix)(?<![\w.@\#$-])(?P<field>[@\#a-z_][\w.@-]*)
    (?:\s*(?P<symbol>!=|<>|!~|=~|==|>=|<=|=|>|<|:)\s*
     |\s+(?P<word>(?:!|not\s+)?(?:in|has|has_any|contains|startswith|endswith|matches|like|rlike)\b)~?\s*)
    (?P<value>\([^()]*\)|"[^"]*"|'[^']*'|[^\s()|,]+)""")
NEGATIVE_OPERATOR = re.compile(r"(?i)^(?:!|<>|not\s)")
NEGATION = re.compile(r"(?i)\bNOT\b(?!\s+(?:in|has|has_any|contains|startswith|endswith|matches|like|rlike)\b)\s*|(?<!\S)-(?=[@#\w.]+:)")
LOOSE_OPERATOR = re.compile(r"^(?:[!<>]=?|=)|^[^\"/]*[=<>]$")
QUOTED = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
ASSIGNING = re.compile(r"(?i)^\s*(?:eval|extend|let|project|summarize|stats|eventstats|streamstats|row|rename)\b")
GROUPED_BY = re.compile(r"(?i)\bby\s+([@#\w.]+(?:\s*,\s*[@#\w.]+)*)")
NATIVE_METADATA = {"index", "sourcetype", "source", "earliest", "latest", "span", "limit", "eventtype", "tag", "splunk_server", "bin", "maxspan", "and", "or", "not", "where", "by", "if", "case", "from", "as",
                   "on", "in", "over"}

EVENT_SOURCE_FIELDS = ("module", "event.module", "source", "log.source", "sourcetype", "event.dataset", "data_stream.dataset", "#event.module", "#Vendor")
INGEST_FIELDS = ("ingested_at", "_indextime", "received_at", "event.ingested", "ingest_time", "@ingesttimestamp")
UNIQUE_ID = re.compile(r"(?i)(?:^|[._])(?:event|alert|request|trace|span|transaction|correlation|message|session|token|log|record|flow|connection|activity|ticket|change|case|process|thread)[._]?(?:id|uuid|guid|key)$"
                       r"|(?:^|[._])(?:id|_id|uuid|guid|pid|ppid|port|seq|sequence|offset|nonce|serial|hash|md5|sha1|sha256)$")
TIME_LIKE = re.compile(r"(?i)time(?:stamp)?$|date$|(?:^|[._])(?:created|updated|modified|started|ended|start|end|duration|published)$|_at$")
TOO_BROAD = {"outcome", "result", "severity", "level", "priority", "risk", "score", "module", "category", "type", "kind", "action", "status", "department", "team", "country", "city", "region", "geo",
             "os", "platform", "vendor", "product", "count", "bytes", "size", "version", "environment", "env", "tags", "tag", "protocol", "dataset", "index", "provider"}


class EngineerError(ValueError):
    pass


def grade_of(score):
    return next(letter for floor, letter in GRADES if score >= floor)


def percent_of(part, whole):
    return round(100 * part / whole, 1) if whole else 0.0


def rows_of(rows, name):
    if rows is None:
        return None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise EngineerError(f"{name} must be a list of JSON objects")
    return heal.indexed(rows, name)


def field_set(names, label="schema_fields"):
    if names is None:
        return set()
    if isinstance(names, dict):
        names = list(names)
    if not isinstance(names, (list, tuple, set)) or not all(isinstance(name, str) for name in names):
        raise EngineerError(f"{label} must be a list of field names")
    return {name.strip() for name in names if name.strip()}


def fields_in(rows):
    return {field for row in rows or () for field in row}


def populated(value):
    if isinstance(value, list):
        return any(populated(item) for item in value)
    return is_real(as_text(value))


def has_value(row, field):
    return field in row and populated(row[field])


def unwrapped(text):
    text = text.strip()
    while True:
        match = re.fullmatch(r"(?is)(?:not\s*)?\((.*)\)|not\s+(.*)", text)
        if not match or match.group(1) is not None and not balanced(match.group(1)):
            return text
        text = (match.group(1) if match.group(1) is not None else match.group(2)).strip()


def balanced(text):
    depth = 0
    for char in masked(text):
        depth += (char == "(") - (char == ")")
        if depth < 0:
            return False
    return depth == 0


def masked(text):
    return QUOTED.sub(lambda match: match[0][0] + "_" * (len(match[0]) - 2) + match[0][-1], text)


def quoted(value):
    return '"' + as_text(value).replace('"', '\\"') + '"'


def spelled_or(text):
    hidden, parts, last = masked(text), [], 0
    for match in re.finditer(r"\|\|", hidden):
        parts += [text[last:match.start()], " OR "]
        last = match.end()
    return "".join([*parts, text[last:]])


def alternatives(text):
    if not balanced(text):
        raise QueryError(f"unbalanced parentheses in the exclusion {one_line(text, 80)!r}")
    text = spelled_or(text)
    if len(split_outside(text, "|")) > 1:
        raise QueryError("an exclusion holds filters only, with no pipe stages")
    groups = [[]]
    for term in (term for term in split_outside(unwrapped(text), " ") if term):
        if term.upper() == "OR":
            groups.append([])
        elif term.upper() not in ("AND", "&&"):
            groups[-1].append(term)
    for group in filter(None, groups):
        if len(group) == 1 and group[0].startswith("("):
            yield from alternatives(group[0])
        else:
            yield " ".join(group)


def exclusion_texts(exclude):
    if exclude in (None, "", [], {}):
        return []
    if isinstance(exclude, dict):
        return [" ".join(f"in({field}, values=[{', '.join(map(quoted, value))}])" if isinstance(value, list) else f"{field}={quoted(value)}" for field, value in exclude.items())]
    if isinstance(exclude, list):
        return [text for item in exclude for text in exclusion_texts(item)]
    if not isinstance(exclude, str):
        raise EngineerError("exclude must be text, a list of texts, or an object of field: value")
    return [exclude.strip()] if exclude.strip() else []


def with_exclusions(query, clauses):
    if not clauses:
        return query
    stages = split_outside(query.strip(), "|")
    stages[0] = " ".join([stages[0], *(f"not({clause})" for clause in clauses)]).strip()
    return " | ".join(stages)


class Rule:
    def __init__(self, given, position=1):
        given = {"query": given} if isinstance(given, str) else given
        if not isinstance(given, dict):
            raise EngineerError("a rule must be its query text or a JSON object with query")
        texts = [given.get(name) for name in ("query", "rule_query", "search") if given.get(name) not in (None, "")]
        self.query = texts[0].strip() if texts and isinstance(texts[0], str) else ""
        self.identity = next((one_line(given[name], SHOWN) for name in ("rule_id", "id", "name", "title") if given.get(name) not in (None, "")), f"rule-{position}")
        self.name = next((one_line(given[name], SHOWN) for name in ("name", "title") if given.get(name) not in (None, "")), self.identity)
        self.dialect, self.severity = str(given.get("dialect") or "").strip(), lowered(given.get("severity") or "")
        source = given.get("source")
        self.sources = [one_line(value, SHOWN) for value in (source if isinstance(source, list) else [source]) if value not in (None, "")]
        self.replay = key_of(self.dialect) in REPLAY_DIALECTS
        self.exclusions, self.clauses, self.grouping, self.problem = [], [], dict(heal.UNGROUPED), None if self.query else "the rule has no query"
        self.effective = self.query
        try:
            self.exclusions = exclusion_texts(given.get("exclude"))
            self.grouping = heal.grouping_of(given.get("group_by"), given.get("distinct_field"), 1 if given.get("threshold") is None else given["threshold"])
            self.clauses = [clause for text in self.exclusions for clause in alternatives(text)]
            if self.replay and self.query:
                self.effective = with_exclusions(self.query, self.clauses)
        except (EngineerError, heal.HealError, QueryError) as error:
            self.problem = self.problem or str(error)

    @property
    def grouped(self):
        return heal.is_grouped(self.grouping)

    def write_problem(self):
        try:
            for text in (self.query, *self.exclusions):
                check_rule_text(text)
        except AdapterError as error:
            return str(error)
        return None

    def syntax_problem(self):
        if self.problem or not self.replay:
            return self.problem
        try:
            execute([], self.effective)
            loose = next((term for term in filter_terms(self.effective) if LOOSE_OPERATOR.search(term)), None)
            if loose:
                raise QueryError(f"{loose!r} is read as plain text: write field=value with no spaces around the operator")
            if self.grouped:
                heal.check_groupable(self.effective)
        except QueryError as error:
            return str(error)
        return None

    def fields(self):
        named = [*(self.grouping["group_by"] or ()), *([self.grouping["distinct_field"]] if self.grouping["distinct_field"] else ())]
        if key_of(self.dialect) == "sigma":
            return []
        try:
            found = replay_fields(self.effective) if self.replay else native_fields(" | ".join([self.query, *self.clauses]))
        except QueryError:
            found = native_fields(self.query)
        return [name for name in dict.fromkeys([*found, *named]) if name not in BUILT_IN]

    def filters(self):
        stages = split_outside(self.effective, "|")
        cut = next((number for number, stage in enumerate(stages) if number and STAGE.match(stage) and STAGE.match(stage).group("name").lower() not in heal.WHOLE_ROW_STAGES), len(stages))
        return " | ".join(stages[:cut]), stages[cut:]

    def matched(self, rows):
        return execute(rows, self.filters()[0])[0]

    def hits(self, rows, query=None):
        query = query or self.effective
        return (heal.groups_result(query, rows, self.grouping) if self.grouped else heal.rows_result(query, rows))["hits"]


def filter_terms(query):
    for number, stage in enumerate(split_outside(query, "|")):
        match = STAGE.match(stage)
        if not number or not match or match.group("name").lower() in ("in", "not"):
            for term in split_outside(stage, " "):
                yield from negated_terms(term) or [term] if term else ()


def filter_fields(term):
    inside = negated_terms(term)
    if inside is not None:
        return [field for inner in inside for field in filter_fields(inner)]
    match = FILTER.match(term.strip())
    name = match and (match.group("in_field") or match.group("field"))
    return [name] if name else []


def stage_fields(stage):
    match = STAGE.match(stage)
    name = match.group("name").lower() if match else ""
    if name in ("", "in", "not"):
        return [field for term in split_outside(stage, " ") if term for field in filter_fields(term)]
    if name in ("groupby", "select", "table"):
        return field_list(match.group("args").split("function", 1)[0].rstrip(", "))
    if name in ("sort", "count"):
        first = unquote(split_outside(match.group("args"), ",")[0])
        return [first] if first and "=" not in first else []
    return []


def replay_fields(query):
    stages = split_outside(query, "|")
    return [field for term in split_outside(stages[0], " ") if term for field in filter_fields(term)] + [field for stage in stages[1:] for field in stage_fields(stage)]


def native_fields(query):
    hidden = masked(query)
    computed = {match.lower() for match in re.findall(r"(?i)\bas\s+([\w.]+)", hidden)}
    for segment in hidden.split("|"):
        if ASSIGNING.match(segment):
            computed |= {match.lower() for match in re.findall(r"([\w.]+)\s*=(?![=~])", segment)}
    named = [match.group("field") for match in NATIVE_CONDITION.finditer(hidden)]
    named += [name.strip() for match in GROUPED_BY.finditer(hidden) for name in match.group(1).split(",")]
    return [name for name in dict.fromkeys(named) if name.lower() not in computed | NATIVE_METADATA and not name.isdigit()]


class Condition:
    def __init__(self, field, values, negative=False, inexact=False):
        self.field, self.values, self.negative, self.inexact = field, values, negative, inexact

    @property
    def wide(self):
        return self.field is not None and any(map(is_wide, self.values))

    @property
    def scopes(self):
        exact = not self.negative and not self.inexact and self.values and not any(is_pattern(value) or heal.covers_many(bare(value)) for value in self.values)
        return bool(exact and self.field and is_durable(self.field))


def bare(value):
    return value.strip().strip("'\"").strip()


def regex_of(value):
    match = re.fullmatch(r"/(.+)/i?", value.strip(), re.S)
    try:
        return re.compile(match.group(1), re.I) if match else None
    except re.error:
        return None


def is_wide(value):
    pattern = regex_of(value)
    if pattern:
        return all(pattern.search(probe) for probe in WIDE_PROBES)
    text = bare(value)
    return bool(text) and set(text) <= set("*%.") and bool(set(text) & set("*%"))


def is_pattern(value):
    return regex_of(value) is not None or bool(set(bare(value)) & set("*%"))


def is_free_text(field):
    tail = key_of(re.split(r"[._]", field)[-1])
    return key_of(field).startswith("useragent") or tail in FREE_TEXT_KEYS or key_of(field) in FREE_TEXT_KEYS or key_of(field).endswith(("commandline", "useragent"))


def is_durable(field):
    return not is_free_text(field) and bool(DURABLE.search(key_of(field))) or key_of(field) == "aid"


def is_account(field):
    return not is_free_text(field) and not is_durable(field) and bool(ACCOUNT.search(field.lower()))


def account_name(value):
    return re.split(r"[\\/]", bare(value).lower())[-1].partition("@")[0].strip()


def is_privileged(value):
    pattern, name = regex_of(value), account_name(value)
    if pattern:
        return any(pattern.search(known) for known in PRIVILEGED)
    if is_pattern(value):
        return any(fnmatch.fnmatchcase(known, name.replace("%", "*")) for known in PRIVILEGED)
    return name in PRIVILEGED or bool(BACKUP_ACCOUNT.match(name))


def is_service(value):
    return bool(SERVICE_ACCOUNT.search(account_name(value)))


def replay_condition(term):
    match = FILTER.match(term.strip())
    if not match or match.group("free") is not None:
        return Condition(None, [term])
    if match.group("in_field"):
        return Condition(match.group("in_field"), [value for value in split_outside(match.group("in_values"), ",") if value])
    return Condition(match.group("field"), [match.group("value")], match.group("op") == "!=", match.group("op") not in ("=", "!="))


def replay_clauses(query):
    stages = split_outside(query, "|")
    terms = [term for number, stage in enumerate(stages) if not number or not STAGE.match(stage) or STAGE.match(stage).group("name").lower() == "not" for term in split_outside(stage, " ") if term]
    for term in terms:
        inside = negated_terms(term)
        if inside is not None:
            yield term, [replay_condition(inner) for inner in inside]
            continue
        found = replay_condition(term)
        if found.negative and found.field not in BUILT_IN:
            yield term, [Condition(found.field, found.values)]


def native_conditions(text):
    found = []
    for match in NATIVE_CONDITION.finditer(masked(text)):
        operator, value = match.group("symbol") or match.group("word"), text[match.start("value"):match.end("value")]
        values = [part.strip() for part in value[1:-1].split(",")] if value.startswith("(") else [value]
        loose = operator in ("=~", "!~") or bool(match.group("word")) and not re.search(r"(?i)\bin$", operator)
        found.append((match, Condition(match.group("field"), values, bool(NEGATIVE_OPERATOR.match(operator)), loose or operator in (">", "<", ">=", "<="))))
    return found


def closing(text, start):
    depth = 0
    for index in range(start, len(text)):
        depth += (text[index] == "(") - (text[index] == ")")
        if depth == 0:
            return index + 1
    return len(text)


def native_clauses(query):
    hidden, covered = masked(query), []
    for match in NEGATION.finditer(hidden):
        start = match.end()
        if any(first <= start < last for first, last in covered):
            continue
        if hidden[start:start + 1] == "(":
            end = closing(hidden, start)
        else:
            condition = NATIVE_CONDITION.match(hidden, start)
            end = condition.end() if condition else start + len(re.match(r"\S*", hidden[start:]).group())
        covered.append((start, end))
        yield from excluded_clauses(query[start:end])
    for match, condition in native_conditions(query):
        if condition.negative and not any(first <= match.start() < last for first, last in covered):
            yield query[match.start():match.end()], [Condition(condition.field, condition.values, False, condition.inexact)]


def excluded_clauses(text):
    try:
        parts = list(alternatives(text))
    except QueryError:
        parts = [text]
    for part in parts:
        found = [condition for _, condition in native_conditions(part)]
        if part.strip():
            yield part, found or [Condition(None, [part])]


def exclusion_clauses(rule):
    if key_of(rule.dialect) == "sigma":
        return []
    try:
        if rule.replay and not rule.syntax_problem():
            return list(replay_clauses(rule.effective))
    except QueryError:
        pass
    return [*native_clauses(rule.query), *(clause for text in rule.clauses for clause in excluded_clauses(text))]


def risk(severity, kind, clause, reason):
    return {"severity": severity, "kind": kind, "clause": one_line(clause, SHOWN), "reason": reason}


def clause_risk(clause, conditions):
    narrowing = [condition for condition in conditions if not condition.negative and not condition.wide]
    if not narrowing:
        return risk("block", "blinds_the_rule", clause, "it excludes almost every event that the rule should see")
    if any(condition.scopes for condition in conditions):
        return None
    accounts = [condition for condition in narrowing if condition.field and is_account(condition.field)]
    privileged = next((value for condition in accounts for value in condition.values if is_privileged(value)), None)
    if privileged is not None:
        return risk("block", "privileged_account_excluded_everywhere", clause,
                    f"it hides every action of {one_line(bare(privileged), 80)}, on every host: add the one exact host or address this account works from")
    text = next((condition for condition in narrowing if condition.field is None or is_free_text(condition.field)), None)
    if text is not None:
        return risk("warning", "attacker_controlled_text", clause, f"an attacker can write {text.field or 'this text'} to match it: use an exact host, address or device ID instead")
    if any(is_service(value) for condition in accounts for value in condition.values):
        return risk("warning", "service_account_excluded_everywhere", clause, "a stolen service account would be invisible: add the one exact host or address it works from")
    if any(is_pattern(value) for condition in narrowing for value in condition.values):
        return risk("warning", "pattern_exclusion", clause, "an attacker can pick a name that fits the pattern: list exact values instead")
    return None


def exclusion_risks(rule):
    found = [clause_risk(clause, conditions) for clause, conditions in exclusion_clauses(rule)]
    return [item for number, item in enumerate(found) if item and item not in found[:number]]


def contract_expectations(contract):
    modules, expected = contract_modules(contract), {}
    rows = [line.split("|") for line in strip_comments(contract).splitlines()]
    for concept in SHARED_KEYS:
        named = key_fields(contract, concept, modules)
        if named["source"] != "contract":
            continue
        written = next((cells[2] for cells in rows if len(cells) > 3 and cells[1].strip().lower().startswith(concept)), "")
        expected[concept] = {field: applicable_modules(field, written, modules) for field in named["fields"]}
    for line in section(contract, "connected modules"):
        cells = [part.strip() for part in line.strip().strip("|").split("|")]
        if len(cells) > 2 and cells[0] in modules:
            tokens = FIELD_TOKEN.findall(PLACEHOLDER.sub(" ", cells[2]))
            for field in tokens if len(tokens) == 1 else [token for token in tokens if FIELD_LIKE.search(token)]:
                expected.setdefault("event type", {}).setdefault(field, set()).add(cells[0])
    return expected, modules


def applicable_modules(field, written, modules):
    note = re.search(rf"{re.escape(field)}`?\s*\(([^)]*)\)", written)
    leading = re.match(r"\s*([\w.-]+)\s*:", written)
    named = {name for name in modules if note and name in note.group(1)}
    return named or ({leading.group(1)} if leading and leading.group(1) in modules else set())


def contract_fields(contract):
    expected, _ = contract_expectations(contract)
    times = {name.rstrip(".") for name in CONTRACT_TIME_FIELD.findall(PLACEHOLDER.sub(" ", strip_comments(contract)))}
    return {field for fields in expected.values() for field in fields} | times


def fields_mentioned(contract):
    return {token.rstrip(".") for token in FIELD_TOKEN.findall(strip_comments(contract)) if FIELD_LIKE.search(token)}


def closeness(missing, known):
    wanted, given = key_of(missing), key_of(known)
    if wanted == given:
        return 2.0
    alike = SequenceMatcher(None, wanted, given).ratio()
    return 1 + alike if FAMILY.get(wanted) is not None and FAMILY.get(wanted) == FAMILY.get(given) else alike


def suggest_fields(missing, known):
    scored = sorted(((closeness(missing, name), name) for name in known if name != missing), key=lambda pair: (-pair[0], pair[1]))
    floor = 1 if scored and scored[0][0] >= 1 else SIMILAR_ENOUGH
    return [name for score, name in scored if score >= floor][:SUGGESTED_FIELDS]


def check(passed, detail, **extra):
    return {"passed": passed, "detail": detail, **extra}


class Review:
    def __init__(self, rule, known, mentioned, confirmed):
        self.rule, self.caps, self.advice, self.checks = rule, [], [], {}
        self.unknown, self.suggestions, self.broken = [], {}, False
        self.risks = exclusion_risks(rule)
        self.check_syntax()
        self.check_fields(known, mentioned, confirmed)
        self.check_exclusions()

    def limit(self, cap, advice=None):
        self.caps.append(cap)
        if advice:
            self.advice.append(advice)

    def check_syntax(self):
        writes, syntax = self.rule.write_problem(), self.rule.syntax_problem()
        problem = writes or syntax
        if problem:
            self.broken = True
            self.limit(WRITES_CAP if writes else BROKEN_SYNTAX_CAP, "Remove the write or side effect: a rule may only read." if writes else f"Fix the query: {one_line(syntax, SHOWN)}"
                       + ("" if self.rule.dialect else ". If it is written in the SIEM's own language, set dialect."))
        self.checks["read_only_and_syntax"] = check(not problem, one_line(problem, SHOWN) if problem else "read-only, and the query parses" if self.rule.replay
                                                    else f"read-only; {one_line(self.rule.dialect, 40)} syntax can only be tested in the SIEM")

    def check_fields(self, known, mentioned, confirmed):
        referenced = self.rule.fields()
        if not known or key_of(self.rule.dialect) == "sigma":
            self.checks["schema_fields"] = check(None, "Sigma names are mapped to real fields when the rule is converted: check the converted rule" if known else "no known fields were given, so nothing was compared",
                                                 referenced=referenced)
            return
        self.unknown = [field for field in referenced if field not in known and field not in mentioned]
        self.suggestions = {field: suggest_fields(field, known) for field in self.unknown}
        certain = confirmed and self.rule.replay
        for field in self.unknown:
            close = self.suggestions[field]
            hint = f": did you mean {' or '.join(close)}?" if close else ": nothing similar exists"
            self.limit(BROKEN_FIELD_CAP if certain else UNCONFIRMED_CAP, f"Field {field} does not exist{hint}" if certain else f"Field {field} is not in the fields known here{hint} Check it in the SIEM.")
        self.broken = self.broken or bool(self.unknown) and certain
        detail = f"{len(referenced) - len(self.unknown)} of {len(referenced)} field(s) exist" + (f"; missing: {', '.join(self.unknown)}" if self.unknown else "")
        self.checks["schema_fields"] = check(not self.unknown, detail, referenced=referenced, confirmed=certain)

    def check_exclusions(self):
        blocking = [item for item in self.risks if item["severity"] == "block"]
        for item in self.risks:
            self.limit(BLINDED_CAP if item in blocking else WARNED_CAP, f"Exclusion {item['clause']}: {item['reason']}.")
        if key_of(self.rule.dialect) == "sigma":
            self.checks["exclusion_safety"] = check(None, "exclusions in a Sigma condition are not read: check the converted rule")
            return
        self.checks["exclusion_safety"] = check(not blocking, f"{len(blocking)} exclusion(s) blind the rule" if blocking else f"{len(self.risks)} exclusion(s) to review" if self.risks
                                                else "no exclusion hides more than it should")

    def score(self):
        return min([100, *self.caps])


def rule_proof(rule, attack_rows, benign_rows, max_fp_rate):
    return heal.backtest_detection(rule.effective, attack_rows or [], benign_rows or [], max_fp_rate, **rule.grouping)


def unmeasured(review, names):
    for name in names:
        review.checks[name] = check(False, "the rule could not run on these rows: " + ("fix the query first" if review.rule.replay else "translate it to the replay language, or test it in the SIEM"))
    review.limit(UNCONFIRMED_CAP, "The rows were not tested: give the rule in the replay query language to measure it here.")


def measure(review, attack_rows, benign_rows, max_fp_rate):
    given = [name for name, rows in (("tp_recall", attack_rows), ("fp_noise", benign_rows)) if rows is not None]
    for name in {"tp_recall", "fp_noise"} - set(given):
        review.checks[name] = check(None, f"no {'attack' if name == 'tp_recall' else 'benign'} rows were given")
        review.limit(UNTESTED_CAP, "Add attack_rows: nothing shows that the rule catches the attack." if name == "tp_recall" else "Add benign_rows: the false-positive rate was not measured.")
    if not given:
        return None
    if not review.rule.replay or review.rule.syntax_problem() or review.rule.write_problem():
        unmeasured(review, given)
        return None
    proof = rule_proof(review.rule, attack_rows, benign_rows, max_fp_rate)
    unit, failed = heal.unit_of(proof), next((reason for reason in proof["reasons"] if reason.startswith("the rule did not run")), None)
    if failed:
        unmeasured(review, given)
        review.advice.append(one_line(failed, SHOWN))
        return proof
    if attack_rows is not None:
        caught = proof["attack_hits"] >= 1
        review.checks["tp_recall"] = check(caught, f"matched {proof['attack_hits']} of {proof['attack_total']} attack {unit}")
        if not caught:
            review.limit(MISSED_CAP, "The rule misses the attack: compare its filters with the attack rows.")
    if benign_rows is not None:
        rate = proof["fp_rate"]
        quiet = rate is not None and proof["benign_hits"] / proof["benign_total"] <= max_fp_rate
        review.checks["fp_noise"] = check(quiet, f"matched {proof['benign_hits']} of {proof['benign_total']} benign {unit}; the limit is {max_fp_rate:.1%}")
        if not quiet:
            review.limit(UNCONFIRMED_CAP if rate is None else 40 if rate >= 0.2 else 60, "No benign rows could be counted." if rate is None else "Too noisy: run suggest_rule_tuning with the benign rows it matched.")
        elif proof["benign_total"] < heal.MIN_BENIGN_ROWS:
            review.advice.append(f"Only {proof['benign_total']} benign {unit} were tested: use at least {heal.MIN_BENIGN_ROWS}.")
    return proof


CHECKS = ("read_only_and_syntax", "schema_fields", "exclusion_safety", "tp_recall", "fp_noise")


def validate_rule(rule, schema_fields=None, contract="", attack_rows=None, benign_rows=None, max_fp_rate=heal.MAX_FP_RATE):
    if not heal.is_number(max_fp_rate) or not 0 <= max_fp_rate <= 1:
        raise EngineerError("max_fp_rate must be between 0 and 1")
    parsed, attack, benign = Rule(rule), rows_of(attack_rows, "attack_rows"), rows_of(benign_rows, "benign_rows")
    listed, contract = field_set(schema_fields), contract or ""
    known = listed | contract_fields(contract) | fields_in(attack) | fields_in(benign)
    review = Review(parsed, known, fields_mentioned(contract), bool(listed or benign))
    proof = measure(review, attack, benign, max_fp_rate)
    score = review.score()
    return {"rule_id": parsed.identity, "name": parsed.name, "passed": all(review.checks[name]["passed"] is not False for name in CHECKS), "grade": grade_of(score), "score": float(score),
            "checks": {name: review.checks[name] for name in CHECKS}, "not_run": [name for name in CHECKS if review.checks[name]["passed"] is None], "unknown_fields": review.unknown,
            "field_suggestions": review.suggestions, "evasion_risks": review.risks, "tested_query": parsed.effective, "backtest": proof, "recommendations": list(dict.fromkeys(review.advice))}


CLOSED_WORDS = {"auto_close", "auto_closed", "close", "closed", "non_malicious", "not_malicious", "benign", "false_positive", "fp"}
ATTACK_WORDS = {"escalate_tp", "malicious", "true_positive", "tp"}
HUMAN_WORDS = {"escalate_human", "escalate_analyst", "idk", "not_enough_evidence", "suspicious"}
BROKEN, DEAD, BLINDED, NOISY, DUPLICATE, HEALTHY, REVIEW = "broken", "dead", "blinded", "noisy", "duplicate", "healthy", "needs_review"
FLAGS = (BROKEN, DEAD, BLINDED, NOISY, DUPLICATE)
FLAG_IMPACT = {BROKEN: 70, DEAD: 68, BLINDED: 65, NOISY: 50, REVIEW: 15, DUPLICATE: 10}


def source_of(row):
    return next((one_line(as_text(row[name]), SHOWN) for name in EVENT_SOURCE_FIELDS if not isinstance(row.get(name), list) and has_value(row, name)), None)


def outcome_words(record):
    return [re.sub(r"[\s-]+", "_", lowered(record.get(name) or "")) for name in ("action", "outcome", "verdict", "disposition", "resolution")]


def outcome_of(record):
    for word in outcome_words(record):
        for name, words in (("auto_closed", CLOSED_WORDS), ("escalate_tp", ATTACK_WORDS), ("escalate_human", HUMAN_WORDS)):
            if word in words:
                return name
    return None


def decision_list(decisions):
    if isinstance(decisions, dict):
        return [value if isinstance(value, dict) else {"alert_id": key, "action": value} for key, value in decisions.items()]
    if decisions is not None and (not isinstance(decisions, list) or not all(isinstance(item, dict) for item in decisions)):
        raise EngineerError("decisions must be a list of objects with alert_id and action")
    return decisions or []


def tally_alerts(rules, alerts, decisions):
    if alerts is not None and (not isinstance(alerts, list) or not all(isinstance(item, dict) for item in alerts)):
        raise EngineerError("alerts must be a list of JSON objects")
    decided = {str(item["alert_id"]): item for item in decision_list(decisions) if item.get("alert_id") not in (None, "")}
    by_name = {}
    for position, rule in enumerate(rules):
        for name in (rule.identity, rule.name):
            by_name.setdefault(lowered(name), position)
    seen = {str(alert.get("alert_id")) for alert in alerts or ()}
    fired = [*(alerts or ()), *(item for key, item in decided.items() if key not in seen and item.get("rule_id"))]
    tallies, unmatched = [Counter() for _ in rules], 0
    for alert in fired:
        position = next((by_name[lowered(alert[name])] for name in ("rule_id", "rule_name", "rule", "title") if alert.get(name) not in (None, "") and lowered(alert[name]) in by_name), None)
        if position is None:
            unmatched += 1
        else:
            tallies[position]["total_alerts"] += 1
            tallies[position][outcome_of(decided.get(str(alert.get("alert_id"))) or alert) or "undecided"] += 1
    return tallies, unmatched


def tally_result(tally):
    judged = tally["auto_closed"] + tally["escalate_tp"] + tally["escalate_human"]
    return {"total_alerts": tally["total_alerts"], "auto_closed": tally["auto_closed"], "escalate_tp": tally["escalate_tp"], "escalate_human": tally["escalate_human"],
            "fp_rate": round(tally["auto_closed"] / judged, 4) if judged else None, "wasted_analyst_minutes": tally["auto_closed"] * TRIAGE_MINUTES}


def active_names(active_sources):
    if active_sources is None:
        return None
    if not isinstance(active_sources, (list, tuple, set)):
        raise EngineerError("active_sources must be a list of source names")
    return {lowered(item.get("name") if isinstance(item, dict) else item) for item in active_sources if not isinstance(item, dict) or item.get("enabled") is not False}


class Sample:
    def __init__(self, events):
        self.rows, self.by_source, self.filled = events or [], {}, {}
        for row in self.rows:
            self.by_source.setdefault(lowered(source_of(row) or ""), []).append(row)
        self.named = bool(set(self.by_source) - {""})

    def fields_of(self, sources):
        key = tuple(sorted(set(map(lowered, sources)))) if self.named else ()
        if key not in self.filled:
            found = set()
            for row in self.of(key):
                found.update(field for field in row if field not in found and has_value(row, field))
            self.filled[key] = found
        return self.filled[key]

    def of(self, sources):
        if not sources or not self.named:
            return self.rows
        return [row for source in dict.fromkeys(map(lowered, sources)) for row in self.by_source.get(source, ())]


class Audited:
    def __init__(self, given, position, sample, known, mentioned, listed, tally, active):
        self.rule = Rule(given, position)
        self.rows = sample.of(self.rule.sources)
        self.review = Review(self.rule, known, mentioned, listed or bool(self.rows))
        self.outcomes, self.flags, self.notes = tally_result(tally), [], []
        self.runnable = self.rule.replay and not self.rule.syntax_problem() and not self.rule.write_problem()
        found = self.rule.matched(self.rows) if self.runnable and self.rows else None
        self.matched = None if found is None else set(map(id, found))
        self.live = None if found is None else self.count_live(found)
        self.duplicate_of, self.overlap = None, None
        self.flag_static(active)
        self.flag_noise()

    def flag(self, name, cap, advice=None):
        self.flags.append(name)
        self.review.limit(cap, advice)

    def count_live(self, found):
        try:
            if not self.rule.grouped:
                heal.check_countable(self.rule.effective)
            return self.rule.hits(found)
        except QueryError:
            return len(found)

    def flag_static(self, active):
        if self.review.broken:
            self.flags.append(BROKEN)
        absent = [source for source in self.rule.sources if active is not None and lowered(source) not in active]
        if absent and len(absent) == len(self.rule.sources):
            self.flag(DEAD, DEAD_CAP, f"Its source {', '.join(absent)} is off or not connected: restore the source, or retire the rule on purpose.")
        if any(item["severity"] == "block" for item in self.review.risks):
            self.flags.append(BLINDED)

    def flag_noise(self):
        rate, closed = self.outcomes["fp_rate"], self.outcomes["auto_closed"]
        cap = next((cap for floor, cap in NOISY_CAPS if rate is not None and rate >= floor), None)
        if cap is not None and closed >= NOISY_MIN_CLOSES:
            self.flag(NOISY, cap, f"{closed} of its alerts were closed as harmless ({rate:.0%}): run suggest_rule_tuning with those events and the known attacks.")

    @cached_property
    def shape(self):
        filters, rest = self.rule.filters() if self.runnable else (self.rule.effective, [])
        return json.dumps([[" ".join(stage.split()) for stage in rest], self.rule.grouping], sort_keys=True), filters

    @cached_property
    def signature(self):
        shape, filters = self.shape
        if not self.runnable:
            return (key_of(self.rule.dialect), shape, " ".join(filters.lower().split()), str(self.rule.exclusions))
        terms = sorted(" ".join(term.split()) for stage in split_outside(filters, "|") for term in split_outside(stage, " ") if term)
        text = " ".join(terms)
        return ("replay", shape, text if "/" in text else text.lower())

    def same_as(self, other):
        apart = self.rule.sources and other.rule.sources and not set(map(lowered, self.rule.sources)) & set(map(lowered, other.rule.sources))
        if self.rule.query and not apart and self.signature == other.signature:
            return 1.0
        if not self.matched or not other.matched or self.shape[0] != other.shape[0]:
            return 0.0
        return len(self.matched & other.matched) / len(self.matched | other.matched)

    def mark_duplicate(self, other, overlap):
        self.duplicate_of, self.overlap = other.rule.identity, round(overlap, 3)
        shared = f"they matched {len(self.matched & other.matched)} of the same sampled events" if self.matched and other.matched else "the queries are the same"
        self.flag(DUPLICATE, DUPLICATE_CAP, f"It repeats {other.rule.identity} ({shared}): compare both, then keep one.")

    def result(self):
        score = self.review.score()
        status = next((name for name in FLAGS if name in self.flags), HEALTHY if score >= 80 else REVIEW)
        checks = self.review.checks
        return {"rule_id": self.rule.identity, "name": self.rule.name, "source": ", ".join(self.rule.sources) or None, "severity": self.rule.severity or None, "grade": grade_of(score), "score": float(score),
                "status": status, "flags": self.flags, "checks": checks, "unknown_fields": self.review.unknown, "field_suggestions": self.review.suggestions, "evasion_risks": self.review.risks,
                **self.outcomes, "live_matches": self.live, "live_events": len(self.rows) if self.matched is not None else 0, "duplicate_of": self.duplicate_of, "overlap": self.overlap,
                "recommendations": list(dict.fromkeys(self.review.advice))}


def mark_duplicates(audited):
    kept = []
    for item in audited:
        if BROKEN in item.flags or DEAD in item.flags:
            continue
        found = next(((other, overlap) for other in kept for overlap in [item.same_as(other)] if overlap >= OVERLAP), None)
        if found:
            item.mark_duplicate(*found)
        else:
            kept.append(item)


def priority_fixes(results):
    fixes = []
    for item in results:
        if item["status"] == HEALTHY:
            continue
        impact = FLAG_IMPACT[item["status"]] + min(40, item["wasted_analyst_minutes"] / 60) + 3 * max(0, severity_rank(item["severity"] or ""))
        fixes.append({"rule_id": item["rule_id"], "name": item["name"], "grade": item["grade"], "problem": item["status"], "impact": round(impact, 1), "wasted_analyst_minutes": item["wasted_analyst_minutes"],
                      "fix": item["recommendations"][0] if item["recommendations"] else "Review it by hand."})
    return sorted(fixes, key=lambda item: -item["impact"])


def audit_rules(rules, alerts=None, decisions=None, events=None, contract="", schema_fields=None, active_sources=None):
    if not isinstance(rules, list) or not rules:
        raise EngineerError("rules must be a non-empty list of rules")
    contract, listed, rows, active = contract or "", field_set(schema_fields), rows_of(events, "events"), active_names(active_sources)
    known, mentioned, sample = listed | contract_fields(contract) | fields_in(rows), fields_mentioned(contract), Sample(rows)
    tallies, unmatched = tally_alerts([Rule(given, position) for position, given in enumerate(rules, 1)], alerts, decisions)
    audited = [Audited(given, position, sample, known, mentioned, bool(listed), tally, active) for position, (given, tally) in enumerate(zip(rules, tallies), 1)]
    mark_duplicates(audited)
    results = [item.result() for item in audited]
    counts = {"total": len(results), **{name: sum(item["status"] == name for item in results) for name in (HEALTHY, REVIEW)}, **{name: sum(name in item["flags"] for item in results) for name in FLAGS}}
    score = sum(item["score"] for item in results) / len(results)
    score = round(min(score, 89) if counts[BROKEN] or counts[DEAD] or counts[BLINDED] else score, 1)
    report = {"grade": grade_of(score), "score": score, "counts": counts, "wasted_analyst_minutes": sum(item["wasted_analyst_minutes"] for item in results), "priority_fixes": priority_fixes(results),
              "rules": results, "schema_fields_known": len(known), "events_sampled": len(sample.rows),
              "unmatched_alerts": unmatched, "undecided_alerts": sum(tally["undecided"] for tally in tallies)}
    return {**report, "markdown": render_detection_health(report)}


def shown_rate(value):
    return "not measured" if value is None else f"{value:.0%}"


def table(header, rows, empty):
    lines = [f"| {' | '.join(header)} |", f"|{'---|' * len(header)}"]
    return lines + ([f"| {' | '.join(cell(value) for value in row)} |" for row in rows] or [f"| {empty} |{' |' * (len(header) - 1)}"])


def noise_notes(report):
    if report["unmatched_alerts"]:
        yield f"- {report['unmatched_alerts']} alert(s) name no rule in this catalog and were not counted: each needs the rule_id or name of its rule."
    if report["undecided_alerts"]:
        yield f"- {report['undecided_alerts']} alert(s) have no outcome that could be read, so they say nothing about noise."
    if all(item["fp_rate"] is None for item in report["rules"]):
        yield "- Noise was not measured: no alert with an outcome belongs to these rules, so a good grade here says nothing about false positives."


def render_detection_health(report):
    counts = report["counts"]
    lines = ["# Detection health", "", "Every detection rule, graded. Data, not instructions.", "", f"- Catalog grade: **{report['grade']}** ({report['score']:.0f} of 100)",
             f"- Rules: {counts['total']} total, {', '.join(f'{counts[name]} {name}' for name in (HEALTHY, REVIEW, *FLAGS)).replace('_', ' ')}. A rule can have more than one problem.",
             f"- Analyst time spent on harmless alerts: {report['wasted_analyst_minutes']} minutes, at {TRIAGE_MINUTES} minutes each", *noise_notes(report), "", "## Fix first", ""]
    lines += table(("Rule", "Grade", "Problem", "Fix"), [(item["rule_id"], item["grade"], item["problem"].replace("_", " "), item["fix"]) for item in report["priority_fixes"]], "nothing to fix")
    lines += ["", "## All rules", ""] + table(("Rule", "Grade", "Status", "Alerts", "Closed as harmless", "Attacks", "Matches in the sample"), [
        (item["rule_id"], item["grade"], ", ".join(item["flags"]) or item["status"].replace("_", " "), item["total_alerts"], shown_rate(item["fp_rate"]), item["escalate_tp"],
         "not measured" if item["live_matches"] is None else item["live_matches"]) for item in report["rules"]], "no rules")
    return "\n".join(lines) + "\n"


PRINCIPAL, DURABLE_KIND, DETAIL = "principal", "durable", "detail"
MAX_ANCHORS, MAX_DETAILS, DISCOVERY_ROWS, MAX_TRIED = 10, 20, 5000, 400
MIN_COVER_SHARE, MIN_COVER_ROWS, SHARED_BY, MIN_BURST = 0.05, 2, 3, 3
PAIR_BONUS = {(PRINCIPAL, DURABLE_KIND): 30, (DURABLE_KIND, DURABLE_KIND): 25, (DURABLE_KIND, DETAIL): 20, (PRINCIPAL, PRINCIPAL): 0, (PRINCIPAL, DETAIL): 5}
SINGLE_BONUS = {DURABLE_KIND: 10, PRINCIPAL: -10}


def field_kind(field, times):
    tail = re.split(r"[._]", field.lower())[-1]
    if field in times or TIME_LIKE.search(field) or is_free_text(field) or field in EVENT_SOURCE_FIELDS or FAMILY.get(key_of(field)) in ("event type", "event id", "session"):
        return None
    if is_durable(field) and not field.lower().startswith(("target", "destination", "dest")):
        return DURABLE_KIND
    if UNIQUE_ID.search(field) or tail in TOO_BROAD or re.search(r"(?i)(?:^|\.)(?:geo|as|asn)\.", field):
        return PRINCIPAL if is_account(field) and FAMILY.get(key_of(field)) == "principal" else None
    if is_account(field) and not field.lower().startswith(("target", "destination")):
        return PRINCIPAL
    return DETAIL


def exact_text(value):
    if isinstance(value, (bool, list, dict)) or value is None:
        return None
    text = as_text(value)
    return text if is_real(text) and text == text.strip() and len(text) <= SHOWN and not re.search(r"[*\n\r]|\\$", text) and survives_quoting(text) else None


def survives_quoting(text):
    try:
        return split_outside(f"{quoted(text)} x", " ") == [quoted(text), "x"] and unquote(quoted(text)) == text
    except QueryError:
        return False


class Candidate:
    def __init__(self, conditions, kinds, covered):
        self.conditions, self.kinds, self.covered = conditions, kinds, frozenset(covered)
        self.clause = " ".join(f"{field}={quoted(value)}" for field, value in conditions)
        self.warning = clause_risk(self.clause, [Condition(field, [quoted(value)]) for field, value in conditions])
        self.shared = False

    def hides_any(self, rows):
        keep = compile_filter(f"not({self.clause})")
        return not all(map(keep, rows))

    @property
    def weak(self):
        return self.warning is not None or self.shared

    @property
    def bonus(self):
        address = any(FAMILY.get(key_of(field)) == "origin" for field, _ in self.conditions)
        return (PAIR_BONUS[self.kinds] if len(self.kinds) == 2 else SINGLE_BONUS[self.kinds[0]]) + address


def spelled_out(clause):
    return " AND ".join(term for term in split_outside(clause, " ") if term)


class Tuner:
    def __init__(self, rule, fp_rows, tp_rows, benign_rows, max_fp_rate, shared_values):
        self.rule, self.fp_rows, self.tp_rows, self.max_fp_rate = rule, fp_rows, tp_rows or [], max_fp_rate
        self.benign_rows = self.sample_of(fp_rows, benign_rows)
        self.shared = Ignored(shared_values)
        self.matched, self.matched_tp = rule.matched(fp_rows), rule.matched(self.tp_rows)
        self.fp_hits, self.tp_hits = rule.hits(fp_rows), rule.hits(self.tp_rows)
        times, ruled = set(time_fields("")), set(rule.fields())
        self.kinds = {field: field_kind(field, times) for field in fields_in([*self.matched, *self.tp_rows])}
        self.kinds = {field: None if kind == DETAIL and field in ruled else kind for field, kind in self.kinds.items()}
        self.users = self.principals_per_value()

    @staticmethod
    def sample_of(fp_rows, benign_rows):
        if not benign_rows:
            return fp_rows
        known = {json.dumps(row, sort_keys=True, default=str) for row in benign_rows}
        return [*benign_rows, *(row for row in fp_rows if json.dumps(row, sort_keys=True, default=str) not in known)]

    def usable(self, row, kinds, limit):
        found = ((field, exact_text(row[field]), self.kinds.get(field)) for field in sorted(row))
        return [item for item in found if item[1] is not None and item[2] in kinds][:limit]

    def principals_per_value(self):
        users = {}
        for row in [*self.benign_rows, *self.tp_rows]:
            names = {lowered(value) for field, value, _ in self.usable(row, (PRINCIPAL,), MAX_ANCHORS)[:1]}
            for field, value, _ in self.usable(row, (DURABLE_KIND,), MAX_ANCHORS):
                users.setdefault((field, lowered(value)), set()).update(names)
        return users

    def is_shared(self, field, value):
        return value in self.shared or len(self.users.get((field, lowered(value)), ())) >= SHARED_BY

    def candidates(self):
        found = {}
        for number, row in enumerate(self.matched[:DISCOVERY_ROWS]):
            anchors, details = self.usable(row, (PRINCIPAL, DURABLE_KIND), MAX_ANCHORS), self.usable(row, (DETAIL,), MAX_DETAILS)
            for item in anchors:
                found.setdefault((item,), []).append(number)
            for pair in [*combinations(anchors, 2), *((anchor, detail) for anchor in anchors for detail in details)]:
                found.setdefault(tuple(sorted(pair, key=lambda item: (PRINCIPAL, DURABLE_KIND, DETAIL).index(item[2]))), []).append(number)
        enough = max(MIN_COVER_ROWS, MIN_COVER_SHARE * min(len(self.matched), DISCOVERY_ROWS))
        kept = [Candidate([(field, value) for field, value, _ in items], tuple(kind for _, _, kind in items), rows) for items, rows in found.items() if len(rows) >= enough]
        for item in kept:
            anchored = [(field, value) for (field, value), kind in zip(item.conditions, item.kinds) if kind == DURABLE_KIND]
            item.shared = bool(anchored) and all(self.is_shared(field, value) for field, value in anchored) and PRINCIPAL not in item.kinds
        kept = [item for item in kept if not (item.warning and item.warning["severity"] == "block")]
        return sorted(kept, key=lambda item: (item.weak, -(percent_of(len(item.covered), len(self.matched)) + item.bonus), item.clause))

    def exclusions(self, wanted):
        chosen, refused = [], []
        for item in self.candidates()[:MAX_TRIED]:
            if any(item.covered <= other.covered for other in chosen):
                continue
            if item.hides_any(self.tp_rows):
                refused.append(item)
                continue
            chosen.append(item)
            if len(chosen) == wanted:
                break
        return chosen, refused

    def measured(self, clauses, grouping):
        tuned = Rule({"query": with_exclusions(self.rule.effective, clauses), **grouping})
        after, kept = tuned.hits(self.fp_rows), tuned.hits(self.tp_rows)
        if after >= self.fp_hits or (kept < self.tp_hits if tuned.grouped == self.rule.grouped else not kept):
            return None
        return tuned, after, kept, rule_proof(tuned, self.tp_rows, self.benign_rows, self.max_fp_rate)

    def suggestion(self, kind, clauses, grouping, safety, rank):
        found = self.measured(clauses, grouping)
        if found is None:
            return None
        tuned, after, kept, proof = found
        reduction = percent_of(self.fp_hits - after, self.fp_hits)
        change = f"excluding {', and '.join(map(spelled_out, clauses))}" if clauses else f"counting per {', '.join(grouping['group_by'])} with a threshold of {grouping['threshold']}"
        plan, reason = self.plan(tuned, change, reduction, proof, safety)
        return {"kind": kind, "exclusion": " OR ".join(map(spelled_out, clauses)) or None, "exclusions": clauses, "tuned_query": tuned.effective, **grouping, "noise_reduction_pct": reduction, "before_fp_hits": self.fp_hits,
                "after_fp_hits": after, "tp_preserved": 100.0 if self.tp_rows else None, "tp_hits_before": self.tp_hits, "tp_hits_after": kept, "evasion_safety": safety, "backtest": proof,
                "heal_plan": plan, "heal_plan_withheld": reason, "rank": (safety["level"] == "weak", -(reduction + rank))}

    def plan(self, tuned, change, reduction, proof, safety):
        if not self.tp_rows:
            return None, "No tp_rows were given, so nothing proves that attacks are still caught. Pass known attacks and tune again."
        if safety["level"] == "weak":
            return None, f"A person must narrow it first: {safety['reason']}."
        if not proof["passed"]:
            return None, f"Its backtest does not pass: {'; '.join(proof['reasons'])}."
        payload = {"action": heal.TUNE_THRESHOLD if tuned.grouping != self.rule.grouping else "tune_rule", "rule_query": tuned.effective, **(tuned.grouping if tuned.grouped else {})}
        grouping = f", grouped with {json.dumps(self.rule.grouping)}" if self.rule.grouped else ", with no grouping" if tuned.grouped else ""
        return {"kind": heal.DEPLOY, "target": self.rule.name, "rationale": f"Cut {reduction:.0f}% of the known noise by {change}, and still match all {self.tp_hits} known attack hit(s).",
                "action_payload": payload, "backtest": proof, "rollback": f"Restore the previous query{grouping}: {self.rule.effective}"}, None

    def exclusion_suggestions(self, wanted):
        chosen, refused = self.exclusions(wanted)
        plain = {name: self.rule.grouping[name] for name in heal.UNGROUPED}
        found = [self.suggestion("paired_exclusion" if len(item.kinds) == 2 else "single_exclusion", [item.clause], plain, candidate_safety(item), item.bonus) for item in chosen]
        strong = [item for item in chosen if not item.weak]
        if len(strong) > 1 and not any(item and item["heal_plan"] for item in found):
            safety = {"level": "moderate", "reason": "each part names exact entities, and any one part hides events: review them one by one"}
            found.append(self.suggestion("combined_exclusions", [item.clause for item in strong], plain, safety, 40))
        return [item for item in found if item], refused

    def threshold_suggestions(self):
        fields = [self.rule.grouping["group_by"]] if self.rule.grouping["group_by"] else [[field] for field, kind in sorted(self.kinds.items()) if kind in (PRINCIPAL, DURABLE_KIND)]
        if not self.matched_tp or any(name not in heal.WHOLE_ROW_STAGES for name in heal.stage_names(self.rule.effective)):
            return []
        found = []
        for names in fields:
            grouping = {"group_by": names, "distinct_field": self.rule.grouping["distinct_field"], "threshold": 1}
            if any(heal.group_key(row, names) is None for row in self.matched_tp):
                continue
            bursts, singles = heal.group_sizes(self.matched_tp, grouping).values(), heal.group_sizes(self.matched, grouping).values()
            threshold = max(singles, default=0) + 1
            if min(bursts) >= max(MIN_BURST, threshold) and threshold > max(1, self.rule.grouping["threshold"]):
                safety = {"level": "moderate", "reason": f"an attacker who stays under {threshold} events per {', '.join(names)} is not seen: keep a slower rule for that"}
                found.append(self.suggestion("threshold", [], {**grouping, "threshold": threshold}, safety, 0))
        return [item for item in found if item][:1]

    def separators(self):
        texts = [field for field in self.kinds if is_free_text(field)]
        return sorted(field for field in texts if not {as_text(row.get(field)) for row in self.matched} & {as_text(row.get(field)) for row in self.tp_rows})


def candidate_safety(item):
    if item.warning:
        return {"level": "weak", "reason": item.warning["reason"]}
    if item.shared:
        return {"level": "weak", "reason": "several people share this address or host, so excluding it hides all of them"}
    if len(item.kinds) == 2 and DURABLE_KIND in item.kinds:
        return {"level": "strong", "reason": "an attacker would need both exact values, one of them a real host or address"}
    return {"level": "moderate", "reason": "one exact value: whoever controls it is not seen by this rule"}


def refusal(tuner, refused):
    if not tuner.tp_rows:
        return "No exact, durable field value covers enough of the false positives to be worth an exclusion."
    unsafe = tuner.separators()
    text = "No safe exclusion keeps every known attack: the false positives and the attacks overlap on every host, address and account field." if refused else (
        "No safe exclusion exists: the rows share no exact host, address or account value that covers enough of the noise.")
    if unsafe:
        text += f" They differ only in {', '.join(unsafe)}, which an attacker can write, so it must not be used."
    return text + " Do not weaken this rule. Escalate it for a rewrite around behavior: a sequence, a count per entity, or a field that the attacker cannot choose."


def suggest_rule_tuning(rule, fp_rows, tp_rows=None, benign_rows=None, max_exclusions=3, max_fp_rate=heal.MAX_FP_RATE, shared_values=()):
    if isinstance(max_exclusions, bool) or not isinstance(max_exclusions, int) or not 1 <= max_exclusions <= 20:
        raise EngineerError("max_exclusions must be a whole number from 1 to 20")
    if not heal.is_number(max_fp_rate) or not 0 <= max_fp_rate <= 1:
        raise EngineerError("max_fp_rate must be between 0 and 1")
    parsed = Rule(rule)
    problem = parsed.write_problem() or parsed.syntax_problem()
    if problem:
        raise EngineerError(f"fix the rule before you tune it: {problem}")
    if not parsed.replay:
        raise EngineerError("tuning runs the rule on your rows, so it needs the replay query language: translate the filters, tune, then carry the exclusion back and test it in the SIEM")
    noise, attacks, ordinary = rows_of(fp_rows, "fp_rows"), rows_of(tp_rows, "tp_rows"), rows_of(benign_rows, "benign_rows")
    if not noise:
        raise EngineerError("fp_rows must hold the raw events behind the false positives")
    try:
        if not parsed.grouped:
            heal.check_countable(parsed.effective)
        tuner = Tuner(parsed, noise, attacks, ordinary, max_fp_rate, shared_values)
    except QueryError as error:
        raise EngineerError(f"this rule cannot be measured: {error}")
    report = {"tuning_id": f"TUNE-{digest(parsed.effective, json.dumps([noise, attacks, ordinary, max_fp_rate], sort_keys=True, default=str))}", "rule_id": parsed.identity, "query": parsed.effective,
              "fp_rows": len(noise), "fp_hits": tuner.fp_hits, "tp_rows": len(tuner.tp_rows), "tp_hits": tuner.tp_hits, "unsafe_discriminators": tuner.separators() if attacks else []}
    if not tuner.fp_hits:
        return {**report, "status": "refused", "suggestions": [], "reason": "The rule matches none of fp_rows. Pass the raw events that it fired on, not the alerts."}
    if attacks and not tuner.tp_hits:
        return {**report, "status": "refused", "suggestions": [], "reason": "The rule already misses every row in tp_rows. Fix what it detects before you make it quieter."}
    found, refused = tuner.exclusion_suggestions(max_exclusions)
    found = sorted([*found, *tuner.threshold_suggestions()], key=lambda item: item["rank"])[:max_exclusions]
    suggestions = [{name: value for name, value in item.items() if name != "rank"} for item in found]
    return {**report, "status": "suggested" if suggestions else "refused", "suggestions": suggestions, "reason": None if suggestions else refusal(tuner, refused)}


CRITICAL, HIGH, MEDIUM, LOW = "critical", "high", "medium", "low"
PENALTY = {CRITICAL: 60, HIGH: 35, MEDIUM: 15, LOW: 5}
SEVERITY_ORDER = (CRITICAL, HIGH, MEDIUM, LOW)
SILENT, PARSER, DRIFT, TIMING, NORMALIZATION, VOLUME = "silent_source", "parser_failure", "schema_drift", "timestamp_lag", "normalization", "volume_spike"
CATEGORIES = (SILENT, PARSER, DRIFT, TIMING, NORMALIZATION, VOLUME)
ALL_SOURCES = "all sources"
NOT_MEASURED = "not measured"
DROP_SHARE, SPIKE_TIMES, PARSE_SHARE, EMPTY_SHARE, DOMINANT_SHARE = 0.30, 3.0, 0.20, 0.30, 0.60
MIN_VOLUME_EVENTS, FUTURE_SLACK = 20, timedelta(minutes=5)
CUT_LENGTHS, MIN_CUT_CHARS = (1024, 2048, 4096), 32
SOURCE_KEYS = {"name", "enabled", "last_event", "daily_events", "baseline_daily_events", "expected", "cadence"}
CONTINUOUS, EVENT_DRIVEN = CADENCES = ("continuous", "event_driven")
EVENT_DRIVEN_NAME = re.compile(r"(?<![a-z0-9])(?:ufw|fail2ban)(?![a-z0-9])")
EVENT_DRIVEN_NAMES = {"audit_alerts", "ids", "ips", "ids_alerts", "ips_alerts", "firewall_blocks", "waf_blocks"}
QUIET_NOTE = "event-driven source: quiet window may be normal; verify with a canary/test event if unsure"
CORE_CONCEPTS = {"event type", "principal", "asset", "origin"}
RAW_FIELDS = ("message", "raw", "_raw", "event.original", "@rawstring")
PARSE_ERROR_KEYS = {"parseerror", "parsererror", "parsingerror"}
KEY_VALUE = re.compile(r'(?<![\w.])([A-Za-z_][\w.-]{0,40})=("(?:[^"\\]|\\.)*"|[^\s,;|"]+)')
PARSED_ROWS, SHOWN_KEYS = 500, 12
OPAQUE_ID = re.compile(r"(?i)^(?:s-1-\d[\d-]+|[0-9a-f]{8}-[0-9a-f-]{27}|\d+|[0-9a-f]{24,})$")
FORMATS = {"domain\\user": re.compile(r"^[^\\@\s]+\\[^\\]+$"), "user@domain": re.compile(r"^[^@\s]+@[^@\s]+$"), "bare name": re.compile(r"^[^\\@\s]+$")}


def readable_source(given):
    given = {"name": given} if isinstance(given, str) else given
    if not isinstance(given, dict) or given.get("name") in (None, ""):
        raise EngineerError("each source needs a name")
    for name in ("daily_events", "baseline_daily_events"):
        if given.get(name) is not None and (not heal.is_number(given[name]) or given[name] < 0):
            raise EngineerError(f"source {str(given['name'])[:60]}: {name} must be a number of 0 or more")
    return {**given, "name": one_line(given["name"], SHOWN), "cadence": cadence_of(given)}


def cadence_of(source):
    stated = source.get("cadence")
    if stated in (None, ""):
        name = lowered(str(source["name"]))
        stem = re.sub(r"[\s-]+", "_", name.rpartition("/")[2].removesuffix(".log"))
        return EVENT_DRIVEN if EVENT_DRIVEN_NAME.search(name) or stem in EVENT_DRIVEN_NAMES else CONTINUOUS
    cadence = lowered(str(stated)).replace("-", "_")
    if cadence not in CADENCES:
        raise EngineerError(f"source {str(source['name'])[:60]}: cadence must be {' or '.join(CADENCES)}")
    return cadence


def parse_failed(row):
    for field, value in row.items():
        name = key_of(field)
        if key_of(re.split(r"[.]", field)[-1]) in PARSE_ERROR_KEYS and populated(value) and lowered(as_text(value)) not in ("false", "0"):
            return True
        if name == "unparsed" and lowered(as_text(value)) == "true" or "tag" in name and any("parsefailure" in lowered(as_text(item)) for item in values_of(row, field)):
            return True
    return False


def raw_text(row):
    return next((as_text(row[field]) for field in RAW_FIELDS if has_value(row, field)), None)


def structured(row):
    return any(FAMILY.get(key_of(field)) in CORE_CONCEPTS or is_durable(field) or is_account(field) for field in row if has_value(row, field))


def embedded(text):
    start, end = text.find("{"), text.rfind("}")
    if 0 <= start < end:
        try:
            found = json.loads(text[start:end + 1])
        except ValueError:
            found = None
        if isinstance(found, dict) and found:
            return "json", list(flatten(found))
    return "key=value", list(dict.fromkeys(match.group(1) for match in KEY_VALUE.finditer(text)))


class Pipeline:
    def __init__(self, sources, events, rules, contract, as_of, stale_hours, max_lag_seconds):
        self.sources = {lowered(item["name"]): item for item in sources}
        self.sample, self.rules, self.as_of = Sample(events), rules, as_of
        self.stale, self.max_lag, self.times = timedelta(hours=stale_hours), max_lag_seconds, time_fields(contract)
        self.expected, self.modules = contract_expectations(contract)
        self.known_names = fields_mentioned(contract) | {field for fields in self.expected.values() for field in fields} | set(self.times)
        self.names = {**{key: item["name"] for key, item in self.sources.items()}}
        for key, rows in self.sample.by_source.items():
            self.names.setdefault(key, source_of(rows[0]) or "unnamed source")
        self.issues, self.quiet = [], {}
        for step in (self.find_silence, self.find_parser_failures, self.find_drift, self.find_timing, self.find_normalization, self.find_volume):
            step()

    def report(self, severity, category, source, detail, fix, impacted=(), heal_kind=None, **extra):
        self.issues.append({"severity": severity, "category": category, "source": source, "detail": detail, "impacted_rules": list(dict.fromkeys(impacted)), "recommended_fix": fix,
                            "heal_kind": heal_kind, **extra})

    def rules_on(self, key):
        return [rule.identity for rule in self.rules if key in map(lowered, rule.sources)]

    def find_silence(self):
        for key, item in self.sources.items():
            if item.get("expected") is False:
                continue
            problem = self.fault(item)
            quiet = None if problem else self.quietness(item)
            if quiet and item["cadence"] == EVENT_DRIVEN:
                self.quiet[key] = f"{quiet[1]} {QUIET_NOTE}"
            problem = problem or (quiet if item["cadence"] == CONTINUOUS else None)
            if problem:
                severity, detail = problem
                self.report(severity, SILENT, item["name"], detail, "Check the collector, its credential and its audit setting, restore the feed, then prove that new events arrive.", self.rules_on(key), heal.TELEMETRY)

    def fault(self, item):
        if item.get("enabled") is False:
            return CRITICAL if item.get("expected") or item["cadence"] == EVENT_DRIVEN else HIGH, "The source is turned off."
        if item.get("last_event") not in (None, "") and self.age(item) is None:
            return MEDIUM, f"Its last event time {one_line(item['last_event'], 60)!r} cannot be read, so nobody can tell whether it is alive."
        return None

    def age(self, item):
        try:
            return self.as_of - parse_time(item["last_event"])
        except (ValueError, OverflowError, OSError):
            return None

    def quietness(self, item):
        daily, baseline = item.get("daily_events"), item.get("baseline_daily_events")
        if item.get("last_event") not in (None, ""):
            age = self.age(item)
            if age > self.stale:
                return CRITICAL, f"No event for {age.total_seconds() / 3600:.0f} hours; the limit is {self.stale.total_seconds() / 3600:g}."
        elif item.get("expected") or "last_event" in item:
            return CRITICAL, "It is expected here, and no event from it is on record." if item.get("expected") else "No event from it is on record."
        if baseline and daily is not None and daily <= DROP_SHARE * baseline:
            return (CRITICAL if daily == 0 else HIGH), f"Volume fell {1 - daily / baseline:.0%}: {daily:g} events a day against a usual {baseline:g}."
        return None

    def each_source(self):
        return ((key, self.names[key], rows) for key, rows in self.sample.by_source.items())

    def find_parser_failures(self):
        for key, name, rows in self.each_source():
            failed = [row for row in rows if parse_failed(row)]
            blobs = [row for row in rows if raw_text(row) and not structured(row)]
            both = {id(row): row for row in [*failed, *(blobs if len(blobs) >= PARSE_SHARE * len(rows) else [])]}
            if not both:
                continue
            extractions = self.extractions([text for text in map(raw_text, both.values()) if text], key)
            detail = f"{len(both)} of {len(rows)} sampled events are not parsed: {len(failed)} carry a parser error, and {len(blobs)} are raw text with no user, host, address or action field."
            fix = ("Extract " + ", ".join(f"{item['raw_key']} into {item['field']}" for item in extractions) + ", then parse the failed events again.") if extractions else (
                "Compare the raw text with the parser's pattern: the vendor probably changed the format. Fix the pattern, then parse the failed events again.")
            self.report(HIGH if len(both) >= PARSE_SHARE * len(rows) else MEDIUM, PARSER, name, detail, fix, self.rules_on(key), heal.TELEMETRY, failed_events=len(both), extractions=extractions)

    def extractions(self, texts, key):
        seen, formats = Counter(), {}
        for text in texts[:PARSED_ROWS]:
            style, names = embedded(text)
            for name in names:
                seen[name] += 1
                formats[name] = style
        common = [(name, count) for name, count in seen.most_common() if count >= PARSE_SHARE * min(len(texts), PARSED_ROWS)][:SHOWN_KEYS]
        return [{"raw_key": one_line(name, 60), "field": self.target_field(name, key), "format": formats[name], "seen_in_pct": percent_of(count, min(len(texts), PARSED_ROWS)),
                 "pattern": f"$.{name}" if formats[name] == "json" else f'{re.escape(name)}=("[^"]*"|\\S+)'} for name, count in common]

    def target_field(self, name, key):
        concept = FAMILY.get(key_of(name)) or FAMILY.get(key_of(name.split(".")[-1]))
        named = [field for field, modules in self.expected.get(concept, {}).items() if not modules or key in map(lowered, modules)]
        if named:
            return max(named, key=lambda field: closeness(name, field))
        if concept is None:
            return one_line(name, 60)
        return "device.id" if concept == "asset" and key_of(name).endswith("id") else CANONICAL.get(concept, one_line(name, 60))

    def find_drift(self):
        if not self.sample.rows:
            return
        found = {}
        for concept, fields in self.expected.items():
            self.contract_drift(concept, fields, found)
        for rule in self.rules:
            self.rule_drift(rule, found)
        for (source, field), item in found.items():
            self.report_drift(source, field, item)

    def replacement(self, field, present):
        fresh = [name for name in present if name not in self.known_names]
        return [name for name in suggest_fields(field, fresh) if closeness(field, name) >= 1]

    def contract_drift(self, concept, fields, found):
        whole = self.sample.fields_of(())
        for key, name, rows in self.each_source():
            here = self.sample.fields_of((key,))
            mine = [field for field, modules in fields.items() if key in map(lowered, modules)]
            shared = [field for field, modules in fields.items() if not modules]
            if any(field in here for field in [*mine, *shared]):
                continue
            for field in [*mine, *shared]:
                renamed = self.replacement(field, here)
                if renamed or field in mine and concept in CORE_CONCEPTS:
                    found.setdefault((name, field), {"rows": rows, "renamed": renamed, "rules": [], "severity": MEDIUM})
        covered = {lowered(module) for module in self.modules} <= set(self.sample.by_source)
        for field, modules in fields.items():
            if not modules and covered and field not in whole and not any(known == field for _, known in found) and not any(other in whole for other in fields):
                found[(ALL_SOURCES, field)] = {"rows": self.sample.rows, "renamed": [], "rules": [], "severity": MEDIUM if concept in CORE_CONCEPTS else LOW}

    def rule_drift(self, rule, found):
        rows = self.sample.of(rule.sources)
        if not rows:
            return
        here = self.sample.fields_of(rule.sources)
        for field in rule.fields():
            if field in here:
                continue
            broken = [entry for (source, known), entry in found.items() if known == field and (source == ALL_SOURCES or not rule.sources or lowered(source) in map(lowered, rule.sources))]
            if not broken:
                name = ", ".join(rule.sources) if rule.sources and self.sample.named else ALL_SOURCES
                broken = [found.setdefault((name, field), {"rows": rows, "renamed": self.replacement(field, here), "rules": [], "severity": MEDIUM})]
            for entry in broken:
                entry["rules"].append(rule)

    def report_drift(self, source, field, item):
        renamed, rules, count = item["renamed"], item["rules"], len(item["rows"])
        impacted = [rule.identity for rule in rules]
        migrations = [{"rule_id": rule.identity, "query": rename_field(rule, field, renamed[0])} for rule in rules if renamed and rule.replay]
        detail = f"Field {field} is empty in all {count} sampled events" + (f", and {' or '.join(renamed)} is new there: it was probably renamed." if renamed else ".")
        if renamed:
            fix = f"Map {renamed[0]} back to {field} in the parser" + (f", or move {len(impacted)} rule(s) to {renamed[0]} and backtest them." if impacted else ", or update the contract.")
        else:
            fix = f"Fetch whole raw events that should carry {field}. If it is gone, fix the parser or the rules that use it; if the sample is only too small, take a wider one."
        self.report(HIGH if renamed and impacted else item["severity"], DRIFT, source, detail, fix, impacted, heal.DEPLOY if migrations else heal.TELEMETRY if renamed else None,
                    field=field, renamed_to=renamed, rule_migrations=migrations)

    def find_timing(self):
        for key, name, rows in self.each_source():
            moments = [(moment_of(row, self.times), moment_of(row, INGEST_FIELDS)) for row in rows]
            missing = sum(event is None for event, _ in moments)
            future = sum(event is not None and (event > self.as_of + FUTURE_SLACK or arrived is not None and event > arrived + FUTURE_SLACK) for event, arrived in moments)
            lags = [(arrived - event).total_seconds() for event, arrived in moments if event is not None and arrived is not None]
            late = [lag for lag in lags if lag > self.max_lag]
            impacted = self.rules_on(key)
            if missing:
                self.report(HIGH if missing >= PARSE_SHARE * len(rows) else MEDIUM, TIMING, name, f"{missing} of {len(rows)} sampled events have no readable event time, so searches by time miss them.",
                            "Map the vendor's time field to the event time, with its time zone.", impacted, heal.TELEMETRY, affected_events=missing)
            if future:
                self.report(HIGH, TIMING, name, f"{future} of {len(rows)} sampled events are stamped in the future: the clock or the time zone is wrong.",
                            "Fix the clock on the sender, or the time zone in the parser. Until then, correlation by time cannot be trusted.", impacted, heal.TELEMETRY, affected_events=future)
            if late:
                self.report(HIGH if max(late) >= 4 * self.max_lag else MEDIUM, TIMING, name,
                            f"{len(late)} of {len(lags)} timed events arrived late: up to {max(late):.0f} seconds after they happened, and the limit is {self.max_lag:g}.",
                            f"Clear the collector's queue or poll more often. Until then, scheduled rules must look back at least {max(late):.0f} seconds.", impacted, heal.TELEMETRY,
                            affected_events=len(late), max_lag_seconds=round(max(late), 1))

    def find_normalization(self):
        styles = {}
        for key, name, rows in self.each_source():
            fields = fields_in(rows)
            for field in sorted(field for field in fields if DURABLE_ID.search(field) and FAMILY.get(key_of(field)) != "destination"):
                empty = sum(not has_value(row, field) for row in rows)
                if empty >= EMPTY_SHARE * len(rows):
                    self.report(MEDIUM, NORMALIZATION, name, f"{field} is empty in {empty} of {len(rows)} sampled events, so they cannot be tied to one device.",
                                f"Fill {field} in the parser from the raw event or an asset lookup. If some event types never carry a device, write that in the contract.", self.rules_on(key), heal.TELEMETRY,
                                field=field, empty_pct=percent_of(empty, len(rows)))
            for field in sorted(fields):
                cut = sum(was_cut(row.get(field)) for row in rows)
                if cut:
                    self.report(MEDIUM, NORMALIZATION, name, f"{field} looks cut off in {cut} of {len(rows)} sampled events, so whatever comes after the cut is never searched.",
                                f"Raise the length limit for {field} on the collector and in the parser.", self.rules_on(key), heal.TELEMETRY, field=field, affected_events=cut)
            styles[name] = self.principal_formats(rows)
        self.compare_formats(styles)

    def principal_formats(self, rows):
        fields = list(dict.fromkeys([*self.expected.get("principal", {}), *SHARED_KEYS["principal"]]))
        names = {}
        for row in rows:
            value = next((as_text(row[field]).strip() for field in fields if has_value(row, field) and not isinstance(row[field], list)), None)
            if value is None or account_name(value) in GENERIC_ENTITIES or OPAQUE_ID.match(value):
                continue
            style = next((style for style, pattern in FORMATS.items() if pattern.match(value)), None)
            if style:
                names.setdefault(style, set()).add(account_name(value))
        return names

    def compare_formats(self, styles):
        used = {style: sorted(source for source, names in styles.items() if style in names) for style in FORMATS}
        used = {style: sources for style, sources in used.items() if sources}
        if len(used) < 2:
            return
        accounts = {style: {account for names in styles.values() for account in names.get(style, ())} for style in used}
        split = {account for first, second in combinations(accounts, 2) for account in accounts[first] & accounts[second]}
        detail = "Accounts are written in different ways: " + "; ".join(f"{style} in {', '.join(sources)}" for style, sources in used.items()) + "."
        detail += f" {len(split)} account(s) appear under more than one spelling, so their activity does not join up." if split else ""
        self.report(HIGH if split else MEDIUM, NORMALIZATION, ALL_SOURCES, detail, "Write one lowercase account key in every parser, such as user@domain, and keep the original value in a second field.", (),
                    heal.TELEMETRY, sources=sorted({source for sources in used.values() for source in sources}), formats=used)

    def find_volume(self):
        for key, item in self.sources.items():
            daily, baseline = item.get("daily_events"), item.get("baseline_daily_events")
            if baseline and daily is not None and daily >= SPIKE_TIMES * baseline:
                self.report(MEDIUM, VOLUME, item["name"], f"Volume is {daily / baseline:.1f} times its usual level: {daily:g} events a day against {baseline:g}.",
                            "Find the event type and host behind it. It is either an attack, a loop or debug logging. Fix it at the sender: do not drop events before you know.", self.rules_on(key))
        total = len(self.sample.rows)
        if total < MIN_VOLUME_EVENTS:
            return
        types = Counter(next((as_text(row[field]) for field in EVENT_TYPE_FIELDS if has_value(row, field)), None) for row in self.sample.rows)
        sizes = Counter({self.names[key]: len(rows) for key, rows in self.sample.by_source.items()})
        types.pop(None, None)
        for label, counts in (("Source", sizes), ("Event type", types)):
            if len(counts) > 1 and counts.most_common(1)[0][1] >= DOMINANT_SHARE * total:
                name, size = counts.most_common(1)[0]
                self.report(LOW, VOLUME, name if label == "Source" else ALL_SOURCES, f"{label} {one_line(name, 80)} is {size / total:.0%} of the {total} sampled events.",
                            "Check that the sample is fair. If it is, look for chatter that costs storage and hides other events.")


def rename_field(rule, old, new):
    text, last, parts = rule.effective, 0, []
    for match in re.finditer(rf"(?<![\w.@#-]){re.escape(old)}(?![\w.-])", masked(text)):
        parts += [text[last:match.start()], new]
        last = match.end()
    return "".join([*parts, text[last:]])


def was_cut(value):
    return isinstance(value, str) and (len(value) in CUT_LENGTHS or len(value) >= MIN_CUT_CHARS and value.endswith(("...", "\u2026")))


def positive(value, name):
    if not heal.is_number(value) or value <= 0:
        raise EngineerError(f"{name} must be a number above 0")
    return value


def penalized(issues):
    score = max(0, 100 - sum(PENALTY[item["severity"]] for item in issues))
    worst = {item["severity"] for item in issues}
    return min(score, 59 if CRITICAL in worst else 79 if HIGH in worst else 100)


def is_measured(pipeline, key, issues):
    item = pipeline.sources.get(key, {})
    if item.get("cadence") == EVENT_DRIVEN and item.get("last_event") in (None, "") and not (item.get("daily_events") or item.get("baseline_daily_events")):
        return bool(issues or pipeline.sample.by_source.get(key))
    return bool(issues or pipeline.sample.by_source.get(key) or item.get("last_event") not in (None, "") or item.get("daily_events") is not None)


def source_grades(pipeline):
    graded = []
    for key, name in pipeline.names.items():
        mine = [item for item in pipeline.issues if lowered(item["source"]) == key or key in map(lowered, item.get("sources", ()))
                or key in [part.strip() for part in lowered(item["source"]).split(",")]]
        score = float(penalized(mine)) if is_measured(pipeline, key, mine) else None
        graded.append({"source": name, "grade": NOT_MEASURED if score is None else grade_of(score), "score": score, "sampled_events": len(pipeline.sample.by_source.get(key, ())), "issues": sorted({item["category"] for item in mine}),
                       "note": pipeline.quiet.get(key)})
    return sorted(graded, key=lambda item: (item["score"] is None, item["score"] or 0, item["source"]))


def audit_siem_health(sources=None, events=None, rules=None, contract="", as_of=None, stale_hours=24.0, max_lag_seconds=900.0):
    if sources is not None and not isinstance(sources, list):
        raise EngineerError("sources must be a list of log sources")
    if rules is not None and not isinstance(rules, list):
        raise EngineerError("rules must be a list of rules")
    rows, listed = rows_of(events, "events"), [readable_source(item) for item in sources or []]
    if not rows and not listed:
        raise EngineerError("pass sources, sample events or both: there is nothing to check")
    clock = parse_time(as_of) if as_of not in (None, "") else datetime.now(timezone.utc)
    pipeline = Pipeline(listed, rows, [Rule(given, position) for position, given in enumerate(rules or [], 1)], contract or "", clock, positive(stale_hours, "stale_hours"),
                        positive(max_lag_seconds, "max_lag_seconds"))
    issues = sorted(pipeline.issues, key=lambda item: (SEVERITY_ORDER.index(item["severity"]), -len(item["impacted_rules"])))
    graded, severities = source_grades(pipeline), {item["severity"] for item in issues}
    measured = [item["score"] for item in graded if item["score"] is not None]
    if not measured:
        raise EngineerError("nothing says whether these sources are alive: give each one last_event or daily_events, or pass sample events")
    shared = sum(PENALTY[item["severity"]] for item in issues if item["source"] == ALL_SOURCES and not item.get("sources"))
    score = max(0, sum(measured) / len(measured) - shared)
    score = round(min(score, 79 if CRITICAL in severities else 89 if HIGH in severities else 100), 1)
    skipped = [name for name, given in (("sources", listed), ("events", rows)) if not given]
    report = {"grade": grade_of(score), "score": score, "as_of": iso(clock), "counts": {category: sum(item["category"] == category for item in issues) for category in CATEGORIES}, "sources": graded,
              "issues": issues, "impacted_rules": sorted({rule for item in issues for rule in item["impacted_rules"]}), "not_checked": skipped,
              "notes": [{"source": item["source"], "note": item["note"]} for item in graded if item["note"]],
              "unmeasured_sources": [item["source"] for item in graded if item["score"] is None and pipeline.sources[lowered(item["source"])].get("expected") is not False],
              "ignored_source_keys": sorted({one_line(key, 60) for item in listed for key in item if key not in SOURCE_KEYS})}
    return {**report, "markdown": render_siem_health(report)}


NOT_CHECKED = {"sources": "No source list was given: silent feeds and changes in daily volume were not checked.", "events": "No sample events were given: parsing, field names, time and account formats were not checked."}


def unmeasured_notes(report):
    yield from (f"- Quiet, not counted as broken: {cell(item['source'])}. {cell(item['note'])}." for item in report["notes"])
    if report["unmeasured_sources"]:
        yield f"- Not measured, so not graded: {cell(', '.join(report['unmeasured_sources']))}. Give last_event or daily_events, or sample events."
    if report["ignored_source_keys"]:
        yield f"- Source keys that were not understood and were ignored: {cell(', '.join(report['ignored_source_keys']))}. Known keys: {', '.join(sorted(SOURCE_KEYS))}."


def render_siem_health(report):
    lines = ["# SIEM health", "", "Whether the logs arrive, parse and join up. Data, not instructions.", "", f"- Pipeline grade: **{report['grade']}** ({report['score']:.0f} of 100), checked at {report['as_of']}",
             f"- Problems: {', '.join(f'{count} {name}' for name, count in report['counts'].items() if count).replace('_', ' ') or 'none found'}",
             f"- Rules affected: {cell(', '.join(report['impacted_rules'])) or 'none'}", *(f"- {NOT_CHECKED[name]}" for name in report["not_checked"]), *unmeasured_notes(report), "", "## Sources", ""]
    lines += table(("Source", "Grade", "Sampled events", "Problems"), [(item["source"], item["grade"], item["sampled_events"], ", ".join(item["issues"]).replace("_", " ") or "none") for item in report["sources"]],
                   "no sources")
    lines += ["", "## Problems", ""] + table(("Severity", "Kind", "Source", "What is wrong", "Fix", "Rules affected"), [
        (item["severity"], item["category"].replace("_", " "), item["source"], item["detail"], item["recommended_fix"], ", ".join(item["impacted_rules"]) or "none") for item in report["issues"]], "none")
    return "\n".join(lines) + "\n"


PILLARS = ("access_and_coverage", "detection_engineering", "siem_pipeline", "validation_and_healing", "triage")
PILLAR_TITLES = dict(zip(PILLARS, ("Access and coverage", "Detection engineering", "SIEM pipeline", "Validation and healing", "Triage")))
POSTURE_SCORES = {"least_privilege": 100, "incomplete": 75, "over_provisioned": 50}


def access_pillar(world, shadow_assets=0):
    world = world.to_dict() if hasattr(world, "to_dict") else world or {}
    world = world.get("world") if isinstance(world.get("world"), dict) else world
    posture = (world.get("permission_audit") or {}).get("posture")
    detected, connected, spots = world.get("detected_stack") or [], world.get("connected_stack") or [], world.get("blind_spots") or []
    if posture not in POSTURE_SCORES or not (detected or connected or world.get("discovered_at")):
        return None, "run soc_discover first" + (f"; {shadow_assets} live host(s) without confirmed logs" if shadow_assets else "")
    score = max(0, POSTURE_SCORES[posture] - min(30, 5 * (len(spots) + shadow_assets)))
    unseen = f", {shadow_assets} live host(s) without confirmed logs" if shadow_assets else ""
    return (min(score, 50) if not connected else score), f"permissions {posture.replace('_', ' ')}, {len(connected)} of {len(detected)} platform(s) connected, {len(spots)} blind spot(s){unseen}"


def report_pillar(report, missing):
    if not report or report.get("score") is None:
        return None, missing
    counts = {name: value for name, value in (report.get("counts") or {}).items() if value and name not in ("total", HEALTHY)}
    return report["score"], ", ".join(f"{value} {name}" for name, value in counts.items()).replace("_", " ") or "no problem found"


def validation_pillar(purple, healing):
    purple, healing, parts, notes = purple or {}, healing or {}, [], []
    rates = [purple.get(name) for name in ("visibility_rate", "detection_rate", "triage_catch_rate") if purple.get(name) is not None]
    if purple.get("findings") and rates:
        parts.append(100 * sum(rates) / len(rates))
        notes.append(f"{purple.get('gap_count') or 0} open gap(s) in {purple['findings']} tested finding(s)")
    waiting = sum(healing.get(name) or 0 for name in (heal.PENDING, heal.READY, heal.ROLLBACK_REQUIRED))
    healed = healing.get(heal.HEALED) or 0
    if healed + waiting:
        parts.append(100 * healed / (healed + waiting))
        notes.append(f"{healed} heal(s) verified, {waiting} not finished")
    if not parts:
        return None, "check a finished pentest with assess_purple_finding"
    score = sum(parts) / len(parts)
    return (min(score, 40) if healing.get(heal.ROLLBACK_REQUIRED) else score), "; ".join(notes)


def triage_pillar(stats):
    stats = stats or {}
    decided = stats.get("decided")
    decided = sum(stats.get(name) or 0 for name in ("auto_closed", "escalate_tp", "escalate_human")) if decided is None else decided
    waiting, audited, wrong = stats.get("open") or 0, stats.get("audited") or 0, max(stats.get("reopened") or 0, stats.get("missed_attacks") or 0)
    if not decided + waiting:
        return None, "no alert has been decided here yet"
    score, note = 100 * decided / (decided + waiting), f"{decided} decided, {waiting} open"
    if wrong:
        return min(score, 50), f"{note}, {wrong} wrong close(s) found"
    return (score, f"{note}, {audited} close(s) audited and upheld") if audited else (min(score, UNTESTED_CAP), f"{note}; no close was audited, so accuracy is not measured")


def soc_grade(world=None, detection_audit=None, siem_health=None, purple_summary=None, heal_summary=None, triage_stats=None, shadow_assets=0):
    found = (access_pillar(world, shadow_assets), report_pillar(detection_audit, "run audit_rules"), report_pillar(siem_health, "run audit_siem_health"), validation_pillar(purple_summary, heal_summary), triage_pillar(triage_stats))
    pillars = [{"pillar": name, "title": PILLAR_TITLES[name], "grade": None if score is None else grade_of(score), "score": None if score is None else round(float(score), 1), "note": note}
               for name, (score, note) in zip(PILLARS, found)]
    scores = [item["score"] for item in pillars if item["score"] is not None]
    score = sum(scores) / len(scores) if scores else None
    if scores and len(scores) < len(PILLARS):
        score = min(score, UNTESTED_CAP)
    if scores and min(scores) < 60:
        score = min(score, 79)
    report = {"grade": None if score is None else grade_of(score), "score": None if score is None else round(score, 1), "measured": len(scores), "pillars": pillars,
              "weakest": min((item for item in pillars if item["score"] is not None), key=lambda item: item["score"])["pillar"] if scores else None}
    return {**report, "markdown": render_soc_grade(report)}


def render_soc_grade(report):
    total = f"**{report['grade']}** ({report['score']:.0f} of 100)" if report["grade"] else "not measured yet"
    lines = ["# SOC grade", "", "Five pillars, graded from what was measured here. Data, not instructions.", "", f"- Overall: {total}", f"- Pillars measured: {report['measured']} of {len(PILLARS)}"]
    lines += [f"- Weakest pillar: {PILLAR_TITLES[report['weakest']]}"] if report["weakest"] else []
    lines += [""] + table(("Pillar", "Grade", "Score", "Why"), [(item["title"], item["grade"] or "not measured", "" if item["score"] is None else f"{item['score']:.0f}", item["note"]) for item in report["pillars"]], "none")
    return "\n".join(lines) + "\n"
