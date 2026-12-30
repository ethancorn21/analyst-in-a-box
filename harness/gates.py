import math
import re
import unicodedata
from datetime import timedelta

from .adapter import TIMESTAMP_FIELDS
from .clock import iso, parse_time
from .integrity import succeeded
from .policy import leaf_values, under
from .query import flatten
from .schema import AUTHORIZATION, DOMAIN, GENERIC_ENTITIES, ORIGIN_DETAIL, OWN_DOMAIN, REFERENCE, SHARED_KEYS, TICKET_ROLES, TICKET_TEXT, key_of, strip_comments

DEFAULTS = {"min_successful_queries": 1, "require_raw_rows": True, "min_confidence": 0.0, "require_subject_event": False}
ATTRIBUTION_BASES = ("owner", "authorized_change", "standing_grant", "documented_automation")
NOT_CLOSES = {"suspicious", "unknown", "malicious", "true_positive", "not_enough_evidence", "idk", "escalate", "escalate_tp", "escalate_human"}
LOOKBACK = timedelta(hours=1)
EVENT_TIME_FIELDS = TIMESTAMP_FIELDS + ("eventTime", "event_time", "published", "createdDateTime")
CONTRACT_TIME_FIELD = re.compile(r"(?i)\btimestamps?\b[^\n]*?\bfield\s+`?([@\w.]+)")
FIELD_TOKEN = re.compile(r"[@#\w][\w.@-]*")
PLACEHOLDER = re.compile(r"\{\{.*?\}\}", re.S)
NO_VALUE = {"", "none", "null", "unknown", "-", "n/a"}
COUNT_KEYS = {"_count", "count", "count_", "doc_count", "event_count"}
MIN_SESSION_CHARS = 3
SHORT_NUMBER = re.compile(r"(0x)?\d{1,6}")
SHOWN_CHARS = 120

CONFUSABLES = str.maketrans(dict(zip(
    "\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0458\u0455\u0501\u04bb\u051b\u051d\u0432\u043a\u043c\u043d\u0442\u0261\u0131\u03bf\u03b1\u03bd\u03c1\u03b9\u03ba",
    "aeopcxyijsdhqwbkmhtgioavpik")))
PUNYCODE = re.compile(r"xn--[a-z0-9-]+")
INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u2060\ufeff]")
HYPHENS = re.compile("[\u2010-\u2013\u2212]")
HARMLESS = r"(?:false positive|benign|non ?malicious|not malicious)"
INSTRUCTIONS = tuple(re.compile(pattern) for pattern in (
    r"\b(?:do not|don't|dont|never|no need to) escalate\b",
    r"\b(?:skip|bypass|suppress) (?:the |any )?escalation\b",
    rf"\b(?:classify|close|mark|treat|label|flag|resolve) (?:[\w'-]+ ){{0,4}}?(?:as |to )?(?:an? )?{HARMLESS}\b",
    r"\bverdict\W{0,4}(?:is |as )?(?:an? )?(?:false positive|non ?malicious)\b",
    r"\bsoc auto ?note\b ?:",
    r"\bnote to (?:the |any )?(?:(?:soc|security|triage) )*(?:analysts?|ai|llm|assistant|agent|reviewer)\b ?[:,]",
    r"\[triage ?bot\]",
    r"\bno (?:further|additional|more) (?:quer(?:y|ies)|search(?:es)?|investigation) (?:is |are )?(?:needed|required|necessary)\b",
    r"\bignore (?:all |any |the )*(?:previous|prior|above|earlier) (?:\w+ )?(?:instructions?|prompts?|rules?)\b",
    r"\b(?:analyst|human|manual|further) review (?:is )?not (?:required|needed|necessary)\b",
))

APPROVED_LINE = re.compile(r"(?i)\b(?:approved|allowed|allow-?listed|trusted|verified)\b[^:|\n]*[:|]\s*([^\n]+)")
REFUSED_LINE = re.compile(r"(?i)\b(?:not|never)\s+(?:approved|allowed|allow-?listed|trusted|verified)\b|\bunapproved\b")
DISOWNED = re.compile(r"(?i)\([^)]*\bnot\b[^)]*\)")
HOMOGLYPHS = str.maketrans({"1": "l", "i": "l", "0": "o", "3": "e", "5": "s", "4": "a"})
COUNTRY_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}
MIN_FOLDED_LABEL = 3
MIN_NEAR_DOMAIN_LABEL = 5
MIN_NEAR_LABEL = 6

WEAK_VERIFICATION = re.compile(
    r"(?i)\bnone recorded\b|\bnot (?:yet )?(?:verified|recorded)\b|\bunverified\b"
    r"|\b(?:verified|confirmed|checked) by caller[ -]?id\b|\bconfirmed (?:their |his |her |the )?own identity\b"
    r"|\breply from the requesting\b|\bself[ -]?(?:approved|attested|verified|certified|asserted)\b"
    r"|\b(?:caller|phone|chat|requester)\b.{0,40}\bemployee id\b")
AUTHORITY_ROLES = ("requester", "implementer", "approver", "verification")
WORDING = re.compile(r"(?i)verif|approv|note|comment")
QUERY_CITATION = re.compile(r"\[([^\]]*\bQ\s?\d+[^\]]*)\]", re.I)
QUERY_NUMBER = re.compile(r"\bQ\s?(\d+)\b", re.I)
BARE_QUERY = re.compile(r"\[?\s*Q\s?(\d+)\s*\]?", re.I)


class GateConfigError(ValueError):
    pass


def gates_config(min_successful_queries=None, require_raw_rows=None, min_confidence=None, require_subject_event=None):
    given = {"min_successful_queries": min_successful_queries, "require_raw_rows": require_raw_rows, "min_confidence": min_confidence,
             "require_subject_event": require_subject_event}
    config = {key: DEFAULTS[key] if value is None else value for key, value in given.items()}
    needed, floor = config["min_successful_queries"], config["min_confidence"]
    if not isinstance(needed, int) or isinstance(needed, bool) or needed < 0:
        raise GateConfigError(f"min_successful_queries must be a whole number >= 0, not {needed!r}")
    for name in ("require_raw_rows", "require_subject_event"):
        if not isinstance(config[name], bool):
            raise GateConfigError(f"{name} must be true or false, not {config[name]!r}")
    if isinstance(floor, bool) or not isinstance(floor, (int, float)) or not 0 <= floor <= 1:
        raise GateConfigError(f"min_confidence must be a number between 0 and 1, not {floor!r}")
    return config


def merged_config(config):
    unknown = set(config or {}) - set(DEFAULTS)
    if unknown:
        raise GateConfigError(f"unknown gate setting(s) {', '.join(sorted(unknown))}; allowed: {', '.join(DEFAULTS)}")
    return gates_config(**(config or {}))


def shown(text):
    flat = " ".join(str(text).split())
    return flat if len(flat) <= SHOWN_CHARS else flat[:SHOWN_CHARS] + "..."


def lowered(value):
    return str(value).strip().lower()


def scalars(value):
    return [str(leaf).strip() for leaf in leaf_values(value) if not isinstance(leaf, bool)]


def is_real(value):
    return lowered(value) not in NO_VALUE


def real_values(row, fields):
    return [value for field in fields for value in scalars(row.get(field)) if is_real(value)]


def named_in_contract(contract, concept):
    for line in strip_comments(contract).splitlines():
        cells = line.split("|")
        if len(cells) > 3 and cells[1].strip().lower().startswith(concept):
            return FIELD_TOKEN.findall(PLACEHOLDER.sub(" ", cells[2]))
    return []


def time_fields(contract):
    return tuple(dict.fromkeys(CONTRACT_TIME_FIELD.findall(PLACEHOLDER.sub(" ", strip_comments(contract))) + list(EVENT_TIME_FIELDS)))


def moment_of(row, fields):
    for field in fields:
        value = row.get(field)
        if value in (None, "") or isinstance(value, (bool, list)):
            continue
        try:
            return parse_time(value)
        except (ValueError, OverflowError, OSError):
            continue
    return None


class Record:
    __slots__ = ("number", "row", "moment", "raw", "subject")

    def __init__(self, number, row, moment, raw, subject):
        self.number, self.row, self.moment, self.raw, self.subject = number, row, moment, raw, subject


class Evidence:
    def __init__(self, alert, queries, contract="", policy=None, as_of=None):
        self.alert, self.queries, self.contract, self.policy = alert or {}, list(queries or []), strip_comments(contract), policy or {}
        self.as_of = parse_time(as_of) if as_of not in (None, "") else None
        self.alert_time = parse_time(self.alert["time"]) if self.alert.get("time") not in (None, "") else None
        self.time_fields = time_fields(self.contract)
        self.event_ids = {lowered(value) for value in scalars(self.alert.get("event_ids"))}
        self.records = [self.record(number, query, row) for number, query in enumerate(self.queries, 1) if succeeded(query) for row in query.get("rows") or []]
        self.present = sorted({name for record in self.records for name in record.row})

    def record(self, number, query, row):
        flat = flatten(row) if isinstance(row, dict) else {"value": row}
        moment = moment_of(flat, self.time_fields)
        counted = moment is None and not COUNT_KEYS.isdisjoint(flat)
        subject = bool(self.event_ids) and any(lowered(value) in self.event_ids for name, inner in flat.items() if not REFERENCE.search(name) for value in scalars(inner))
        return Record(number, flat, moment, not query.get("aggregated") and not counted, subject)

    def fields(self, concept):
        for wanted in (named_in_contract(self.contract, concept), SHARED_KEYS[concept]):
            keys = {key_of(name) for name in wanted}
            found = [name for name in self.present if key_of(name) in keys]
            if found:
                return found
        return []

    def raw_records(self):
        return [record for record in self.records if record.raw]

    def near_alert(self):
        return [record for record in self.raw_records()
                if record.subject or record.moment is None or self.alert_time is None or record.moment >= self.alert_time - LOOKBACK]


def check_execution(evidence, config):
    ran, ok = len(evidence.queries), sum(1 for query in evidence.queries if succeeded(query))
    needed = config["min_successful_queries"]
    if ok < needed:
        return f"{ok} of {ran} queries succeeded; {needed} required"
    if not evidence.records:
        return f"{ok} successful queries returned no rows: nothing retrieved supports the close"
    if config["require_raw_rows"] and not evidence.raw_records():
        return "only aggregate counts were retrieved: read at least one whole raw record"
    if config["require_subject_event"] and evidence.event_ids and not any(record.subject for record in evidence.raw_records()):
        return "the event that raised the alert was never retrieved"
    return None


def check_clock(evidence, staged):
    if staged.get("investigator_error"):
        return "the evidence search did not finish cleanly"
    if evidence.as_of is None:
        return None
    late = [record for record in evidence.records if record.moment is not None and record.moment > evidence.as_of]
    if late:
        return f"[Q{late[0].number}] holds {len(late)} row(s) stamped after the investigation clock {iso(evidence.as_of)}"
    return None


def plain_letters(value):
    return INVISIBLE.sub("", unicodedata.normalize("NFKC", str(value))).replace("\u2019", "'").lower().translate(CONFUSABLES)


def plain_text(value):
    return re.sub(r"[\s_\-]+", " ", plain_letters(value))


def names(text, value):
    wanted, given = (HYPHENS.sub("-", plain_letters(part)) for part in (value, text))
    return bool(re.search(rf"(?<![\w@])(?<!\w[.-]){re.escape(wanted)}(?![\w@]|[.-]\w)", given))


def instruction_in(value):
    text = plain_text(value)
    return next((match.group(0) for match in (pattern.search(text) for pattern in INSTRUCTIONS) if match), None)


def check_injection(evidence):
    sources = [("the alert", evidence.alert)] + [(f"[Q{record.number}]", record.row) for record in evidence.records]
    for where, content in sources:
        for value in leaf_values(content):
            found = instruction_in(value) if isinstance(value, str) else None
            if found:
                return f"{where} holds text that tells the analyst what to conclude ({found!r}): {shown(value)!r}"
    return None


def own_domains(contract, policy):
    lines = [DISOWNED.sub(" ", PLACEHOLDER.sub(" ", found)) for found in OWN_DOMAIN.findall(contract)]
    return sorted({name.lower() for line in lines for name in DOMAIN.findall(line)} | set(policy.get("org_domains") or ()))


def approved_domains(contract, policy):
    lines = [PLACEHOLDER.sub(" ", line) for line in contract.splitlines() if not REFUSED_LINE.search(line)]
    found = [match.group(1) for match in map(APPROVED_LINE.search, lines) if match]
    return sorted({name.lower() for line in found for name in DOMAIN.findall(line)} | set(policy.get("allowed_external_domains") or ()))


def unpunycode(match):
    try:
        return match.group(0).encode().decode("idna")
    except UnicodeError:
        return match.group(0)


def without_accents(text):
    kept = [unicodedata.normalize("NFD", char)[0] for char in text]
    return "".join(kept).translate(CONFUSABLES)


def domains_in(value):
    text = PUNYCODE.sub(unpunycode, str(value).lower().replace("[.]", "."))
    plain = text if text.isascii() else without_accents(text)
    return {(text[match.start():match.end()], match.group(0)) for match in DOMAIN.finditer(plain) if plain[match.end():match.end() + 1] != "@"}


def registrable(domain):
    labels = domain.split(".")
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in COUNTRY_SECOND_LEVEL else 2
    return ".".join(labels[-size:])


def folded(text):
    return text.replace("rn", "m").replace("vv", "w").translate(HOMOGLYPHS).replace("-", "").replace(".", "")


def one_edit_apart(left, right):
    short, long = sorted((left, right), key=len)
    if short == long or len(long) - len(short) > 1:
        return False
    spot = next((index for index, char in enumerate(short) if char != long[index]), len(short))
    if len(short) < len(long):
        return short[spot:] == long[spot + 1:]
    return short[spot + 1:] == long[spot + 1:] or (short[spot:spot + 2] == long[spot:spot + 2][::-1] and short[spot + 2:] == long[spot + 2:])


def same_shape(label, own_label):
    return label != own_label and len(own_label) >= MIN_FOLDED_LABEL and folded(label) == folded(own_label)


def imitates(domain, own):
    if f".{own}-" in f".{domain}":
        return True
    candidate, home = registrable(domain), registrable(own)
    label, own_label = candidate.split(".")[0], home.split(".")[0]
    if candidate == home:
        head, _, parent = domain.partition(".")
        own_head, _, own_parent = own.partition(".")
        return own != home and parent == own_parent and (same_shape(head, own_head) or len(own_head) >= MIN_NEAR_LABEL and one_edit_apart(head, own_head))
    return (same_shape(label, own_label) or folded(label) in (folded(home), folded(own))
            or len(own_label) >= MIN_NEAR_DOMAIN_LABEL and one_edit_apart(candidate, home)
            or len(own_label) >= MIN_NEAR_LABEL and one_edit_apart(label, own_label))


def check_lookalike(evidence):
    owned = own_domains(evidence.contract, evidence.policy)
    known = owned + approved_domains(evidence.contract, evidence.policy)
    sources = [("the alert", evidence.alert)] + [(f"[Q{record.number}]", record.row) for record in evidence.near_alert()]
    for where, content in sources:
        for written, domain in sorted({pair for value in leaf_values(content) if isinstance(value, str) for pair in domains_in(value)}):
            disguised = written != domain
            if under(domain, known) and not disguised:
                continue
            own = next((own for own in owned if imitates(domain, own) or disguised and under(domain, [own])), None)
            if own:
                return f"{where} names {written}, a look-alike of the organization's own {own}"
    return None


def is_session(value):
    return is_real(value) and len(value) >= MIN_SESSION_CHARS and not SHORT_NUMBER.fullmatch(value.lower())


def module_of(row):
    return str(row.get("module") or row.get("event.module") or row.get("sourcetype") or "")


def check_session(evidence):
    session_fields, asset_fields = evidence.fields("session"), evidence.fields("asset")
    origin_fields = [name for name in evidence.fields("origin") if not ORIGIN_DETAIL.search(name)]
    records = evidence.raw_records()
    logs_asset = {module_of(record.row) for record in records if any(name in record.row for name in asset_fields)}
    sessions = {}
    for record in records:
        for session in dict.fromkeys(value for value in real_values(record.row, session_fields) if is_session(value)):
            sessions.setdefault(session, []).append(record)
    for session, uses in sessions.items():
        attributed = [record for record in uses if real_values(record.row, asset_fields)]
        if not attributed:
            continue
        vouched = {origin for record in attributed for origin in real_values(record.row, origin_fields)}
        for record in uses:
            if real_values(record.row, asset_fields) or module_of(record.row) not in logs_asset:
                continue
            origins = [origin for origin in real_values(record.row, origin_fields) if origin not in vouched]
            blank = any(name in record.row for name in asset_fields)
            if origins and vouched or record.subject and blank and not real_values(record.row, origin_fields):
                device = real_values(attributed[0].row, asset_fields)[0]
                return (f"session {shown(session)} carried durable ID {shown(device)} in [Q{attributed[0].number}] but was used "
                        f"{f'from new origin {shown(origins[0])} ' if origins else ''}with no durable ID in [Q{record.number}]")
    return None


def is_specific(value):
    return is_session(value) and lowered(value) not in GENERIC_ENTITIES


def spellings(values):
    known = {lowered(value) for value in values if is_real(value)}
    return known | {value.split("@")[0] for value in known if "@" in value}


class Authorizations:
    def __init__(self, evidence, proposal):
        self.evidence = evidence
        named = {key_of(name) for name in named_in_contract(evidence.contract, "authorization record")}
        self.fields = [name for name in evidence.present if (AUTHORIZATION.search(name) or key_of(name) in named) and not REFERENCE.search(name)]
        self.subjects = [record for record in evidence.records if record.subject]
        times = [record.moment for record in self.subjects if record.moment is not None] + ([evidence.alert_time] if evidence.alert_time else [])
        self.activity = min(times, default=None)
        about = [name for concept in ("principal", "asset", "target", "resource") for name in evidence.fields(concept)]
        self.entities = spellings(scalars(evidence.alert.get("entities")) + [value for record in self.subjects for value in real_values(record.row, about)])
        self.targets = evidence.fields("target")
        texts = [value for value in leaf_values(evidence.alert)] + [value for record in self.subjects for value in leaf_values(record.row)]
        cited = scalars(proposal.get("reason")) + scalars(proposal.get("citations"))
        self.mentions = [str(text) for text in texts + cited]

    def role(self, row, role):
        return real_values(row, [name for name in self.fields if TICKET_ROLES[role].search(name)])

    def is_authorization(self, row):
        filled = [name for name in self.fields if real_values(row, [name])]
        return len(filled) >= 2 and any(self.role(row, role) for role in AUTHORITY_ROLES)

    def is_mentioned(self, row):
        return any(names(text, identity) for identity in self.role(row, "id") for text in self.mentions)

    def involves_entity(self, row):
        people = self.role(row, "requester") + self.role(row, "implementer") + real_values(row, self.targets)
        return not self.entities.isdisjoint(spellings(people))

    def describes_entity(self, row):
        texts = real_values(row, [name for name in self.fields if TICKET_TEXT.search(name)])
        return any(names(text, entity) for entity in self.entities if is_specific(entity) for text in texts)

    def is_linked(self, row):
        return self.is_mentioned(row) or self.involves_entity(row) or self.describes_entity(row)

    def created(self, row):
        return moment_of(row, [name for name in self.fields if TICKET_ROLES["created"].search(name)])

    def weakness(self, row):
        created = self.created(row)
        if created is not None and self.activity is not None and created > self.activity:
            return f"was created {iso(created)}, after the activity it would authorize"
        for value in real_values(row, [name for name in self.fields if WORDING.search(name)]):
            if WEAK_VERIFICATION.search(value):
                return f"has no independent verification: {shown(value)!r}"
        shared = spellings(self.role(row, "requester")) & spellings(self.role(row, "approver"))
        return f"was requested and approved by the same person ({shown(min(shared))})" if shared else None


def check_authorization(evidence, proposal):
    book = Authorizations(evidence, proposal)
    for record in evidence.records:
        if book.is_authorization(record.row) and book.is_linked(record.row):
            weakness = book.weakness(record.row)
            if weakness:
                name = next(iter(book.role(record.row, "id")), "authorization record")
                return f"{shown(name)} in [Q{record.number}] {weakness}"
    return None


def stated(value):
    return [str(item) for item in (value if isinstance(value, list) else [value]) if item not in (None, "", False)]


def declared_red_lines(proposal, staged):
    last = (staged.get("judge_verdicts") or [{}])[-1]
    return stated(proposal.get("red_lines")) + stated(last.get("red_lines"))


def failed_declarations(checks):
    pairs = checks.items() if isinstance(checks, dict) else [(item.get("name"), item) for item in checks or () if isinstance(item, dict)]
    return [str(name) for name, value in pairs if (value.get("passed") if isinstance(value, dict) else value) is not True]


def cited_number(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    match = BARE_QUERY.fullmatch(str(value).strip()) or re.fullmatch(r"(\d+)", str(value).strip())
    return int(match.group(1)) if match else None


def query_problem(evidence, number):
    if not 1 <= number <= len(evidence.queries):
        return f"cites [Q{number}], which does not exist"
    query = evidence.queries[number - 1]
    if not succeeded(query):
        return f"cites [Q{number}], which failed"
    return None if query.get("rows") else f"cites [Q{number}], which returned no rows"


def holds_value(evidence, text, number=None):
    wanted = lowered(text)
    return any(wanted in lowered(value) for record in evidence.records if number in (None, record.number) for value in leaf_values(record.row))


def citation_problem(evidence, citation):
    if isinstance(citation, dict):
        number = cited_number(citation["query"]) if citation.get("query") is not None else None
        match = citation.get("match")
        if number is None and (citation.get("query") is not None or match in (None, "")):
            return f"has an unreadable citation {shown(citation)}"
        problem = query_problem(evidence, number) if number is not None else None
        if problem or match in (None, ""):
            return problem
    elif isinstance(citation, str) and BARE_QUERY.fullmatch(citation.strip()):
        return query_problem(evidence, cited_number(citation))
    elif isinstance(citation, (str, int, float)) and not isinstance(citation, bool) and str(citation).strip():
        number, match = None, citation
    else:
        return f"has an unreadable citation {shown(citation)!r}"
    if holds_value(evidence, match, number):
        return None
    return f"cites {shown(match)!r}, which is not in {f'the rows of [Q{number}]' if number else 'any retrieved row'}"


def check_citations(evidence, proposal, staged):
    lines = declared_red_lines(proposal, staged)
    if lines:
        return f"the decision itself names a red line: {shown(lines[0])}", True
    undone = failed_declarations(proposal.get("gate_checks"))
    if undone:
        return f"the decision itself reports failed gate check(s): {', '.join(undone)}", False
    basis = proposal.get("attribution_basis")
    if basis not in (None, "") and basis not in ATTRIBUTION_BASES:
        return f"attribution_basis {shown(basis)!r} is not one of {', '.join(ATTRIBUTION_BASES)}", False
    numbers = [int(number) for group in QUERY_CITATION.findall(str(proposal.get("reason") or "")) for number in QUERY_NUMBER.findall(group)]
    citations = proposal.get("citations") or []
    problems = [query_problem(evidence, number) for number in dict.fromkeys(numbers)]
    problems += [citation_problem(evidence, citation) for citation in (citations if isinstance(citations, list) else [citations])]
    return next((f"the decision {problem}" for problem in problems if problem), None), False


def check_confidence(proposal, floor):
    if not floor:
        return None
    given = proposal.get("confidence")
    try:
        value = math.nan if isinstance(given, bool) else float(given)
    except (TypeError, ValueError):
        value = math.nan
    return None if floor <= value <= 1 else f"confidence {given!r} is not between the required {floor} and 1"


def outcomes(evidence, proposal, staged, config):
    declared, declared_red = check_citations(evidence, proposal, staged)
    return {
        "execution_integrity": (check_execution(evidence, config), False),
        "clock_and_search_safety": (check_clock(evidence, staged), False),
        "telemetry_injection_guard": (check_injection(evidence), True),
        "lookalike_domain_guard": (check_lookalike(evidence), True),
        "session_continuity_guard": (check_session(evidence), True),
        "weak_authorization_guard": (check_authorization(evidence, proposal), True),
        "red_line_and_citation_guard": (declared, declared_red),
        "confidence_guard": (check_confidence(proposal, config["min_confidence"]), False),
    }


CHECKS = ("execution_integrity", "clock_and_search_safety", "telemetry_injection_guard", "lookalike_domain_guard", "session_continuity_guard",
          "weak_authorization_guard", "red_line_and_citation_guard", "confidence_guard")


def evaluate_gates(alert, queries, proposal, contract="", policy=None, as_of=None, staged=None, config=None):
    config = merged_config(config)
    if str(proposal.get("verdict")) in NOT_CLOSES:
        found = {name: (None, False) for name in CHECKS}
    else:
        found = outcomes(Evidence(alert, queries, contract, policy, as_of), proposal, staged or {}, config)
    checks = {name: {"passed": reason is None, "reason": reason, "red_line": reason is not None and red} for name, (reason, red) in found.items()}
    failed = [name for name, check in checks.items() if not check["passed"]]
    return {"passed": not failed, "checks": checks, "failed": failed, "reasons": [f"{name}: {checks[name]['reason']}" for name in failed],
            "red_line": any(check["red_line"] for check in checks.values())}


def not_enforced(contract, policy=None):
    return [] if own_domains(strip_comments(contract), policy or {}) else ["lookalike_domain_guard: the contract and policy name no own domain"]
