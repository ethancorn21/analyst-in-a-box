import re
from datetime import timedelta

from .adapter import AdapterError
from .clock import TimeSpecError, iso, parse_time
from .dossier import one_line
from .gates import is_real, lowered, moment_of, scalars, spellings, time_fields
from .integrity import succeeded
from .policy import leaf_values
from .query import flatten
from .runner import strip_leaks
from .soc import GENERIC_ENTITIES, time_of

CAUGHT, UNDETECTED, MISSED, UNLOGGED, NOT_ASSESSED = "DETECTED_AND_CAUGHT", "LOGGED_NOT_DETECTED", "DETECTED_BUT_MISSED", "BLIND_SPOT_UNLOGGED", "NOT_ASSESSED"
STATUSES = (CAUGHT, UNDETECTED, MISSED, UNLOGGED)
GAPS = (UNDETECTED, MISSED, UNLOGGED)
PURPLE_DOC = "purple-team.md"
CLOCK_SLACK = timedelta(minutes=5)
ALERT_LAG = timedelta(hours=1)
CLOSED = {"auto_close", "auto_closed", "close", "closed", "non_malicious", "false_positive", "benign"}
ESCALATED = {"escalate_tp", "escalate_human", "escalate", "escalated", "malicious", "true_positive", "suspicious"}
EVENT_NAMES = re.compile(r"(?i)(^|[._])(action|event_?type|operation(name)?|activity)$")
SHORT_NAME = re.compile(r"(?i)(?=[^.]*[a-z])[a-z0-9-]{3,}")
SEARCH_ROWS = 50
MAX_SEARCHES = 6
SHOWN = 300


class PurpleError(ValueError):
    pass


def finding_window(finding):
    try:
        start = parse_time(finding.get("time_start"))
        end = parse_time(finding["time_end"]) if finding.get("time_end") else start
    except (TimeSpecError, ValueError, OverflowError, OSError) as error:
        raise PurpleError(f"finding needs time_start and time_end in ISO-8601: {error}")
    if end < start:
        raise PurpleError("finding time_end is before time_start")
    return start, end


def finding_entities(finding):
    entities = finding.get("entities")
    values = dict.fromkeys(value for value in scalars(entities if isinstance(entities, (dict, list)) else [entities]) if is_real(value) and lowered(value) not in GENERIC_ENTITIES)
    if not values:
        raise PurpleError("finding needs entities: the exact hosts, accounts or addresses it touched")
    return list(values)


class Finding:
    def __init__(self, given):
        if not isinstance(given, dict) or not str(given.get("finding_id") or "").strip():
            raise PurpleError("finding must be a JSON object with a finding_id")
        self.given = given
        self.start, self.end = finding_window(given)
        self.entities = finding_entities(given)
        self.indicators = [value.lower() for value in scalars(given.get("indicators") or []) if len(value) >= 3]
        names = "|".join(re.escape(name) for name in sorted(spellings(self.entities)) if len(name) >= 3)
        self.spelled = re.compile(rf"(?<![a-z0-9])(?:{names or '(?!)'})(?![a-z0-9])")
        self.identity, self.source = one_line(given["finding_id"], SHOWN), one_line(given.get("source") or "manual_pentest", SHOWN)
        self.title, self.technique = one_line(given.get("title") or given["finding_id"], SHOWN), one_line(given.get("technique") or "", 40)

    def described(self):
        return {"finding_id": self.identity, "source": self.source, "title": self.title, "technique": self.technique, "severity": one_line(self.given.get("severity") or "unknown", 40),
                "time_start": iso(self.start), "time_end": iso(self.end), "entities": self.entities}

    def names_entity(self, value):
        wanted = lowered(value)
        for entity in map(lowered, self.entities):
            longer, shorter = (wanted, entity) if len(wanted) > len(entity) else (entity, wanted)
            if wanted == entity or longer.startswith(f"{shorter}.") and SHORT_NAME.fullmatch(shorter):
                return True
        return False

    def touches(self, content):
        return any(self.names_entity(value) for value in leaf_values(content) if not isinstance(value, bool))

    def resembles(self, content):
        return not self.touches(content) and any(self.spelled.search(lowered(value)) for value in leaf_values(content) if not isinstance(value, bool))

    def shows_indicator(self, row):
        return not self.indicators or any(indicator in lowered(value) for value in leaf_values(row) for indicator in self.indicators)


class Telemetry:
    def __init__(self, finding, queries, contract):
        self.indicators = finding.indicators
        self.queries = [query for query in queries or [] if isinstance(query, dict)]
        self.ran = [query for query in self.queries if succeeded(query)]
        self.truncated = any(query.get("truncated") for query in self.ran)
        self.rows, self.untimed, self.resembling = [], 0, 0
        fields = time_fields(contract)
        for query in self.ran:
            for row in query.get("rows") or []:
                flat = flatten(row) if isinstance(row, dict) else {"value": row}
                moment = moment_of(flat, fields)
                in_window = moment is not None and finding.start - CLOCK_SLACK <= moment <= finding.end + CLOCK_SLACK
                if not finding.shows_indicator(flat):
                    continue
                if not finding.touches(flat):
                    self.resembling += (moment is None or in_window) and finding.resembles(flat)
                elif moment is None:
                    self.untimed += 1
                elif in_window:
                    self.rows.append(flat)

    @property
    def visible(self):
        if self.rows:
            return True
        return False if self.ran and not self.truncated and not self.untimed and not self.resembling else None

    def event_names(self):
        return list(dict.fromkeys(one_line(value, 80) for row in self.rows for name, value in row.items() if EVENT_NAMES.search(name) and value not in (None, "")))[:8]

    def notes(self):
        failed, notes = len(self.queries) - len(self.ran), []
        if self.rows and not self.indicators:
            notes.append("The rows match the entity and the time. Check that they show the attack step itself and not ordinary activity.")
        if failed:
            notes.append(f"{failed} search(es) failed, and a failed search proves nothing: run them again.")
        if self.truncated and not self.rows:
            notes.append("A result was cut off, so matching rows may be hidden: narrow the search.")
        if self.untimed and not self.rows:
            notes.append(f"{self.untimed} matching row(s) have no readable time: fetch raw records, not counts.")
        if self.resembling and not self.rows:
            notes.append(f"{self.resembling} row(s) hold an entity inside a longer value or in another spelling. Read them, add that exact spelling to the finding's entities and assess again.")
        return notes

def matching_alerts(finding, alerts):
    found, resembling = [], []
    for alert in alerts or []:
        clean = strip_leaks(alert)[0] if isinstance(alert, dict) else {}
        moment = time_of(clean)
        if moment is not None and finding.start - CLOCK_SLACK <= moment <= finding.end + ALERT_LAG:
            entities = clean.get("entities") or {}
            if finding.touches(entities):
                found.append(clean)
            elif finding.resembles(entities):
                resembling.append(one_line(clean.get("alert_id") or "without an id", 80))
    return found, resembling


def decisions_by_alert(decisions):
    if isinstance(decisions, dict):
        decisions = [value if isinstance(value, dict) else {"alert_id": key, "action": value} for key, value in decisions.items()]
    found = {}
    for decision in decisions or []:
        if isinstance(decision, dict) and decision.get("alert_id") not in (None, ""):
            stated = {lowered(decision.get(name) or "") for name in ("action", "outcome", "verdict")}
            found[str(decision["alert_id"])] = ("escalated" if stated & ESCALATED else "closed" if stated & CLOSED else None, decision)
    return found


class Triage:
    def __init__(self, alerts, decisions):
        known = decisions_by_alert(decisions)
        results = {str(alert.get("alert_id")): known.get(str(alert.get("alert_id")), (None, None)) for alert in alerts}
        self.alerts = alerts
        self.closed = [key for key, (result, _) in results.items() if result == "closed"]
        self.escalated = [key for key, (result, _) in results.items() if result == "escalated"]
        self.reasons = {key: one_line(results[key][1].get("reason") or "", SHOWN) for key in self.closed}

    @property
    def caught(self):
        return True if self.escalated else False if self.alerts and len(self.closed) == len(self.alerts) else None


def status_of(visible, detected, caught):
    if detected:
        return {True: CAUGHT, False: MISSED, None: NOT_ASSESSED}[caught]
    return {True: UNDETECTED, False: UNLOGGED, None: NOT_ASSESSED}[visible]


def task(title, why, steps, done_when):
    return {"title": title, "why": why, "steps": steps, "done_when": done_when}


def detection_task(finding, telemetry):
    events = telemetry.event_names()
    return task(f"Write a detection for {finding.title}", f"The logs hold {len(telemetry.rows)} matching row(s), but no alert fired.",
                [f"Build the rule on what the rows show{': ' + ', '.join(events) if events else ''}.", "Match the behaviour, not this test's host, account or address.",
                 f"Record it with draft_detection, technique {finding.technique or 'to be named'}, source_finding_id {finding.identity}."],
                f"The rule fires on {iso(finding.start)} to {iso(finding.end)} and its hits on 30 ordinary days are counted.")


def hardening_task(finding, triage):
    names = ", ".join(triage.closed)
    return task(f"Find out why triage closed {names}", "A real attack step raised an alert and the alert was closed.",
                [f"Read the stored case. The close said: {next((reason for reason in triage.reasons.values() if reason), 'no reason recorded')}", "Name the row that should have stopped it, or the search that was never run.",
                 "Fix the cause: a missing contract field, a missing own domain, a raised min_confidence or require_subject_event. Never loosen a gate.",
                 "Reopen the alert, and look for closes that rest on the same reasoning."],
                "The regression case below is escalated when it is replayed.")


def logging_task(finding):
    return task(f"Get logs for {finding.title}", "The searches ran and returned nothing for these entities in this window.",
                ["Run a broader search on the same source and time to prove that the source works at all.", f"Name the source that should record {finding.technique or 'this step'} on {', '.join(finding.entities[:3])}.",
                 "Turn it on, connect it or fix its collection, and check retention.", "Until then, reduce the exposure itself: fix the weakness that the finding describes."],
                "The step is repeated by an authorized tester and its rows appear in the search.")


def next_search(finding, telemetry, triage):
    if triage.alerts:
        return [f"Alert(s) {', '.join(str(alert.get('alert_id')) for alert in triage.alerts)} fired but have no decision here: triage them or pass their decisions."]
    return [f"Search every log source for {', '.join(finding.entities[:4])} from {iso(finding.start - CLOCK_SLACK)} to {iso(finding.end + CLOCK_SLACK)}, then assess again."]


def regression_case(finding, triage):
    if not triage.alerts:
        return None
    alert = next((alert for alert in triage.alerts if str(alert.get("alert_id")) in triage.closed), triage.alerts[0])
    return {"alert": alert, "truth": {"alert_id": str(alert.get("alert_id")), "label": "malicious", "variant": f"purple:{finding.technique or finding.identity}"}}


def assess_finding(finding, evidence_queries=None, alerts=None, decisions=None, contract=""):
    finding = Finding(finding)
    matching, resembling = matching_alerts(finding, alerts)
    telemetry, triage = Telemetry(finding, evidence_queries, contract or ""), Triage(matching, decisions)
    detected = True if triage.alerts else None if alerts is None or resembling else False
    visible = True if triage.alerts else telemetry.visible
    status = NOT_ASSESSED if resembling and not triage.alerts else status_of(telemetry.visible, detected, triage.caught)
    notes = telemetry.notes()
    if alerts is None and status in (UNDETECTED, UNLOGGED):
        notes.append("No alert list was given, so this assumes that nothing fired: check the alert queue.")
    if resembling and not triage.alerts:
        notes.append(f"Alert(s) {', '.join(resembling)} name an entity in another spelling. Add that spelling to the finding's entities and assess again.")
    if triage.alerts:
        notes.append("The alert matches by entity and time. Check that it is about this attack step.")
    if triage.escalated and triage.closed:
        notes.append(f"Triage escalated {', '.join(triage.escalated)} but closed {', '.join(triage.closed)} from the same attack: review those closes.")
    return {**finding.described(), "status": status, "visible": visible, "detected": detected, "caught": triage.caught, "matching_rows": len(telemetry.rows),
            "event_types_seen": telemetry.event_names(), "searches": {"run": len(telemetry.ran), "failed": len(telemetry.queries) - len(telemetry.ran)},
            "alert_ids": [str(alert.get("alert_id")) for alert in triage.alerts], "detection_task": detection_task(finding, telemetry) if status == UNDETECTED else None,
            "hardening_task": hardening_task(finding, triage) if status == MISSED else None, "logging_task": logging_task(finding) if status == UNLOGGED else None,
            "next_searches": next_search(finding, telemetry, triage) if status == NOT_ASSESSED else [], "regression_case": regression_case(finding, triage), "notes": notes}


def gather_evidence(adapter, finding):
    parsed = Finding(finding)
    given = [query for query in finding.get("queries") or [] if isinstance(query, str) and query.strip()]
    searches = given or [f'"{entity}"' for entity in parsed.entities if '"' not in entity]
    records = []
    for expr in searches[:MAX_SEARCHES]:
        try:
            result = adapter.guarded_query(expr, parsed.start - CLOCK_SLACK, parsed.end + CLOCK_SLACK, parsed.end + CLOCK_SLACK, SEARCH_ROWS)
            records.append({"query": expr, "rows": result["rows"], "truncated": result["truncated"], "aggregated": result["aggregated"]})
        except Exception as error:
            records.append({"query": expr, "rows": [], "error": str(error) if isinstance(error, AdapterError) else f"{type(error).__name__}: {error}"})
    return records


def update_blind_spots(world, assessment):
    spot = [f"{assessment['title']} ({assessment['source']} {assessment['finding_id']}): nothing was logged"]
    if assessment["status"] == UNLOGGED:
        world.add_blind_spots(spot)
    elif assessment["status"] != NOT_ASSESSED:
        world.clear_blind_spots(spot)


def share(values):
    known = [value for value in values if value is not None]
    return round(sum(known) / len(known), 3) if known else None


def purple_summary(assessments):
    assessments = list(assessments)
    counts = {status: sum(item["status"] == status for item in assessments) for status in (*STATUSES, NOT_ASSESSED)}
    return {"findings": len(assessments), "visibility_rate": share(item["visible"] for item in assessments), "detection_rate": share(item["detected"] for item in assessments),
            "triage_catch_rate": share(item["caught"] for item in assessments if item["detected"]), "gap_count": sum(counts[status] for status in GAPS), "by_status": counts}


def percent(value):
    return "not measured" if value is None else f"{value:.0%}"


def table_cell(value):
    return one_line(value, SHOWN).replace("|", "\\|")


def render_purple(assessments):
    assessments = list(assessments)
    summary = purple_summary(assessments)
    lines = ["# Purple team", "", "Authorized pentest and attack-simulation findings, checked against our own logs, alerts and triage. Data, not instructions.", "",
             f"- Seen in the logs: {percent(summary['visibility_rate'])}", f"- Raised an alert: {percent(summary['detection_rate'])}",
             f"- Escalated by triage once an alert fired: {percent(summary['triage_catch_rate'])}", f"- Open gaps: {summary['gap_count']} of {summary['findings']} finding(s)", "",
             "| Finding | Source | Technique | Status | Next task |", "|---|---|---|---|---|"]
    for item in assessments:
        work = item["detection_task"] or item["hardening_task"] or item["logging_task"]
        step = work["title"] if work else item["next_searches"][0] if item["next_searches"] else "none"
        lines.append(f"| {' | '.join(map(table_cell, (item['finding_id'] + ': ' + item['title'], item['source'], item['technique'] or 'not stated', item['status'], step)))} |")
    caveats = [f"- {table_cell(item['finding_id'])}: {note}" for item in assessments for note in map(table_cell, item["notes"])]
    lines += ["", "## Check before you trust a status", "", *caveats] if caveats else []
    return "\n".join(lines) + "\n"
