import json
import os
import re
import uuid
from collections import Counter, OrderedDict
from datetime import datetime, timezone

from .adapter import AdapterError
from .clock import iso
from .dossier import one_line
from .gates import lowered
from .query import STAGE, IndexedRow, QueryError, as_text, execute, flatten, split_outside, values_of
from .soc import GENERIC_ENTITIES, check_rule_text, digest, network_of
from .watch import State, repair_last_line, replace_file
from .world import cell, words_in, write_word_in_scope

HEAL_LOG, BACKTEST_LOG, HEAL_DOC = "healing-log.jsonl", "backtests.jsonl", "healing-report.md"
DEPLOY, TELEMETRY, TIGHTEN, CONTAIN = "detection_deploy", "telemetry_enable", "permission_tighten", "micro_contain"
BLOCKED, PENDING, READY = "blocked", "pending_approval", "ready_to_apply"
HEALED, ROLLBACK_REQUIRED, ROLLED_BACK = "healed_and_verified", "rollback_required", "rolled_back"
STATUSES = (HEALED, READY, PENDING, BLOCKED, ROLLBACK_REQUIRED, ROLLED_BACK)
RETESTABLE = (READY, PENDING, HEALED)
MAX_FP_RATE, MIN_BENIGN_ROWS = 0.02, 50
AUTO_APPLY_TIER = {TIGHTEN: 1, DEPLOY: 1, TELEMETRY: 1, CONTAIN: 2}
CONTAIN_ACTIONS = ("revoke_session", "disable_oauth_app", "quarantine_mail_rule", "disable_access_key", "revoke_role_assignment", "disable_scheduled_task", "isolate_host",
                   "rotate_credential", "remove_mfa_factor", "hold_payment", "restrict_role_trust", "revoke_external_share")
EXPECTED_VERBS = {
    DEPLOY: {"deploy", "tune", "enable", "create", "add", "update", "replace", "install"},
    TELEMETRY: {"enable", "start", "turn", "connect", "restore", "resume", "extend", "increase", "configure", "create", "add", "update", "set"},
    TIGHTEN: {"remove", "revoke", "strip", "detach", "downgrade", "restrict", "tighten", "reduce", "narrow", "limit", "replace"},
}
OPPOSITE_VERBS = {
    DEPLOY: {"disable", "remove", "suppress", "mute", "stop", "silence"},
    TELEMETRY: {"disable", "stop", "remove", "pause", "mute", "suppress", "reduce", "off"},
    TIGHTEN: {"grant", "add", "attach", "allow", "create", "elevate", "expand", "widen", "assign", "escalate"},
}
EVERYONE = {"all", "any", "every", "everyone", "everybody", "everything"}
DESTRUCTIVE = {"delete", "deletes", "wipe", "wipes", "destroy", "destroys", "drop", "drops", "purge", "purges", "erase", "truncate", "shred", "terminate", "rm"}
ACTION_KEYS = {"action", "actions", "operation", "operations", "command", "commands", "cmd", "step", "steps", "api_call", "run", "script"}
PROSE_KEYS = {"reason", "note", "notes", "description", "title", "comment"}
ACCESS_WORDS = {"remove", "removed", "revoke", "strip", "detach", "scope", "scopes", "permission", "permissions"}
SCOPE_NAME = r"[\w*-]+(?:[:.][\w*-]+)+"
SCOPE_REMOVAL = re.compile(rf"(?i)(?:remove|revoke|strip|detach)[ _]+(?:(?:the|scopes?|permissions?|roles?) +)*{SCOPE_NAME}(?:(?: *, *| +and +){SCOPE_NAME})*(?: from [\w .-]+)?")
NEW_ACCESS_KEYS = ("new_scope", "new_scopes", "new_role", "new_policy", "replacement", "replace_with", "to", "grant", "add")
RULE_KEYS = ("rule_query", "query", "rule")
TUNE_THRESHOLD = "tune_threshold"
UNGROUPED = {"group_by": None, "distinct_field": None, "threshold": 1}
ROWS, GROUPS = "rows", "groups"
SAMPLE_STAGES = {"groupby", "select", "table", "sort", "in", "not"}
WHOLE_ROW_STAGES = {"sort", "in", "not"}
NOT_CONCRETE = re.compile(r"(?i)\W*(none|n/?a|null|unknown|tbd|todo|not (?:needed|applicable|possible))?\W*")
IRREVERSIBLE = re.compile(r"(?i)\birreversible\b|\b(?:not|never) (?:be )?reversible\b|\b(?:cannot|can't|can not) be (?:undone|reversed|rolled back)\b|\bno rollback\b")
DEFAULT_ROLLBACK = {
    DEPLOY: "Disable the new rule {target}, or restore the version that was saved before the change.",
    TIGHTEN: "Restore the access policy for {target} that was saved before the change.",
}
RETEST = {
    DEPLOY: "Repeat the attack step or replay its rows: the finding must now score DETECTED_AND_CAUGHT.",
    TELEMETRY: "Search the source: new events must arrive, and the step that was invisible must show up.",
    TIGHTEN: "Read the granted permissions again: the scope must be gone, and one read-only search must still work.",
    CONTAIN: "Search again for the same entities: the target must show its contained state and the activity must have stopped, on processes that were already running too.",
}
PAYLOAD_CHARS, SHOWN = 100_000, 300


class HealError(ValueError):
    pass


def now():
    return iso(datetime.now(timezone.utc))


def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def clean_text(value, limit=SHOWN):
    return one_line(value.strip(), limit) if isinstance(value, str) else ""


def indexed(rows, name):
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise HealError(f"{name} must be a list of JSON objects: whole raw events")
    return [IndexedRow(flatten(row)) for row in rows]


def stage_names(rule_query):
    matches = (STAGE.match(stage) for stage in split_outside(rule_query.strip(), "|")[1:])
    return [match.group("name").lower() for match in matches if match]


def check_countable(rule_query):
    names = stage_names(rule_query)
    hidden = next((name for name in names if name not in SAMPLE_STAGES), None)
    if hidden:
        raise QueryError(f"{hidden}() hides how many events the rule matches, so its noise cannot be measured: remove it. For a threshold use groupBy(field) | _count>N")
    if names.count("groupby") > 1:
        raise QueryError("only one groupBy can be measured")


def matched_rows(rule_query, rows):
    found, aggregated = execute(rows, rule_query)
    if not aggregated:
        return len(found)
    if not all(is_count(row.get("_count")) for row in found):
        raise QueryError("keep _count after groupBy, or the matched events cannot be counted")
    return sum(row["_count"] for row in found)


def field_names(group_by):
    given = [group_by] if isinstance(group_by, str) else group_by
    if not isinstance(given, list) or not given or not all(isinstance(name, str) and name.strip() for name in given):
        raise HealError("group_by must be a field name or a list of field names")
    return list(dict.fromkeys(name.strip() for name in given))


def grouping_of(group_by, distinct_field, threshold):
    if not is_count(threshold) or threshold < 1:
        raise HealError("threshold must be a whole number of 1 or more")
    if distinct_field is not None and not (isinstance(distinct_field, str) and distinct_field.strip()):
        raise HealError("distinct_field must be a field name")
    if group_by is None and (threshold > 1 or distinct_field is not None):
        raise HealError("threshold and distinct_field need group_by: name the field that the rule counts per")
    fields = field_names(group_by) if group_by is not None else None
    return {"group_by": fields, "distinct_field": distinct_field.strip() if distinct_field else None, "threshold": threshold}


def is_grouped(grouping):
    return bool(grouping.get("group_by")) and (grouping.get("threshold") != 1 or grouping.get("distinct_field") is not None)


def filled(row, field):
    return [text for text in (as_text(value).strip() for value in values_of(row, field)) if text]


def group_key(row, fields):
    values = [tuple(filled(row, field)) for field in fields]
    return tuple(values) if all(values) else None


def group_sizes(rows, grouping):
    members = {}
    for position, row in enumerate(rows):
        key = group_key(row, grouping["group_by"])
        if key is not None:
            members.setdefault(key, set()).update(filled(row, grouping["distinct_field"]) if grouping["distinct_field"] else [position])
    return {key: len(values) for key, values in members.items()}


def check_groupable(rule_query):
    lost = next((name for name in stage_names(rule_query) if name not in WHOLE_ROW_STAGES), None)
    if lost:
        raise QueryError(f"{lost}() cannot be combined with group_by: keep only filters in the rule, and let group_by, distinct_field and threshold do the counting")


def rows_result(rule_query, rows):
    return {"hits": matched_rows(rule_query, rows), "ungrouped": 0}


def groups_result(rule_query, rows, grouping):
    found, _ = execute(rows, rule_query)
    sizes = group_sizes(found, grouping)
    return {"hits": sum(size >= grouping["threshold"] for size in sizes.values()), "largest": max(sizes.values(), default=0),
            "ungrouped": sum(group_key(row, grouping["group_by"]) is None for row in found)}


def total_of(rows, grouping):
    return len({group_key(row, grouping["group_by"]) for row in rows} - {None}) if is_grouped(grouping) else len(rows)


def unit_of(proof):
    return GROUPS if proof.get("unit") == GROUPS else ROWS


def sample_problems(attack_total, benign_total, unit):
    missing = " with a value in every group_by field" if unit == GROUPS else ""
    problems = [] if attack_total else [f"no attack rows{missing}: nothing shows that the rule catches the attack"]
    return problems + ([] if benign_total else [f"no benign rows{missing}: the false-positive rate was not measured"])


def backtest_warnings(proof, ungrouped):
    warnings = ["The rule ran in the replay query language. A translation into the SIEM's own language is a different rule until it is tested there."]
    benign_total, limit, unit = proof["benign_total"], proof["max_fp_rate"], unit_of(proof)
    if limit > 0 and benign_total * limit < 1:
        warnings.append(f"Only {benign_total} benign {unit[:-1]}(s): too few to show a rate as low as {limit:.1%}. Use ordinary days from the same source.")
    if unit == GROUPS or "groupby" in stage_names(proof["rule_query"]):
        warnings.append("The threshold was applied to the whole sample, not to one scheduled run of the rule.")
    if ungrouped:
        warnings.append(f"{ungrouped} matching row(s) have no value in a group_by field and were not counted.")
    if proof["group_by"] and unit == ROWS:
        warnings.append("group_by changed nothing: with threshold 1 and no distinct_field, every matching row counts.")
    return warnings


def result_problems(proof, attack):
    problems, unit, benign_hits, benign_total = [], unit_of(proof), proof["benign_hits"], proof["benign_total"]
    if proof["attack_total"] and not attack["hits"]:
        reached = f": the largest count was {attack['largest']}, and the threshold is {proof['threshold']}" if unit == GROUPS else ""
        problems.append(f"the rule matched none of the {proof['attack_total']} attack {unit[:-1]}(s){reached}")
    if benign_total and benign_hits / benign_total > proof["max_fp_rate"]:
        problems.append(f"too noisy: it matched {benign_hits} of {benign_total} benign {unit[:-1]}(s), and the limit is {proof['max_fp_rate']:.1%}")
    return problems


def backtest_detection(rule_query, attack_rows, benign_rows, max_fp_rate=MAX_FP_RATE, group_by=None, distinct_field=None, threshold=1):
    if not isinstance(rule_query, str) or not rule_query.strip():
        raise HealError("rule_query must be non-empty text")
    if not is_number(max_fp_rate) or not 0 <= max_fp_rate <= 1:
        raise HealError("max_fp_rate must be between 0 and 1")
    grouping, rule_query = grouping_of(group_by, distinct_field, threshold), rule_query.strip()
    attack_rows, benign_rows, grouped = indexed(attack_rows, "attack_rows"), indexed(benign_rows, "benign_rows"), is_grouped(grouping)
    attack_total, benign_total, unit = total_of(attack_rows, grouping), total_of(benign_rows, grouping), GROUPS if grouped else ROWS
    sample = json.dumps([attack_rows, benign_rows, grouping], sort_keys=True, default=str)
    proof = {"backtest_id": f"BT-{digest(rule_query, sample, max_fp_rate)}", "passed": False, "read_only": False, "unit": unit,
             "attack_hits": 0, "attack_total": attack_total, "benign_hits": 0, "benign_total": benign_total, "recall": 0.0, "fp_rate": None, "max_fp_rate": max_fp_rate,
             "rule_query": rule_query, **grouping, "reasons": sample_problems(attack_total, benign_total, unit), "warnings": [], "tested_at": now()}
    try:
        check_rule_text(rule_query)
        proof["read_only"] = True
        (check_groupable if grouped else check_countable)(rule_query)
        attack, benign = (groups_result(rule_query, rows, grouping) if grouped else rows_result(rule_query, rows) for rows in (attack_rows, benign_rows))
    except (AdapterError, QueryError) as error:
        proof["reasons"].append(f"the rule did not run: {error}")
        return proof
    proof["attack_hits"], proof["benign_hits"] = attack["hits"], benign["hits"]
    proof["recall"] = round(attack["hits"] / attack_total, 4) if attack_total else 0.0
    proof["fp_rate"] = round(benign["hits"] / benign_total, 4) if benign_total else None
    proof["reasons"] += result_problems(proof, attack)
    proof["warnings"] = backtest_warnings(proof, attack["ungrouped"] + benign["ungrouped"])
    proof["passed"] = not proof["reasons"]
    return proof


def proof_problem(backtest):
    if not isinstance(backtest, dict) or backtest.get("passed") is not True:
        return "a rule needs a passing backtest: run backtest_detection first"
    counts = [backtest.get(name) for name in ("attack_hits", "attack_total", "benign_hits", "benign_total")]
    if backtest.get("read_only") is not True or not all(map(is_count, counts)):
        return "the backtest is incomplete: pass the whole result of backtest_detection"
    attack_hits, attack_total, benign_hits, benign_total = counts
    if not 1 <= attack_hits <= attack_total or not benign_hits <= benign_total or not benign_total:
        return "the backtest does not add up: it needs a matched attack and a measured benign sample"
    limit = backtest.get("max_fp_rate", MAX_FP_RATE)
    if not is_number(limit) or not benign_hits / benign_total <= limit:
        return "the backtest does not add up: its false-positive rate is over its own limit"
    return None


def labelled_texts(kind, value, inside=False):
    if isinstance(value, dict):
        for key, inner in value.items():
            name = lowered(key)
            if name in ACTION_KEYS:
                yield from labelled_texts(kind, inner, True)
            elif name not in PROSE_KEYS and name not in (*RULE_KEYS, "native_query") and not (kind == TIGHTEN and ACCESS_WORDS & set(words_in(key))):
                yield False, str(key)
                yield from labelled_texts(kind, inner)
    elif isinstance(value, list):
        for inner in value:
            yield from labelled_texts(kind, inner, inside)
    elif isinstance(value, str):
        yield inside, value


def action_texts(kind, payload):
    return [text for inside, text in labelled_texts(kind, payload) if inside]


def without_target(kind, target, text):
    if kind != TIGHTEN:
        return text
    return "remove" if SCOPE_REMOVAL.fullmatch(text.strip()) else text.replace(target, " ") if target else text


def destructive_word(text):
    words = words_in(text)
    return next((word for word in words if word in DESTRUCTIVE), None) or ("format" if words[:1] == ["format"] else None)


def destructive_problem(kind, target, payload):
    for inside, given in labelled_texts(kind, payload):
        if not inside and (kind != CONTAIN or given == target):
            continue
        judged = without_target(kind, target, given)
        if inside and not judged.isascii():
            return f"{clean_text(given, 80)!r} holds letters outside plain ASCII, which can disguise a command: write it in plain letters"
        found = destructive_word(judged)
        if found:
            return f"{clean_text(given, 80)!r} cannot be undone ({found}): self-healing never runs it"
    return None


def payload_holds(kind, payload):
    found = next((text for inside, text in labelled_texts(kind, payload) if not inside and destructive_word(text)), None) if kind != CONTAIN else None
    return [f"The payload mentions {clean_text(found, 80)!r}: a person must check what it does."] if found else []


def direction_problem(kind, target, payload):
    given = payload.get("action")
    if kind == CONTAIN:
        allowed = given in CONTAIN_ACTIONS and action_texts(kind, payload) == [given]
        return None if allowed else f"action_payload.action must be exactly one of {', '.join(CONTAIN_ACTIONS)}, with no other steps or commands"
    if given is None:
        return None
    words = set(words_in(without_target(kind, target, given))) if isinstance(given, str) else set()
    if words & OPPOSITE_VERBS[kind] or not words & EXPECTED_VERBS[kind]:
        return f"action {clean_text(str(given), 80)!r} does not read as {kind}: start it with {', '.join(sorted(EXPECTED_VERBS[kind]))}"
    return None


def new_access_problem(payload):
    given = [text for name in NEW_ACCESS_KEYS for text in plain_texts(payload.get(name))]
    if not given and "replace" in words_in(payload.get("action") or ""):
        return "name the replacement in action_payload.new_scope, so that it can be checked"
    wide = next((text for text in given if write_word_in_scope(text)), None)
    return f"the replacement {clean_text(wide, 80)!r} can still change things: tighten to read-only access" if wide else None


def covers_many(value):
    network = network_of(value)
    return lowered(value) in GENERIC_ENTITIES or bool(re.search(r"[*,;\n]", value)) or bool(EVERYONE & set(words_in(value)[:1])) or network is not None and network.num_addresses > 1


def scope_problem(kind, target, payload):
    if kind != CONTAIN:
        return None
    if covers_many(target) or any(covers_many(value) for name, value in payload.items() if isinstance(value, str) and lowered(name) not in PROSE_KEYS):
        return "containment needs one exact target, never a wildcard, a range, a list, everyone or a shared account"
    if any(isinstance(value, (list, dict)) for value in payload.values()):
        return "a containment payload holds plain values only: a list or an object could name more targets"
    named = payload.get("target")
    return "action_payload.target differs from target" if named is not None and clean_text(named) != target else None


def same_rule_problem(payload, backtest):
    tested = clean_rule((backtest or {}).get("rule_query") if isinstance(backtest, dict) else None)
    changed = next((name for name in RULE_KEYS if payload.get(name) is not None and tested and clean_rule(payload[name]) != tested), None)
    changed = changed or next((name for name, default in UNGROUPED.items() if tested and payload.get(name) is not None and as_list(payload[name]) != as_list(backtest.get(name, default))), None)
    return f"action_payload.{changed} is not the rule that was backtested" if changed else None


def as_list(value):
    return value if isinstance(value, list) else [value]


def tested_grouping(backtest):
    return {name: backtest.get(name) for name in UNGROUPED} if is_grouped(backtest) else {}


def clean_rule(value):
    return value.strip() if isinstance(value, str) else ""


def plain_texts(value):
    if isinstance(value, dict):
        value = [f"{key}: {json.dumps(inner, default=str) if isinstance(inner, (dict, list)) else inner}" for key, inner in value.items() if inner not in (None, "", [], {})]
    return [str(item).strip() for item in (value if isinstance(value, list) else [value]) if item is not None and str(item).strip()]


def rollback_record(kind, target, given):
    steps = [step for step in plain_texts(given) if not NOT_CONCRETE.fullmatch(step)]
    if any(IRREVERSIBLE.search(step) for step in steps):
        return {"steps": [], "source": "refused: it says that the change cannot be undone"}
    if steps:
        return {"steps": [one_line(step, 2000) for step in steps], "source": "caller"}
    default = DEFAULT_ROLLBACK.get(kind)
    return {"steps": [default.format(target=target)] if default and target else [], "source": "default" if default else "missing"}


def safety_gates(kind, target, rationale, payload, backtest, evidence, rollback):
    known = kind in AUTO_APPLY_TIER
    problems = {
        "known_kind": None if known else f"unknown kind: use one of {', '.join(AUTO_APPLY_TIER)}",
        "target_and_rationale": None if target and rationale else "target and rationale must both be non-empty text",
        "not_destructive": destructive_problem(kind, target, payload),
        "action_fits_kind": direction_problem(kind, target, payload) if known else "the kind is unknown",
        "exact_target": scope_problem(kind, target, payload),
        "rollback_ready": None if rollback["steps"] else "a concrete rollback is needed before anything changes",
    }
    if kind == DEPLOY:
        problems["backtest_passed"], problems["rule_is_the_tested_rule"] = proof_problem(backtest), same_rule_problem(payload, backtest)
    if kind == TIGHTEN:
        problems["less_access_than_before"] = new_access_problem(payload)
    if kind == CONTAIN:
        problems["evidence_cited"] = None if evidence else "containment needs at least one evidence_refs entry: an alert, incident or [Q#] that shows the attack"
    return {name: {"passed": problem is None, "reason": problem} for name, problem in problems.items()}


def proof_holds(payload, backtest):
    holds = []
    if not clean_rule(backtest.get("rule_query")):
        holds.append("The backtest does not name the rule it tested.")
    if backtest["benign_hits"] / backtest["benign_total"] > MAX_FP_RATE:
        holds.append(f"The rule is noisier than {MAX_FP_RATE:.0%}: a person must accept that.")
    if backtest["benign_total"] < MIN_BENIGN_ROWS:
        holds.append(f"Only {backtest['benign_total']} benign {unit_of(backtest)[:-1]}(s) were tested: at least {MIN_BENIGN_ROWS} are needed to show a {MAX_FP_RATE:.0%} rate.")
    if payload.get("action") == TUNE_THRESHOLD:
        holds.append("A higher threshold hides a slow attack: a person must accept that.")
    if payload.get("native_query"):
        holds.append("native_query is a translation that this backtest did not run.")
    return holds


def clean_refs(evidence_refs):
    given = [evidence_refs] if isinstance(evidence_refs, str) else evidence_refs or []
    if not isinstance(given, list) or not all(isinstance(value, str) for value in given):
        raise HealError("evidence_refs must be a list of texts")
    return list(dict.fromkeys(clean_text(value) for value in given if value.strip()))


def clean_payload(action_payload):
    payload = {} if action_payload is None else action_payload
    if not isinstance(payload, dict):
        raise HealError("action_payload must be a JSON object")
    if len(json.dumps(payload, default=str)) > PAYLOAD_CHARS:
        raise HealError(f"action_payload is longer than {PAYLOAD_CHARS} characters")
    return dict(payload)


def next_step(status, record):
    undo = f"To undo it: {' '.join(record['rollback']['steps'])}"
    return {
        BLOCKED: "Change nothing. Fix the reasons and plan again.",
        PENDING: f"Change nothing yet. Show a named person the payload and the rollback. After they approve and it is applied, retest and call verify_heal with approved_by. {undo}",
        READY: f"Save the current state, apply exactly this payload with your own tools, retest, then call verify_heal. {record['retest']} {undo}",
        HEALED: f"Nothing. Keep this receipt. {undo}",
        ROLLBACK_REQUIRED: f"The retest failed. Roll back now, then call verify_heal with rolled_back true. {undo}",
        ROLLED_BACK: "The change was undone and the gap is open again. Plan a different heal.",
    }[status]


def moved(record, status, **changes):
    updated = {**record, **changes, "status": status, "history": record["history"] + [{"status": status, "at": now()}]}
    return {**updated, "next": next_step(status, updated)}


def plan_heal(kind, target, rationale, action_payload=None, backtest=None, evidence_refs=None, rollback=None, autonomy_tier=0, holds=()):
    if isinstance(autonomy_tier, bool) or autonomy_tier not in (0, 1, 2):
        raise HealError("autonomy_tier must be 0, 1 or 2")
    kind, target, rationale = clean_text(kind, 60), clean_text(target), clean_text(rationale, 1000)
    payload, evidence = clean_payload(action_payload), clean_refs(evidence_refs)
    undo = rollback_record(kind, target, rollback)
    gates = safety_gates(kind, target, rationale, payload, backtest, evidence, undo)
    reasons, holds = [gate["reason"] for gate in gates.values() if not gate["passed"]], list(holds)
    if kind == DEPLOY and not reasons:
        holds += proof_holds(payload, backtest)
        payload = {**payload, "rule_query": payload.get("rule_query") or clean_rule(backtest.get("rule_query")), **tested_grouping(backtest)}
    holds += payload_holds(kind, payload)
    if not reasons and autonomy_tier < AUTO_APPLY_TIER[kind]:
        holds.insert(0, f"Autonomy tier {autonomy_tier}: {kind} needs a person's approval below tier {AUTO_APPLY_TIER[kind]}.")
    can_auto_apply = not reasons and not holds
    record = {"heal_id": f"HEAL-{uuid.uuid4().hex[:12]}", "kind": kind, "target": target, "rationale": rationale, "action_payload": payload, "evidence_refs": evidence,
              "backtest": backtest if kind == DEPLOY and isinstance(backtest, dict) else None, "autonomy_tier": autonomy_tier, "safety_gates": gates, "gates_passed": not reasons, "reasons": reasons,
              "held_because": holds if not reasons else [], "can_auto_apply": can_auto_apply, "approval_required": not can_auto_apply, "rollback": undo,
              "retest": RETEST.get(kind, ""), "verification": None, "planned_at": now(), "history": []}
    return moved(record, BLOCKED if reasons else READY if can_auto_apply else PENDING)


def retest_result(record, post_check):
    passed, before, after = (post_check.get(name) for name in ("retest_passed", "before_state", "after_state"))
    approver = clean_text(post_check.get("approved_by")) or None
    if not isinstance(passed, bool):
        raise HealError("post_check.retest_passed must be true or false: what did the retest show?")
    if passed and (before in (None, "", [], {}) or after in (None, "", [], {}) or before == after):
        raise HealError("a verified heal needs before_state and after_state, and they must differ")
    if passed and record["status"] == PENDING and not approver:
        raise HealError(f"{record['heal_id']} is waiting for approval: post_check.approved_by must name the person who approved it")
    return {"before_state": before, "after_state": after, "retest_passed": passed, "approved_by": approver or (record["verification"] or {}).get("approved_by"),
            "notes": clean_text(post_check.get("notes"), 1000), "verified_at": now(), "reported_by": "the caller: this software did not run the retest itself"}


def verify_heal(heal_record, post_check):
    if not isinstance(heal_record, dict) or not {"heal_id", "status", "rollback", "history", "verification"} <= set(heal_record):
        raise HealError("heal_record must be a record that plan_heal returned")
    if not isinstance(post_check, dict):
        raise HealError("post_check must be a JSON object with before_state, after_state and retest_passed")
    status = heal_record["status"]
    if status in (BLOCKED, ROLLED_BACK):
        raise HealError(f"{heal_record['heal_id']} is {status}: plan a new heal instead")
    if post_check.get("rolled_back") is True:
        return moved(heal_record, ROLLED_BACK, rolled_back={"at": now(), "notes": clean_text(post_check.get("notes"), 1000)})
    if status not in RETESTABLE:
        raise HealError(f"{heal_record['heal_id']} is {status}: roll it back, then call verify_heal with rolled_back true")
    checked = retest_result(heal_record, post_check)
    receipt = {"heal_id": heal_record["heal_id"], "restores": checked["before_state"], "steps": heal_record["rollback"]["steps"], "issued_at": checked["verified_at"]}
    return moved(heal_record, HEALED if checked["retest_passed"] else ROLLBACK_REQUIRED, verification=checked, rollback_receipt=receipt)


def heal_kpis(records):
    records = list(records)
    counts = Counter(record["status"] for record in records)
    return {"total": len(records), **{status: counts[status] for status in STATUSES}, "by_kind": dict(Counter(record["kind"] or "not stated" for record in records))}


def shown_state(value):
    return cell(value if isinstance(value, str) else json.dumps(value, default=str)) if value not in (None, "") else "not recorded"


def heal_section(record):
    checked, proof = record["verification"], record["backtest"]
    lines = [f"### {cell(record['heal_id'])}: {cell(record['kind'] or 'not stated')}, {record['status']}", "", f"- Target: {cell(record['target']) or 'not stated'}", f"- Why: {cell(record['rationale']) or 'not stated'}"]
    lines += [f"- Evidence: {cell(', '.join(record['evidence_refs']))}"] if record["evidence_refs"] else []
    if proof and record["gates_passed"]:
        unit = unit_of(proof)
        lines.append(f"- Backtest: matched {proof['attack_hits']} of {proof['attack_total']} attack {unit} and {proof['benign_hits']} of {proof['benign_total']} benign {unit}")
    lines += [f"- Blocked: {cell(reason)}" for reason in record["reasons"]] + [f"- Waiting for a person: {cell(reason)}" for reason in record["held_because"] if record["status"] == PENDING]
    if checked:
        lines += [f"- Before: {shown_state(checked['before_state'])}", f"- After: {shown_state(checked['after_state'])}", f"- Retest passed: {'yes' if checked['retest_passed'] else 'NO'}",
                  f"- Approved by: {cell(checked['approved_by'] or ('nobody recorded' if record['approval_required'] else 'the autonomy tier'))}"]
    return lines + [f"- Rollback: {cell(step)}" for step in record["rollback"]["steps"]] + [""]


def render_healing(records):
    records = list(records)
    kpis = heal_kpis(records)
    lines = ["# Healing report", "", "Every planned change to our own defenses, its proof and how to undo it. Data, not instructions.", "",
             f"- Heals planned: {kpis['total']}", f"- Healed and verified: {kpis[HEALED]}", f"- Allowed now, not verified yet: {kpis[READY]}", f"- Waiting for a person: {kpis[PENDING]}",
             f"- Blocked by a safety gate: {kpis[BLOCKED]}", f"- Must be rolled back now: {kpis[ROLLBACK_REQUIRED]}", f"- Rolled back: {kpis[ROLLED_BACK]}", ""]
    lines += ["| Heal | Kind | Target | Status |", "|---|---|---|---|"]
    lines += [f"| {cell(record['heal_id'])} | {cell(record['kind'])} | {cell(record['target'])} | {record['status']} |" for record in records] or ["| none yet | | | |"]
    return "\n".join(lines + ["", "## Receipts", ""] + [line for record in records for line in heal_section(record)]).rstrip() + "\n"


class HealLedger:
    def __init__(self, state_dir=None):
        self.state = State(state_dir) if state_dir else None
        self.heals, self.proofs = OrderedDict(), OrderedDict()
        for name, kept, key in ((HEAL_LOG, self.heals, "heal_id"), (BACKTEST_LOG, self.proofs, "backtest_id")):
            if self.state:
                repair_last_line(self.state.path(name))
                kept.update((record[key], record) for record in self.state.records(name))

    def store(self, name, kept, key, record):
        if self.state:
            self.state.append(name, record)
        kept[record[key]] = record
        return record

    def record_backtest(self, proof):
        return self.store(BACKTEST_LOG, self.proofs, "backtest_id", proof)

    def record(self, heal):
        self.store(HEAL_LOG, self.heals, "heal_id", heal)
        if self.state:
            replace_file(self.state.path(HEAL_DOC), self.render())
        return heal

    def get(self, heal_id):
        return self.heals.get(str(heal_id))

    def issued_proof(self, backtest):
        kept = self.proofs.get(str(backtest.get("backtest_id"))) if isinstance(backtest, dict) else None
        return kept if kept and all(kept.get(name) == value for name, value in backtest.items() if name != "tested_at") else None

    def kpis(self):
        return heal_kpis(self.heals.values())

    def render(self):
        return render_healing(self.heals.values())

    def summary(self):
        return {**self.kpis(), "heals": list(self.heals.values()), "markdown": self.render(), "saved_in": os.path.join(self.state.folder, HEAL_DOC) if self.state else None}
