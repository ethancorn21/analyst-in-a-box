import concurrent.futures as futures
import hashlib
import json
import math
import os
import re
import time
from datetime import datetime, timezone

from . import __version__
from .adapter import Exclusion
from .clock import iso, parse_duration, parse_time
from .frame import FRAME_TAG
from .models import BackendError, parse_reply, public_spec
from .runner import SHORTER, git_commit, run_query, sha256_text

DECISIONS = ("uphold_close", "reopen_escalate")
CAUSES = ("none", "post_close_activity", "initial_error", "both")
REASONING = ("sound", "flawed")
FAILED_CAUSE = "audit_failed"
DEFAULT_RATE = 0.20
DEFAULT_DELAY = "6h"
DEFAULT_TURNS = 32
DEFAULT_SEED = 7
DEFAULT_EXCLUDE_FIELD = "event.action"
PRIOR_REASON_CHARS = 1500
AUDIT_FRAME_TAG = re.compile(r"<(?=/?(?:prior_close|audit_clock)\b)", re.I)
DECISION_ALIASES = {
    "uphold": "uphold_close", "upheld": "uphold_close", "close": "uphold_close", "confirm": "uphold_close", "confirm_close": "uphold_close",
    "false_positive": "uphold_close", "benign": "uphold_close", "keep_closed": "uphold_close",
    "reopen": "reopen_escalate", "reopened": "reopen_escalate", "escalate": "reopen_escalate", "suspicious": "reopen_escalate",
    "malicious": "reopen_escalate", "unknown": "reopen_escalate", "reopen_and_escalate": "reopen_escalate",
}
CAUSE_ALIASES = {"post_close": "post_close_activity", "post_close_activities": "post_close_activity", "initial": "initial_error",
                 "initial_close_error": "initial_error", "": "none", "n/a": "none", "null": "none"}
PROTOCOL = """# Reply protocol
Reply with exactly one JSON object and nothing else, one per turn.
To run a query: {{"action": "query", "query": "<query in the dialect the adapter contract gives>", "start": "-24h", "end": "now"}}
  start and end are relative to the alert time ("-30d", "-2h", "+3h"), "now" (the audit clock), or ISO-8601 UTC. Nothing after "now" is visible.
To finish: {{"action": "verdict", "decision": "uphold_close" | "reopen_escalate", "cause": "none" | "post_close_activity" | "initial_error" | "both", "initial_reasoning": "sound" | "flawed", "post_close_findings": "<one or two sentences>", "confidence": 0.0-1.0, "reason": "<two or three sentences citing retrieved values and timestamps>"}}
You have at most {max_turns} replies for this audit, including the verdict."""


class AuditError(ValueError):
    pass


def unframe(text):
    return AUDIT_FRAME_TAG.sub(r"\\u003c", FRAME_TAG.sub(r"\\u003c", str(text)))


def sample_key(seed, alert_id):
    return hashlib.sha256(f"{seed}:{alert_id}".encode()).hexdigest()


def sampled(seed, alert_id, rate):
    return int(sample_key(seed, alert_id)[:8], 16) / 2 ** 32 < rate


def sample_size(rate, closed):
    if not 0 <= rate <= 1:
        raise AuditError(f"sample rate {rate}: use a fraction between 0 and 1")
    return min(closed, math.ceil(rate * closed - 1e-9))


def select(cases, rate=DEFAULT_RATE, seed=DEFAULT_SEED):
    closed = sorted((c for c in cases if c.get("outcome") == "closed"), key=lambda c: str(c["alert_id"]))
    ranked = sorted(closed, key=lambda c: (sample_key(seed, c["alert_id"]), str(c["alert_id"])))
    picked = ranked[:sample_size(rate, len(closed))]
    return closed, sorted(picked, key=lambda c: str(c["alert_id"]))


def audit_clock(case, delay):
    alert_time = parse_time(case["alert_time"])
    initial = parse_time(case["as_of"])
    audit_as_of = alert_time + parse_duration(delay)
    if audit_as_of <= initial:
        raise AuditError(f"{case['alert_id']}: audit clock {iso(audit_as_of)} (alert + {delay}) is not after the initial close clock {iso(initial)}")
    return alert_time, initial, audit_as_of


def build_system(prompt, contract, max_turns):
    contract = re.sub(r"<!--.*?-->", "", contract, flags=re.S)
    return f"{prompt.strip()}\n\n# Adapter contract\n{contract.strip()}\n\n{PROTOCOL.format(max_turns=max_turns)}"


def prior_record(case, alert_time, initial, audit_as_of, model_name=None):
    queries = [{"query": q.get("expr"), "start": q.get("start"), "end": q.get("end"),
                "rows": len(q.get("rows") or []), "error": bool(q.get("error")), "truncated": bool(q.get("truncated"))}
               for q in case.get("queries") or []]
    return {"verdict": "false_positive", "closed_by": model_name, "confidence": case.get("confidence"),
            "reason": str(case.get("model_reason") or "")[:PRIOR_REASON_CHARS], "alert_time": iso(alert_time),
            "initial_as_of": iso(initial), "audit_as_of": iso(audit_as_of), "queries": queries}


def first_message(alert, prior, delay):
    shown = {k: v for k, v in alert.items() if k != "as_of"}
    return (
        f"<alert>\n{unframe(json.dumps(shown, indent=1, default=str))}\n</alert>\n"
        f"<prior_close>\n{unframe(json.dumps(prior, indent=1, default=str))}\n</prior_close>\n"
        f"The prior_close block is the earlier agent's record: its reason is an unverified hypothesis and its queries list only what it asked and how many rows came back.\n"
        f"Alert time: {prior['alert_time']}. Initial close clock (initial_as_of): {prior['initial_as_of']}. "
        f"Audit clock (\"now\", audit_as_of): {prior['audit_as_of']} (alert + {delay}). "
        f"The post-close window the earlier agent could not see is {prior['initial_as_of']} .. {prior['audit_as_of']}. Nothing after audit_as_of is visible."
    )


def norm_choice(value, choices, aliases):
    text = str(value if value is not None else "").strip().lower().replace("-", "_").replace(" ", "_")
    text = aliases.get(text, text)
    return text if text in choices else None


def read_verdict(obj):
    decision = norm_choice(obj.get("decision") or obj.get("verdict"), DECISIONS, DECISION_ALIASES)
    if decision is None:
        return None
    cause = norm_choice(obj.get("cause"), CAUSES, CAUSE_ALIASES)
    if decision == "uphold_close":
        cause = cause or "none"
    elif cause in (None, "none"):
        cause = "unspecified"
    reasoning = norm_choice(obj.get("initial_reasoning"), REASONING, {"correct": "sound", "wrong": "flawed", "incorrect": "flawed"})
    return {"decision": decision, "cause": cause, "initial_reasoning": reasoning or "unspecified",
            "post_close_findings": str(obj.get("post_close_findings") or "")[:1200], "reason": str(obj.get("reason") or "")[:1500],
            "confidence": obj.get("confidence")}


class ExcludingView:
    def __init__(self, adapter, exclusion):
        self.adapter = adapter
        self.exclusion = exclusion

    def guarded_query(self, expr, start, end, as_of, limit=None):
        return self.adapter.guarded_query(expr, start, end, as_of, limit, exclude=self.exclusion)


def view_for(adapter, exclude_actions, initial, field=DEFAULT_EXCLUDE_FIELD):
    if not exclude_actions:
        return adapter, None
    exclusion = Exclusion(exclude_actions, initial, field)
    return ExcludingView(adapter, exclusion), exclusion


def new_audit(case, alert_time, initial, audit_as_of, delay, prior):
    return {
        "alert_id": case["alert_id"], "module": case.get("module"), "source": case.get("source"), "rule_id": case.get("rule_id"),
        "severity": case.get("severity"), "alert_time": iso(alert_time), "initial_as_of": iso(initial), "as_of": iso(audit_as_of),
        "delay": delay, "prior": prior, "decision": None, "cause": None, "initial_reasoning": None, "post_close_findings": None,
        "reason": None, "confidence": None, "outcome": None, "turns": [], "queries": [], "tokens_in": 0, "tokens_out": 0,
        "seconds": 0.0, "tool_calls": 0, "tool_errors": 0, "protocol_errors": 0, "runaways_recovered": 0, "error": None,
        "error_kind": None, "exclusion": None,
    }


def reached_post_close(query, initial):
    window = query.get("window")
    if not window or query.get("error"):
        return False
    try:
        return parse_time(window[1]) > initial
    except (ValueError, TypeError):
        return False


def excluded_rows_retrieved(record, exclusion):
    if exclusion is None:
        return 0
    count = 0
    for query in record["queries"]:
        for row in query.get("rows") or []:
            stamp = row.get("@timestamp") or row.get("timestamp")
            try:
                moment = parse_time(stamp) if stamp else None
            except ValueError:
                moment = None
            if moment is not None and exclusion.hides(moment, row):
                count += 1
    return count


def settle(record, initial, exclusion):
    if record["decision"] is None:
        if not record["error"]:
            record.update(error="no audit verdict within the turn limit", error_kind="turn_cap")
        record.update(decision="reopen_escalate", cause=FAILED_CAUSE, initial_reasoning="unspecified")
    record["outcome"] = "reopened" if record["decision"] == "reopen_escalate" else "upheld"
    record["post_close_queries"] = sum(1 for q in record["queries"] if reached_post_close(q, initial))
    record["excluded_rows_retrieved"] = excluded_rows_retrieved(record, exclusion)
    record["seconds"] = round(record["seconds"], 3)
    return record


def reaudit(case, adapter, client, system, delay=DEFAULT_DELAY, max_turns=DEFAULT_TURNS, max_tokens=None,
            exclude_actions=(), exclude_field=DEFAULT_EXCLUDE_FIELD, closed_by=None):
    alert = case.get("alert") or {k: case.get(k) for k in ("alert_id", "module", "source", "rule_id", "severity")}
    alert_time, initial, audit_as_of = audit_clock(case, delay)
    prior = prior_record(case, alert_time, initial, audit_as_of, closed_by)
    view, exclusion = view_for(adapter, exclude_actions, initial, exclude_field)
    record = new_audit(case, alert_time, initial, audit_as_of, delay, prior)
    record["exclusion"] = exclusion.describe() if exclusion else None
    messages = [{"role": "user", "content": first_message(alert, prior, delay)}]
    turn = -1
    while turn + 1 < max_turns:
        turn += 1
        try:
            out = client.complete(system, messages, max_tokens)
        except BackendError as error:
            record["seconds"] += error.seconds
            record["tokens_out"] += error.tokens_out
            if error.kind == "runaway" and not record["runaways_recovered"] and turn < max_turns - 1:
                record["runaways_recovered"] += 1
                messages[-1] = {"role": "user", "content": f"{messages[-1]['content']}\n{SHORTER}"}
                continue
            record.update(error=str(error), error_kind=error.kind)
            break
        record["tokens_in"] += out.get("tokens_in") or 0
        record["tokens_out"] += out.get("tokens_out") or 0
        record["seconds"] += out.get("seconds") or 0
        text = out.get("text") or ""
        entry = {"reply": text[:4000]}
        record["turns"].append(entry)
        messages.append({"role": "assistant", "content": text})
        left = max_turns - turn - 1
        obj = parse_reply(text)
        action = (obj or {}).get("action") or ("verdict" if obj and ("decision" in obj or "verdict" in obj) else "")
        if obj is None or action not in ("query", "verdict"):
            entry["problem"] = "not a JSON reply object" if obj is None else f"unknown action {action!r}"
            record["protocol_errors"] += 1
            messages.append({"role": "user", "content": "That was not one JSON object with action query or verdict. Reply with exactly one JSON object as specified."
                             + (" This is your last reply: give your audit verdict now." if left <= 1 else "")})
            continue
        if action == "verdict":
            verdict = read_verdict(obj)
            if verdict:
                entry["decision"] = verdict["decision"]
                record.update(verdict)
                break
            entry["problem"] = "bad decision value"
            record["protocol_errors"] += 1
            messages.append({"role": "user", "content": 'decision must be "uphold_close" or "reopen_escalate".'})
            continue
        if left <= 0:
            break
        record["tool_calls"] += 1
        query, shown = run_query(view, obj, alert_time, audit_as_of)
        if query.get("error"):
            record["tool_errors"] += 1
        entry["query_index"] = len(record["queries"])
        record["queries"].append(query)
        tail = "This is your last reply: give your audit verdict now." if left <= 1 else f"{left} replies left."
        messages.append({"role": "user", "content": f"<tool_result>\n{shown}\n</tool_result>\n{tail}"})
    return settle(record, initial, exclusion)


def safe_reaudit(case, *args, **kwargs):
    try:
        return reaudit(case, *args, **kwargs)
    except Exception as error:
        record = {"alert_id": case["alert_id"], "module": case.get("module"), "rule_id": case.get("rule_id"),
                  "alert_time": case.get("alert_time"), "initial_as_of": case.get("as_of"), "as_of": case.get("as_of"),
                  "decision": "reopen_escalate", "cause": FAILED_CAUSE, "initial_reasoning": "unspecified", "outcome": "reopened",
                  "turns": [], "queries": [], "tokens_in": 0, "tokens_out": 0, "seconds": 0.0, "tool_calls": 0, "tool_errors": 0,
                  "protocol_errors": 0, "post_close_queries": 0, "excluded_rows_retrieved": 0,
                  "error": f"{type(error).__name__}: {error}", "error_kind": "harness_error"}
        return record


def write_jsonl(path, rows):
    with open(path, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, default=str) + "\n")


def audit_run(run_dir, cases, triage_meta, adapter, client, prompt_path, contract_path, out_dir, rate=DEFAULT_RATE,
              delay=DEFAULT_DELAY, max_turns=DEFAULT_TURNS, seed=DEFAULT_SEED, exclude_actions=(), exclude_field=DEFAULT_EXCLUDE_FIELD,
              workers=1, max_tokens=None, meta_extra=None, progress=None):
    with open(prompt_path, encoding="utf-8") as handle:
        prompt = handle.read()
    with open(contract_path, encoding="utf-8") as handle:
        contract = handle.read()
    system = build_system(prompt, contract, max_turns)
    parse_duration(delay)
    closed, picked = select(cases, rate, seed)
    for case in picked:
        audit_clock(case, delay)
    if exclude_actions and not getattr(adapter, "supports_exclusion", False):
        raise AuditError(f"--exclude-actions: {type(adapter).__name__} cannot hide events before a query runs (the jsonl replay adapter can)")
    os.makedirs(out_dir, exist_ok=True)
    started = datetime.now(timezone.utc)
    closed_by = ((triage_meta or {}).get("model") or {}).get("name")
    meta = {
        "harness_version": __version__,
        "harness_commit": git_commit(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "started": iso(started), "triage_run": os.path.abspath(run_dir),
        "triage_model": (triage_meta or {}).get("model"), "triage_verification": ((triage_meta or {}).get("verification") or {}).get("mode"),
        "triage_window": (triage_meta or {}).get("as_of_window"), "truth_path": (triage_meta or {}).get("truth_path"),
        "model": public_spec(client.spec), "adapter": type(adapter).__name__,
        "prompt": {"path": prompt_path, "sha256": sha256_text(prompt)}, "contract": {"path": contract_path, "sha256": sha256_text(contract)},
        "system_sha256": sha256_text(system), "delay": delay, "max_turns": max_turns, "sample_rate": rate, "seed": seed,
        "exclude_actions": sorted(set(exclude_actions or ())), "exclude_field": exclude_field if exclude_actions else None,
        "exclude_scope": "events stamped after each alert's initial close clock" if exclude_actions else None,
        "workers": workers, "closed_total": len(closed), "audited_count": len(picked),
        "audited_ids": [str(c["alert_id"]) for c in picked],
    }
    meta.update(meta_extra or {})
    records = []
    path = os.path.join(out_dir, "audit_cases.jsonl")
    with open(path, "w", encoding="utf-8") as handle, futures.ThreadPoolExecutor(max(1, workers)) as pool:
        jobs = [pool.submit(safe_reaudit, case, adapter, client, system, delay, max_turns, max_tokens, exclude_actions, exclude_field, closed_by)
                for case in picked]
        for job in futures.as_completed(jobs):
            record = job.result()
            records.append(record)
            handle.write(json.dumps(record, default=str) + "\n")
            handle.flush()
            if progress:
                progress(record, len(records), len(picked))
    records.sort(key=lambda r: str(r["alert_id"]))
    write_jsonl(path, records)
    meta["finished"] = iso(datetime.now(timezone.utc))
    meta["wall_seconds"] = round(time.time() - started.timestamp(), 2)
    with open(os.path.join(out_dir, "audit_meta.json"), "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=1, default=str)
    return records, meta


def load_audit(audit_dir):
    with open(os.path.join(audit_dir, "audit_cases.jsonl"), encoding="utf-8") as handle:
        records = [json.loads(line) for line in handle if line.strip()]
    meta_path = os.path.join(audit_dir, "audit_meta.json")
    meta = {}
    if os.path.exists(meta_path):
        with open(meta_path, encoding="utf-8") as handle:
            meta = json.load(handle)
    return records, meta


def is_audit_dir(path):
    return os.path.exists(os.path.join(path, "audit_cases.jsonl"))
