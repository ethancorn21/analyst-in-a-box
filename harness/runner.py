import concurrent.futures as futures
import hashlib
import json
import os
import platform
import re
import subprocess
import time
from datetime import datetime, timezone

from . import __version__
from .clock import TimeSpecError, iso, parse_duration, parse_time, resolve
from .gate import config_hash, evaluate, review
from .models import BackendError, parse_reply, public_spec

VERDICTS = ("false_positive", "suspicious", "unknown")
ALIASES = {
    "benign": "false_positive", "fp": "false_positive", "false positive": "false_positive",
    "malicious": "suspicious", "true_positive": "suspicious", "true positive": "suspicious", "escalate": "suspicious",
    "needs_investigation": "unknown", "uncertain": "unknown", "inconclusive": "unknown",
}
REQUIRED = ("alert_id", "time", "module", "rule_id")
LEAK_KEYS = {
    "disposition", "resolution", "resolution_notes", "resolved", "resolved_at", "resolved_by", "verdict", "status", "state",
    "closed", "closed_at", "closed_by", "close_reason", "closure_reason", "analyst_notes", "notes", "comments", "assignee",
    "assigned_to", "owner", "label", "labels", "truth", "is_true_positive", "true_positive", "false_positive", "outcome",
    "case_status", "incident_status", "tags", "classification", "determination",
}
NESTED_LEAK_KEYS = {
    "disposition", "resolution", "resolution_notes", "resolved_at", "resolved_by", "verdict", "closed_at", "closed_by",
    "close_reason", "closure_reason", "analyst_notes", "assigned_to", "assignee", "truth", "is_true_positive", "true_positive",
    "false_positive", "case_status", "incident_status", "classification", "determination", "comments",
}
RESULT_CHARS = 8000
REVIEW_REPLIES = 3
FRAME_TAG = re.compile(r"<(?=/?(?:tool_result|alert)\b)", re.I)
REVIEW_MESSAGES = {
    "evidence_gap": "Your close is not accepted yet. A deterministic evidence check found a gap in what you retrieved: {detail}.\n"
                    "Retrieve exactly what is missing (an event or a record whole, without groupBy or select; a baseline may be grouped), then decide again from what it shows. "
                    "If it does not exist, or it is weak, do not close.",
    "target_side_unsearched": "Before this is final, one lookup is missing: {detail}. Records and admin actions are often logged under the person who did the work.\n"
                              "Run that one query over the last 30 days without groupBy or select, so any record comes back whole, then give your verdict again from all the evidence. "
                              "This is a completeness check, not a hint about the answer.",
}
SHORTER = "Your last reply was cut off before it was complete. Keep the reasoning short and reply now with one JSON object."
PROTOCOL = """# Reply protocol
Reply with exactly one JSON object and nothing else, one per turn.
To run a query: {{"action": "query", "query": "<query in the dialect the adapter contract gives>", "start": "-24h", "end": "now"}}
  start and end are relative to the alert time ("-30d", "-2h", "+30m"), "now" (the investigation clock), or ISO-8601 UTC. Nothing after "now" is visible.
To finish: {{"action": "verdict", "verdict": "false_positive" | "suspicious" | "unknown", "confidence": 0.0-1.0, "reason": "<one to three sentences citing the retrieved evidence that decided it>"}}
Verdicts: "false_positive" means the evidence shows the activity is benign and authorized; the alert is closed with no human review. "suspicious" means malicious, or the account or asset needs action from a person. "unknown" means the evidence does not settle it; a person reviews it.
You have at most {max_turns} replies for this alert, including the verdict."""


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


def read_jsonl(path):
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def leaky(key, keys):
    lowered = key.lower()
    return lowered in keys or lowered.rsplit(".", 1)[-1] in keys


def strip_nested(value, keys, path, removed):
    if isinstance(value, dict):
        out = {}
        for key, inner in value.items():
            if leaky(key, keys):
                removed.append(f"{path}{key}")
                continue
            out[key] = strip_nested(inner, keys, f"{path}{key}.", removed)
        return out
    if isinstance(value, list):
        return [strip_nested(inner, keys, path, removed) for inner in value]
    return value


def strip_leaks(alert, extra=()):
    extra = {k.lower() for k in extra}
    top, nested = LEAK_KEYS | extra, NESTED_LEAK_KEYS | extra
    removed = []
    clean = {}
    for key, value in alert.items():
        if leaky(key, top):
            removed.append(key)
        elif key == "entities":
            clean[key] = value
        else:
            clean[key] = strip_nested(value, nested, f"{key}.", removed)
    return clean, removed


def load_alerts(path, extra_strip=()):
    alerts, stripped = [], {}
    seen = set()
    for number, alert in enumerate(read_jsonl(path), 1):
        missing = [k for k in REQUIRED if alert.get(k) in (None, "")]
        if missing:
            raise ValueError(f"{path} line {number}: missing {', '.join(missing)}")
        if alert["alert_id"] in seen:
            raise ValueError(f"{path} line {number}: duplicate alert_id {alert['alert_id']}")
        seen.add(alert["alert_id"])
        parse_time(alert["time"])
        clean, removed = strip_leaks(alert, extra_strip)
        for key in removed:
            stripped[key] = stripped.get(key, 0) + 1
        alerts.append(clean)
    return alerts, stripped


def in_holdout(alert_id, fraction, salt="analyst-harness"):
    digest = hashlib.sha256(f"{salt}:{alert_id}".encode()).hexdigest()
    return int(digest[:8], 16) / 2 ** 32 < fraction


def select_split(alerts, split, fraction, salt="analyst-harness"):
    if split == "all":
        return alerts
    want = split == "holdout"
    return [a for a in alerts if in_holdout(a["alert_id"], fraction, salt) == want]


def as_of_for(alert, window):
    alert_time = parse_time(alert["time"])
    limit = alert_time + parse_duration(window)
    if alert.get("as_of"):
        return alert_time, min(parse_time(alert["as_of"]), limit)
    return alert_time, limit


def norm_verdict(value):
    text = str(value or "").strip().lower().replace("-", "_")
    text = ALIASES.get(text, ALIASES.get(text.replace("_", " "), text))
    return text if text in VERDICTS else None


def build_system(prompt, contract, max_turns):
    contract = re.sub(r"<!--.*?-->", "", contract, flags=re.S)
    return f"{prompt.strip()}\n\n# Adapter contract\n{contract.strip()}\n\n{PROTOCOL.format(max_turns=max_turns)}"


def unframe(text):
    return FRAME_TAG.sub(r"\\u003c", text)


def first_message(alert, alert_time, as_of):
    shown = {k: v for k, v in alert.items() if k != "as_of"}
    return (
        f"<alert>\n{unframe(json.dumps(shown, indent=1, default=str))}\n</alert>\n"
        f"Alert time: {iso(alert_time)}. Investigation clock (\"now\", as_of): {iso(as_of)}. Nothing after as_of is visible."
    )


def render(result):
    rows = result["rows"]
    notes = [f"rows: {len(rows)}"]
    if result["truncated"]:
        total = result.get("total_hint")
        notes.append(f"TRUNCATED: more rows matched{f' (about {total})' if total else ''}; narrow the query or aggregate")
    if result["aggregated"]:
        notes.append("aggregate result")
    if result["clamped"]:
        notes.append("end clamped to as_of")
    if result.get("untimed_rows"):
        notes.append(f"{result['untimed_rows']} row(s) had no readable timestamp")
    notes.append(f"window {result['window'][0]} .. {result['window'][1]}")
    lines, used, shown = [", ".join(notes)], 0, 0
    for row in rows:
        line = unframe(json.dumps(row, separators=(",", ":"), default=str))
        if used + len(line) > RESULT_CHARS:
            lines.append(f"... {len(rows) - shown} more rows not shown (display limit); narrow the query or aggregate")
            break
        lines.append(line)
        used += len(line)
        shown += 1
    return "\n".join(lines), shown < len(rows)


def run_query(adapter, obj, alert_time, as_of):
    record = {"expr": str(obj.get("query") or ""), "start": obj.get("start", "-24h"), "end": obj.get("end", "now")}
    try:
        start = resolve(record["start"], alert_time, as_of)
        end = resolve(record["end"], alert_time, as_of)
        result = adapter.guarded_query(record["expr"], start, end, as_of)
    except (TimeSpecError, ValueError) as error:
        record.update(error=str(error), rows=[])
        return record, f"ERROR: {error}"
    except Exception as error:
        record.update(error=f"{type(error).__name__}: {error}", rows=[])
        return record, f"ERROR: adapter failed: {type(error).__name__}: {error}"
    text, display_cut = render(result)
    record.update(result, display_truncated=display_cut)
    return record, text


def repairing(before, after):
    return after["kind"] == "evidence_gap" and (before["kind"] != "evidence_gap" or set(after["checks"]) < set(before["checks"]))


def request_review(case, alert, gate_config, gate_retries):
    done = case["reviews"]
    if len(done) > gate_retries or gate_retries < 1:
        return None
    found = review(alert, case["model_verdict"], case["model_reason"], case["queries"], gate_config, case["alert_time"], case["as_of"], case["reviews"])
    if not found or len(done) == gate_retries and not repairing(done[-1], found):
        return None
    case["reviews"].append({**found, "verdict": case["model_verdict"], "reason": case["model_reason"], "confidence": case["confidence"], "after_queries": len(case["queries"])})
    case.update(model_verdict=None, model_reason=None, confidence=None)
    return REVIEW_MESSAGES[found["kind"]].format(detail=found["detail"])


def investigate(alert, adapter, client, system, gate_config, max_turns=8, window="90m", max_tokens=None, gate_retries=1):
    alert_time, as_of = as_of_for(alert, window)
    messages = [{"role": "user", "content": first_message(alert, alert_time, as_of)}]
    case = {
        "alert_id": alert["alert_id"], "module": alert.get("module"), "source": alert.get("source"),
        "rule_id": alert.get("rule_id"), "severity": alert.get("severity"),
        "alert_time": iso(alert_time), "as_of": iso(as_of),
        "model_verdict": None, "model_reason": None, "confidence": None,
        "turns": [], "queries": [], "tokens_in": 0, "tokens_out": 0, "seconds": 0.0,
        "tool_calls": 0, "tool_errors": 0, "protocol_errors": 0, "error": None, "error_kind": None,
        "reviews": [], "runaways_recovered": 0, "alert": alert,
    }
    turn, limit = -1, max_turns
    while turn + 1 < limit:
        turn += 1
        try:
            out = client.complete(system, messages, max_tokens)
        except BackendError as error:
            case["seconds"] += error.seconds
            case["tokens_out"] += error.tokens_out
            if error.kind == "runaway" and gate_retries and not case["runaways_recovered"] and turn < limit - 1:
                case["runaways_recovered"] += 1
                messages[-1] = {"role": "user", "content": f"{messages[-1]['content']}\n{SHORTER}"}
                continue
            case.update(error=str(error), error_kind=error.kind)
            break
        case["tokens_in"] += out.get("tokens_in") or 0
        case["tokens_out"] += out.get("tokens_out") or 0
        case["seconds"] += out.get("seconds") or 0
        text = out.get("text") or ""
        entry = {"reply": text[:4000]}
        case["turns"].append(entry)
        messages.append({"role": "assistant", "content": text})
        left = limit - turn - 1
        obj = parse_reply(text)
        action = (obj or {}).get("action") or ("verdict" if obj and "verdict" in obj else "")
        if obj is None or action not in ("query", "verdict"):
            entry["problem"] = "not a JSON reply object" if obj is None else f"unknown action {action!r}"
            case["protocol_errors"] += 1
            messages.append({"role": "user", "content": "That was not one JSON object with action query or verdict. Reply with exactly one JSON object as specified." + (" This is your last reply: give your verdict now." if left <= 1 else "")})
            continue
        if action == "verdict":
            verdict = norm_verdict(obj.get("verdict"))
            if verdict:
                entry["verdict"] = verdict
                case.update(model_verdict=verdict, model_reason=str(obj.get("reason", ""))[:1200], confidence=obj.get("confidence"))
                feedback = request_review(case, alert, gate_config, gate_retries)
                if feedback is None:
                    break
                limit = max(limit, turn + 1 + REVIEW_REPLIES)
                messages.append({"role": "user", "content": f"{feedback}\n{limit - turn - 1} replies left."})
                continue
            entry["problem"] = "bad verdict value"
            case["protocol_errors"] += 1
            messages.append({"role": "user", "content": 'verdict must be "false_positive", "suspicious" or "unknown".'})
            continue
        if left <= 0:
            break
        case["tool_calls"] += 1
        record, shown = run_query(adapter, obj, alert_time, as_of)
        if record.get("error"):
            case["tool_errors"] += 1
        entry["query_index"] = len(case["queries"])
        case["queries"].append(record)
        tail = "This is your last reply: give your verdict now." if left <= 1 else f"{left} replies left."
        messages.append({"role": "user", "content": f"<tool_result>\n{shown}\n</tool_result>\n{tail}"})
    if case["model_verdict"] is None and not case["error"]:
        case.update(error="no verdict within the turn limit", error_kind="turn_cap")
    case["seconds"] = round(case["seconds"], 3)
    return finalize(case, alert, gate_config)


def finalize(case, alert, gate_config):
    verdict = case["model_verdict"] or "unknown"
    gate = evaluate(alert, verdict, case.get("model_reason") or "", case["queries"], gate_config, case["alert_time"], case["as_of"], case.get("reviews") or ())
    case["gate"] = gate
    if verdict == "false_positive" and not gate["vetoed"]:
        case.update(final_verdict="false_positive", outcome="closed")
    else:
        case.update(final_verdict="unknown" if gate["vetoed"] else verdict, outcome="escalated")
    return case


def safe_investigate(alert, adapter, client, system, gate_config, max_turns, window, max_tokens, gate_retries=1):
    try:
        return investigate(alert, adapter, client, system, gate_config, max_turns, window, max_tokens, gate_retries)
    except Exception as error:
        alert_time, as_of = as_of_for(alert, window)
        return {
            "alert_id": alert["alert_id"], "module": alert.get("module"), "source": alert.get("source"),
            "rule_id": alert.get("rule_id"), "severity": alert.get("severity"),
            "alert_time": iso(alert_time), "as_of": iso(as_of),
            "model_verdict": None, "model_reason": None, "confidence": None,
            "turns": [], "queries": [], "tokens_in": 0, "tokens_out": 0, "seconds": 0.0,
            "tool_calls": 0, "tool_errors": 0, "protocol_errors": 0, "reviews": [], "runaways_recovered": 0,
            "error": f"{type(error).__name__}: {error}", "error_kind": "harness_error", "alert": alert,
            "gate": {"applied": False, "vetoed": False, "decision": "escalate", "gate_reasons": [], "gate_warnings": [], "notes": []},
            "final_verdict": "unknown", "outcome": "escalated",
        }


def git_commit(path):
    try:
        out = subprocess.run(["git", "-C", path, "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() or None


def replay(alerts, adapter, client, prompt_path, contract_path, gate_config, out_dir, max_turns=8, window="90m",
           workers=4, max_tokens=None, meta_extra=None, progress=None, gate_retries=1):
    with open(prompt_path, encoding="utf-8") as handle:
        prompt = handle.read()
    with open(contract_path, encoding="utf-8") as handle:
        contract = handle.read()
    system = build_system(prompt, contract, max_turns)
    os.makedirs(out_dir, exist_ok=True)
    started = datetime.now(timezone.utc)
    meta = {
        "harness_version": __version__,
        "harness_commit": git_commit(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "started": iso(started),
        "model": public_spec(client.spec),
        "adapter": type(adapter).__name__,
        "prompt": {"path": prompt_path, "sha256": sha256_text(prompt)},
        "contract": {"path": contract_path, "sha256": sha256_text(contract)},
        "system_sha256": sha256_text(system),
        "gate": {"config_hash": config_hash(gate_config), "config": gate_config},
        "max_turns": max_turns, "gate_retries": gate_retries, "as_of_window": window, "workers": workers,
        "alerts": len(alerts), "python": platform.python_version(),
    }
    meta.update(meta_extra or {})
    cases = []
    path = os.path.join(out_dir, "cases.jsonl")
    with open(path, "w", encoding="utf-8") as handle, futures.ThreadPoolExecutor(max(1, workers)) as pool:
        jobs = {pool.submit(safe_investigate, a, adapter, client, system, gate_config, max_turns, window, max_tokens, gate_retries): a for a in alerts}
        for job in futures.as_completed(jobs):
            case = job.result()
            cases.append(case)
            handle.write(json.dumps(case, default=str) + "\n")
            handle.flush()
            if progress:
                progress(case, len(cases), len(alerts))
    cases.sort(key=lambda c: str(c["alert_id"]))
    with open(path, "w", encoding="utf-8") as handle:
        for case in cases:
            handle.write(json.dumps(case, default=str) + "\n")
    meta["finished"] = iso(datetime.now(timezone.utc))
    meta["wall_seconds"] = round(time.time() - started.timestamp(), 2)
    with open(os.path.join(out_dir, "run_meta.json"), "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=1, default=str)
    return cases, meta
