import concurrent.futures as futures
import hashlib
import json
import os
import platform
import re
import subprocess
import time
from datetime import datetime, timezone

from . import __version__, assets
from .clock import TimeSpecError, iso, parse_time, resolve, window_end
from .frame import RESULT_CHARS, render, unframe
from .models import BackendError, parse_reply, public_spec
from .verify import Verifier, fresh_state

VERDICTS = ("false_positive", "suspicious", "unknown")
ALIASES = {
    "benign": "false_positive", "fp": "false_positive", "false positive": "false_positive",
    "malicious": "suspicious", "true_positive": "suspicious", "true positive": "suspicious", "escalate": "suspicious",
    "needs_investigation": "unknown", "uncertain": "unknown", "inconclusive": "unknown",
}
REQUIRED = ("alert_id", "time", "module", "rule_id")
CLOSE_CLAIMS = ("red_lines", "citations", "attribution_basis", "gate_checks")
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
DISPOSITION_LANGUAGE = re.compile(
    r"(?i)(true[ _-]?positive|false[ _-]?positive|benign[ _-]?positive|confirmed (malicious|benign|compromise)|closed as|resolved as|not malicious)")
FOLLOWUP_REPLIES = 3
FOLLOWUP = ("A verifier reviewed your proposed close and needs one answer before it can be accepted: {question}\n"
            "Answer it with one or two queries, then give your verdict again from all the evidence. "
            "This is a completeness check, not a hint about the answer.")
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


def check_alert(alert):
    if not isinstance(alert, dict):
        raise ValueError("alert is not a JSON object")
    missing = [k for k in REQUIRED if alert.get(k) in (None, "")]
    if missing:
        raise ValueError(f"missing {', '.join(missing)}")
    parse_time(alert["time"])


def load_alerts(path, extra_strip=()):
    alerts, stripped = [], {}
    seen = set()
    for number, alert in enumerate(read_jsonl(path), 1):
        try:
            check_alert(alert)
        except ValueError as error:
            raise ValueError(f"{path} line {number}: {error}")
        if alert["alert_id"] in seen:
            raise ValueError(f"{path} line {number}: duplicate alert_id {alert['alert_id']}")
        seen.add(alert["alert_id"])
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
    limit = window_end(alert_time, window)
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


def first_message(alert, alert_time, as_of):
    shown = {k: v for k, v in alert.items() if k != "as_of"}
    return (
        f"<alert>\n{unframe(json.dumps(shown, indent=1, default=str))}\n</alert>\n"
        f"Alert time: {iso(alert_time)}. Investigation clock (\"now\", as_of): {iso(as_of)}. Nothing after as_of is visible."
    )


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


def new_case(alert, alert_time, as_of, mode):
    return {
        "alert_id": alert["alert_id"], "module": alert.get("module"), "source": alert.get("source"),
        "rule_id": alert.get("rule_id"), "severity": alert.get("severity"),
        "alert_time": iso(alert_time), "as_of": iso(as_of),
        "model_verdict": None, "model_reason": None, "confidence": None, "proposals": [],
        "turns": [], "queries": [], "tokens_in": 0, "tokens_out": 0, "seconds": 0.0,
        "verify_seconds": 0.0, "verify_tokens_in": 0, "verify_tokens_out": 0,
        "tool_calls": 0, "tool_errors": 0, "protocol_errors": 0, "error": None, "error_kind": None,
        "runaways_recovered": 0, "verification": fresh_state(mode), "alert": alert,
    }


def propose(case, alert, obj, verdict, turn, verifier):
    proposal = {"verdict": verdict, "confidence": obj.get("confidence"), "reason": str(obj.get("reason", ""))[:1200],
                "after_queries": len(case["queries"]), "turn": turn, **{key: obj[key] for key in CLOSE_CLAIMS if obj.get(key) not in (None, "", [], {})}}
    case["proposals"].append(proposal)
    case.update(model_verdict=verdict, model_reason=proposal["reason"], confidence=proposal["confidence"])
    if verdict != "false_positive":
        case["verification"]["decision"] = "escalate"
        return "escalate", None
    return verifier.judge(alert, case, proposal)


def investigate(alert, adapter, client, system, verifier=None, max_turns=24, window="90m", max_tokens=None):
    verifier = verifier or Verifier()
    alert_time, as_of = as_of_for(alert, window)
    messages = [{"role": "user", "content": first_message(alert, alert_time, as_of)}]
    case = new_case(alert, alert_time, as_of, verifier.mode)
    turn, limit = -1, max_turns
    while turn + 1 < limit:
        turn += 1
        try:
            out = client.complete(system, messages, max_tokens)
        except BackendError as error:
            case["seconds"] += error.seconds
            case["tokens_out"] += error.tokens_out
            if error.kind == "runaway" and not case["runaways_recovered"] and turn < limit - 1:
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
                step, question = propose(case, alert, obj, verdict, turn, verifier)
                if step != "followup":
                    break
                case.update(model_verdict=None, model_reason=None, confidence=None)
                limit = max(limit, turn + 1 + FOLLOWUP_REPLIES)
                messages.append({"role": "user", "content": f"{FOLLOWUP.format(question=unframe(question))}\n{limit - turn - 1} replies left."})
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
    return finalize(case)


def finalize(case):
    state = case["verification"]
    case["investigator_seconds"] = round(case["seconds"], 3)
    case["seconds"] = round(case["seconds"] + case["verify_seconds"], 3)
    case["verify_seconds"] = round(case["verify_seconds"], 3)
    case["tokens_in"] += case["verify_tokens_in"]
    case["tokens_out"] += case["verify_tokens_out"]
    verdict = case["model_verdict"] or "unknown"
    if verdict == "false_positive" and state["decision"] == "close" and not state["vetoed"]:
        case.update(final_verdict="false_positive", outcome="closed")
    else:
        case.update(final_verdict="unknown" if state["vetoed"] else verdict, outcome="escalated")
    return case


def safe_investigate(alert, adapter, client, system, verifier, max_turns, window, max_tokens):
    try:
        return investigate(alert, adapter, client, system, verifier, max_turns, window, max_tokens)
    except Exception as error:
        alert_time, as_of = as_of_for(alert, window)
        case = new_case(alert, alert_time, as_of, verifier.mode)
        case.update(error=f"{type(error).__name__}: {error}", error_kind="harness_error", investigator_seconds=0.0,
                    final_verdict="unknown", outcome="escalated")
        return case


def git_commit(path):
    if not assets.in_checkout():
        return None
    try:
        out = subprocess.run(["git", "-C", path, "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() or None


def replay(alerts, adapter, client, prompt_path, contract_path, verifier, out_dir, max_turns=24, window="90m",
           workers=4, max_tokens=None, meta_extra=None, progress=None):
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
        "verification": verifier.describe(),
        "max_turns": max_turns, "followup_replies": FOLLOWUP_REPLIES, "as_of_window": window, "workers": workers,
        "alerts": len(alerts), "python": platform.python_version(),
    }
    meta.update(meta_extra or {})
    cases = []
    path = os.path.join(out_dir, "cases.jsonl")
    with open(path, "w", encoding="utf-8") as handle, futures.ThreadPoolExecutor(max(1, workers)) as pool:
        jobs = {pool.submit(safe_investigate, a, adapter, client, system, verifier, max_turns, window, max_tokens): a for a in alerts}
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
