import concurrent.futures as futures
import json
import os
import platform
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from . import __version__
from .clock import iso
from .dossier import DOSSIER_CHARS, HARNESS_VERDICT, ActionDispatcher, EvidenceToolbox, json_block, norm_four_way, strip_comments
from .models import MAX_BATCH, STAGE_KEYS, BackendError, parse_reply, public_spec
from .runner import as_of_for, check_alert, finalize, git_commit, new_case, propose, sha256_text
from .verify import Verifier

INVESTIGATOR_PROTOCOL = f"""# Reply protocol (evidence investigator)
Reply with exactly one JSON object and nothing else, one per turn.
To search: {{"action": "query", "hypotheses": {{"malicious": "<what an attack would look like here and which record would prove it>", "non_malicious": "<which authorized actor, workflow or record would explain it and which record would prove it>"}}, "deciding_question": "<the one question on which they differ>", "queries": [{{"query": "<query in the dialect the adapter contract gives>", "start": "-30d", "end": "now", "purpose": "<what this settles>"}}]}}
  queries holds 1 to {MAX_BATCH} independent queries; each entry is one query expression, and this batch form replaces any one-query-per-reply rule in the adapter contract. For a single query you may instead put "query", "start" and "end" at the top level.
  queries replaces OR: never write OR in a query unless the adapter contract lists it as an operator. Put alternatives as separate entries in queries, or use the multi-value operator the contract gives.
  hypotheses and deciding_question are required on your first turn; after that, repeat them only when they change.
  start and end are relative to the alert time ("-30d", "-2h", "+30m"), "now" (the investigation clock), or ISO-8601 UTC. Nothing after "now" is visible.
To finish: {{"action": "hand_off", "hypotheses": {{"malicious": "...", "non_malicious": "..."}}, "deciding_question": "...", "notes": "<brief factual index: which query [Q number] holds which record, and what was searched for and not found; no verdict>"}}
You never give a verdict: a separate judge decides from the rows you retrieved."""
JUDGE_PROTOCOL = """# Reply protocol (judge)
Reply with exactly one JSON object and nothing else:
{"verdict": "malicious" | "non_malicious" | "not_enough_evidence" | "idk", "confidence": 0.0-1.0, "reason": "<two or three sentences citing the dossier rows that decided it>", "red_lines": ["<each red line that holds, or empty>"], "missing_evidence": ["<only with not_enough_evidence: each open question or missing record, in plain language>"]}
"malicious": closed as a true positive and escalated. "non_malicious": closed with no human review. "not_enough_evidence": a specific retrievable record is missing; name it and the investigator searches for it. "idk": a person must decide."""
INVESTIGATOR_RETRY = 'That was not one JSON object with action "query" (and at least one query) or "hand_off". Reply with exactly one JSON object as specified.'
JUDGE_RETRY = 'That was not one JSON object with "verdict" set to malicious, non_malicious, not_enough_evidence or idk. Reply with exactly one JSON object as specified.'
SHORTER = "Your last reply was cut off before it was complete. Keep the reasoning short and reply now with one JSON object."
NOTHING_YET = "No query has succeeded yet, so there is nothing to hand off. Search the SIEM first."
STATE_HYPOTHESES = "You have not stated hypotheses and deciding_question yet: include them in your next reply."
REPAIR_ERRORS = "At least one query in this batch failed and returned no evidence. Before you hand off, correct each failed query to the syntax and operators the adapter contract lists and run it again."
REPLY_CHARS = 4000
RESULT_TURN_CHARS = 12000
MODEL_TEXT_CHARS = 1200
NOTES_CHARS = 3000
ACTIONS = {"query": "query", "search": "query", "hand_off": "hand_off", "handoff": "hand_off", "hand-off": "hand_off"}


@dataclass(frozen=True)
class Role:
    client: object
    system: str


@dataclass(frozen=True)
class StagedConfig:
    max_investigator_turns: int = 10
    followup_turns: int = 4
    max_evidence_rounds: int = 2
    window: str = "90m"
    max_tokens: int = None
    dossier_chars: int = DOSSIER_CHARS


def system_text(prompt, contract, protocol):
    return f"{prompt.strip()}\n\n# Adapter contract\n{strip_comments(contract)}\n\n{protocol}"


def investigator_system_text(prompt, contract):
    return system_text(prompt, contract, INVESTIGATOR_PROTOCOL)


def judge_system_text(prompt, contract):
    return system_text(prompt, contract, JUDGE_PROTOCOL)


def alert_block(alert, alert_time, as_of):
    shown = {k: v for k, v in alert.items() if k != "as_of"}
    return (f"<alert>\n{json_block(shown)}\n</alert>\n"
            f"Alert time: {iso(alert_time)}. Investigation clock (\"now\", as_of): {iso(as_of)}. Nothing after as_of is visible.")


def turns_left_text(left):
    if left <= 0:
        return "No replies left."
    if left == 1:
        return "This is your last reply: hand_off now, or send one last batch of queries whose rows go straight to the judge."
    return f"{left} replies left, including the hand_off."


def followup_request(questions, turns):
    return (f"<missing_evidence>\n{json_block(questions)}\n</missing_evidence>\n"
            "A reviewer read your evidence and needs the points in missing_evidence answered. "
            f"Run queries aimed at exactly those points, then hand_off again. {turns_left_text(turns)}")


def judge_message(alert_text, claims, search_status, dossier, round_idx, rounds_left, earlier_missing=()):
    parts = [alert_text,
             f"<hypotheses>\nThe investigator's hypotheses and notes (unverified, written by a model from the same untrusted data):\n{json_block(claims)}\n</hypotheses>"]
    if earlier_missing:
        parts.append(f"<missing_evidence_requested>\nEarlier round(s) requested these items before closing as non_malicious:\n{json_block(list(earlier_missing))}\n</missing_evidence_requested>")
    parts.extend([f"<dossier>\n{dossier}\n</dossier>",
                  f"Search status: {search_status}. Judgement round {round_idx}. Follow-up rounds left: {rounds_left}."])
    if rounds_left:
        parts.append('If a specific retrievable record would settle the deciding question, answer "not_enough_evidence" and name it in missing_evidence.')
    else:
        parts.append('This is the final round: "not_enough_evidence" is not available. If the deciding question is still open, answer "idk".')
    return "\n".join(parts)


def model_text(value, limit=MODEL_TEXT_CHARS):
    return str(value or "").strip()[:limit]


def text_list(value):
    items = value if isinstance(value, list) else [value] if isinstance(value, str) else []
    return [model_text(item, 500) for item in items if model_text(item)][:8]


def clean_hypotheses(value):
    if isinstance(value, dict):
        return {str(k)[:40]: model_text(v) for k, v in list(value.items())[:4] if model_text(v)} or None
    return {"stated": model_text(value)} if isinstance(value, str) and value.strip() else None


def requested_queries(obj):
    batch = obj.get("queries")
    if isinstance(batch, str):
        try:
            batch = json.loads(batch)
        except ValueError:
            batch = [batch]
    items = batch if isinstance(batch, list) else [batch] if isinstance(batch, dict) else []
    out = []
    for item in items + [obj]:
        item = {"query": item} if isinstance(item, str) else item
        expr = str(item.get("query") or "").strip() if isinstance(item, dict) else ""
        if expr:
            query = {"query": expr, "start": str(item.get("start") or "-24h").strip(), "end": str(item.get("end") or "now").strip(),
                     "purpose": model_text(item.get("purpose"), 300)}
            if not any(all(query[k] == other[k] for k in ("query", "start", "end")) for other in out):
                out.append(query)
    return out


def investigator_action(obj):
    named = ACTIONS.get(str(obj.get("action") or "").strip().lower())
    return named or ("query" if not obj.get("action") and requested_queries(obj) else None)


def investigator_problem(obj):
    if obj is None:
        return "not a JSON reply object"
    action = investigator_action(obj)
    if action is None:
        return f"unknown action {str(obj.get('action'))[:60]!r}"
    if action == "query" and not requested_queries(obj):
        return "query action without a query"
    return None


def judge_problem(obj):
    if obj is None:
        return "not a JSON judgement object"
    if norm_four_way(obj.get("verdict")) is None:
        return f"bad verdict value {str(obj.get('verdict'))[:60]!r}"
    return None


class StagedRun:
    def __init__(self, alert, adapter, investigator, judge, verifier=None, config=None, dispatcher=None):
        self.alert = alert
        self.investigator = investigator
        self.judge = judge
        self.verifier = verifier or Verifier()
        self.config = config or StagedConfig()
        self.dispatcher = dispatcher or ActionDispatcher()
        self.alert_time, self.as_of = as_of_for(alert, self.config.window)
        self.alert_text = alert_block(alert, self.alert_time, self.as_of)
        self.toolbox = EvidenceToolbox(adapter, alert, self.alert_time, self.as_of)
        self.session = []
        self.search_status = "not started"
        self.search_error = None
        self.case = new_case(alert, self.alert_time, self.as_of, self.verifier.mode)
        self.case["queries"] = self.toolbox.queries
        self.state = {"engine": "staged", "mode": "ai_search", "judge_verdict": None, "judge_verdicts": [], "evidence_rounds": 0,
                      "investigator_turns": 0, "followup_turns": 0, "investigate_queries": 0, "followup_queries": 0,
                      "hypotheses": None, "deciding_question": None, "notes": [], "missing_evidence": [], "search_status": None,
                      "investigator_errors": 0, "investigator_error": None, "action": None}
        self.case["staged"] = self.state

    def complete(self, role, messages):
        case = self.case
        for attempt in range(2):
            try:
                out = role.client.complete(role.system, messages, self.config.max_tokens)
            except BackendError as error:
                case["seconds"] += error.seconds
                case["tokens_out"] += error.tokens_out
                if error.kind != "runaway" or attempt:
                    raise
                case["runaways_recovered"] += 1
                messages = messages[:-1] + [{"role": "user", "content": f"{messages[-1]['content']}\n{SHORTER}"}]
                continue
            case["tokens_in"] += out.get("tokens_in") or 0
            case["tokens_out"] += out.get("tokens_out") or 0
            case["seconds"] += out.get("seconds") or 0
            return out.get("text") or ""

    def record_turn(self, stage, text, problem=None, **extra):
        entry = {"stage": stage, "reply": text[:REPLY_CHARS], **extra}
        if problem:
            entry["problem"] = problem
            self.case["protocol_errors"] += 1
        self.case["turns"].append(entry)
        return entry

    def tell_investigator(self, text):
        if self.session and self.session[-1]["role"] == "user":
            self.session[-1] = {"role": "user", "content": f"{self.session[-1]['content']}\n{text}"}
        else:
            self.session.append({"role": "user", "content": text})

    def note_claims(self, obj):
        claims = obj.get("hypotheses")
        question = obj.get("deciding_question")
        if isinstance(claims, dict) and "deciding_question" in claims:
            question = question or claims["deciding_question"]
            claims = {k: v for k, v in claims.items() if k != "deciding_question"}
        self.state["hypotheses"] = clean_hypotheses(claims) or self.state["hypotheses"]
        self.state["deciding_question"] = model_text(question, 600) or self.state["deciding_question"]

    def run_batch(self, stage, queries, entry):
        positions, repeats = [], []
        for query in queries[:MAX_BATCH]:
            known = self.toolbox.find(query["query"], query["start"], query["end"])
            if known is not None:
                repeats.append(known + 1)
                continue
            positions.append(len(self.toolbox.queries))
            record, _ = self.toolbox.run_query(query["query"], query["start"], query["end"], query["purpose"], stage)
            self.case["tool_calls"] += 1
            self.case["tool_errors"] += 1 if record.get("error") else 0
            self.state[f"{stage}_queries"] += 1
        entry["query_indexes"] = positions
        shown = self.toolbox.render_results(positions, RESULT_TURN_CHARS) if positions else "(no new query ran)"
        notes = [f"Already answered earlier in this conversation: {', '.join(f'Q{n}' for n in repeats)}."] if repeats else []
        if len(queries) > MAX_BATCH:
            notes.append(f"Only the first {MAX_BATCH} queries of a batch run; {len(queries) - MAX_BATCH} did not.")
        if any(self.toolbox.queries[position].get("error") for position in positions):
            notes.append(REPAIR_ERRORS)
        if self.state["hypotheses"] is None:
            notes.append(STATE_HYPOTHESES)
        return "\n".join([f"<tool_result>\n{shown}\n</tool_result>"] + notes)

    def search(self, stage, turns):
        counter = "investigator_turns" if stage == "investigate" else "followup_turns"
        pushed_back = False
        self.search_error = None
        for left in range(turns - 1, -1, -1):
            try:
                text = self.complete(self.investigator, self.session)
            except BackendError as error:
                self.state["investigator_errors"] += 1
                self.state["investigator_error"] = {"kind": error.kind, "message": str(error)}
                self.search_error = error
                self.search_status = "cut short by a model error; the evidence may be incomplete"
                return
            self.state[counter] += 1
            obj = parse_reply(text, STAGE_KEYS)
            problem = investigator_problem(obj)
            entry = self.record_turn(stage, text, problem)
            self.session.append({"role": "assistant", "content": text or "(empty reply)"})
            if problem:
                self.tell_investigator(f"{INVESTIGATOR_RETRY} {turns_left_text(left)}")
                continue
            self.note_claims(obj)
            if investigator_action(obj) == "query":
                self.tell_investigator(f"{self.run_batch(stage, requested_queries(obj), entry)}\n{turns_left_text(left)}")
                continue
            if left and not pushed_back and not self.toolbox.succeeded():
                pushed_back = True
                self.tell_investigator(f"{NOTHING_YET} {turns_left_text(left)}")
                continue
            if model_text(obj.get("notes")):
                self.state["notes"].append(model_text(obj.get("notes"), NOTES_CHARS))
            self.search_status = "the investigator handed off"
            return
        self.search_status = "stopped at the turn limit before a hand-off; the evidence may be incomplete"

    def investigate(self):
        turns = max(1, self.config.max_investigator_turns)
        self.tell_investigator(f"{self.alert_text}\nState your hypotheses and deciding question, and start searching. {turns_left_text(turns)}")
        self.search("investigate", turns)

    def follow_up(self, questions):
        before = len(self.toolbox.queries)
        self.state["missing_evidence"] += [q for q in questions if q not in self.state["missing_evidence"]]
        turns = max(1, self.config.followup_turns)
        self.tell_investigator(followup_request(questions, turns))
        self.search("followup", turns)
        return len(self.toolbox.queries) - before

    def judge_once(self, round_idx, rounds_left):
        claims = {"hypotheses": self.state["hypotheses"], "deciding_question": self.state["deciding_question"], "notes": self.state["notes"]}
        dossier = self.toolbox.render_dossier(self.config.dossier_chars)
        messages = [{"role": "user", "content": judge_message(self.alert_text, claims, self.search_status, dossier, round_idx, rounds_left, self.state["missing_evidence"])}]
        for _ in range(2):
            try:
                text = self.complete(self.judge, messages)
            except BackendError as error:
                return None, error
            obj = parse_reply(text, STAGE_KEYS)
            problem = judge_problem(obj)
            entry = self.record_turn("judge", text, problem, round=round_idx)
            if not problem:
                record = {"round": round_idx, "verdict": norm_four_way(obj.get("verdict")), "confidence": obj.get("confidence"),
                          "reason": model_text(obj.get("reason")), "red_lines": text_list(obj.get("red_lines")),
                          "missing_evidence": text_list(obj.get("missing_evidence"))}
                entry["verdict"] = record["verdict"]
                self.state["judge_verdicts"].append(record)
                return record, None
            messages = messages + [{"role": "assistant", "content": text or "(empty reply)"}, {"role": "user", "content": JUDGE_RETRY}]
        return None, None

    def adjudicate(self, first_round, last_round):
        for round_idx in range(first_round, last_round + 1):
            self.state["evidence_rounds"] = round_idx
            record, error = self.judge_once(round_idx, last_round - round_idx)
            if record is None:
                return None, error
            if record["verdict"] != "not_enough_evidence":
                return record, None
            questions = record["missing_evidence"] or text_list(record["reason"])
            if round_idx == last_round or not questions:
                break
            if not self.follow_up(questions):
                if self.search_error is not None:
                    return None, self.search_error
                break
        return dict(record, verdict="idk", reason=f"{record['reason']} (evidence still missing after the last round)".strip()), None

    def run(self):
        self.investigate()
        never_searched = not self.toolbox.queries and self.search_status != "the investigator handed off"
        if self.search_error is not None and not self.toolbox.succeeded():
            self.fail(self.search_error)
        elif never_searched:
            self.fail(None, "investigator gave no valid reply within its turns")
        else:
            record, error = self.adjudicate(1, max(1, self.config.max_evidence_rounds))
            if record is None:
                self.fail(error)
            else:
                self.decide(record)
        return self.finish()

    def fail(self, error, message="judge gave no valid verdict after one retry"):
        self.case.update(error=str(error) if error is not None else message, error_kind=error.kind if error is not None else "protocol")
        self.state["judge_verdict"] = "idk"
        self.case["verification"]["decision"] = "escalate"

    def decide(self, record):
        case, followups = self.case, 0
        while True:
            obj = {"confidence": record.get("confidence"), "reason": record.get("reason")}
            step, question = propose(case, self.alert, obj, HARNESS_VERDICT[record["verdict"]], len(case["turns"]) - 1, self.verifier)
            case["proposals"][-1]["judge_verdict"] = record["verdict"]
            self.state["judge_verdict"] = record["verdict"]
            if step != "followup":
                return
            followups += 1
            case.update(model_verdict=None, model_reason=None, confidence=None)
            if followups > self.verifier.max_followups or not self.follow_up([question]):
                record = dict(record, verdict="idk", reason=f"{record.get('reason') or ''} (a verifier follow-up could not be answered)".strip())
                continue
            next_round = self.state["evidence_rounds"] + 1
            again, error = self.adjudicate(next_round, next_round)
            if again is None:
                self.fail(error)
                case["proposals"].append({"verdict": "unknown", "confidence": None, "reason": case["error"],
                                          "after_queries": len(case["queries"]), "turn": len(case["turns"]) - 1, "judge_verdict": "idk"})
                case.update(model_verdict="unknown", model_reason=case["error"])
                return
            record = again

    def finish(self):
        case = self.case
        if case["model_verdict"] is None:
            case.update(model_verdict="unknown", model_reason=case.get("model_reason") or case.get("error"))
        finalize(case)
        self.state["search_status"] = self.search_status
        self.state["action"] = self.dispatcher.dispatch(self.state["judge_verdict"] or "idk", case, self.alert)
        return case


def investigate_staged(alert, adapter, investigator, judge, verifier=None, config=None, dispatcher=None):
    return StagedRun(alert, adapter, investigator, judge, verifier, config, dispatcher).run()


def safe_investigate_staged(alert, adapter, investigator, judge, verifier, config, dispatcher):
    try:
        return investigate_staged(alert, adapter, investigator, judge, verifier, config, dispatcher)
    except Exception as error:
        alert_time, as_of = as_of_for(alert, config.window)
        case = new_case(alert, alert_time, as_of, verifier.mode)
        case.update(error=f"{type(error).__name__}: {error}", error_kind="harness_error", investigator_seconds=0.0,
                    final_verdict="unknown", outcome="escalated")
        case["staged"] = {"engine": "staged", "mode": "ai_search", "judge_verdict": None,
                          "action": {"action": "escalate_analyst", "dry_run": True, "alert_id": alert.get("alert_id"), "verdict": None,
                                     "reason": case["error"]}}
        return case


def read_text(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


@dataclass(frozen=True)
class Bench:
    adapter: object
    investigator: Role
    judge: Role
    verifier: Verifier
    config: StagedConfig
    dispatcher: ActionDispatcher
    meta: dict

    def run(self, alert):
        return safe_investigate_staged(alert, self.adapter, self.investigator, self.judge, self.verifier, self.config, self.dispatcher)


def build_bench(adapter, investigator_client, judge_client, investigator_prompt_path, judge_prompt_path, contract_path, verifier,
                config=None, dispatcher=None, contract=None):
    config = config or StagedConfig()
    dispatcher = dispatcher or ActionDispatcher()
    investigator_prompt, judge_prompt = read_text(investigator_prompt_path), read_text(judge_prompt_path)
    contract = read_text(contract_path) if contract is None else contract
    investigator = Role(investigator_client, investigator_system_text(investigator_prompt, contract))
    judge = Role(judge_client, judge_system_text(judge_prompt, contract))
    settings = asdict(config)
    meta = {
        "harness_version": __version__,
        "harness_commit": git_commit(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "started": iso(datetime.now(timezone.utc)),
        "engine": "staged", "mode": "ai_search",
        "model": public_spec(investigator_client.spec),
        "judge_model": public_spec(judge_client.spec),
        "adapter": type(adapter).__name__,
        "prompt": {"path": judge_prompt_path, "sha256": sha256_text(investigator_prompt + "\n" + judge_prompt)},
        "investigator_prompt": {"path": investigator_prompt_path, "sha256": sha256_text(investigator_prompt)},
        "judge_prompt": {"path": judge_prompt_path, "sha256": sha256_text(judge_prompt)},
        "contract": {"path": contract_path, "sha256": sha256_text(contract)},
        "system_sha256": sha256_text(investigator.system + "\n" + judge.system),
        "verification": verifier.describe(),
        "as_of_window": settings.pop("window"), **settings, "max_queries_per_turn": MAX_BATCH,
        "python": platform.python_version(),
        "dispatcher": {"class": type(dispatcher).__name__, "dry_run": getattr(dispatcher, "dry_run", True)},
    }
    return Bench(adapter, investigator, judge, verifier, config, dispatcher, meta)


def replay_staged(alerts, adapter, investigator_client, judge_client, investigator_prompt_path, judge_prompt_path, contract_path, verifier,
                  out_dir, config=None, workers=4, meta_extra=None, progress=None, dispatcher=None):
    bench = build_bench(adapter, investigator_client, judge_client, investigator_prompt_path, judge_prompt_path, contract_path, verifier, config, dispatcher)
    os.makedirs(out_dir, exist_ok=True)
    started = time.time()
    meta = {**bench.meta, "workers": workers, "alerts": len(alerts), **(meta_extra or {})}
    cases = []
    path = os.path.join(out_dir, "cases.jsonl")
    with open(path, "w", encoding="utf-8") as handle, futures.ThreadPoolExecutor(max(1, workers)) as pool:
        jobs = [pool.submit(bench.run, alert) for alert in alerts]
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
    meta["wall_seconds"] = round(time.time() - started, 2)
    with open(os.path.join(out_dir, "run_meta.json"), "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=1, default=str)
    return cases, meta


def last_red_lines(state):
    verdicts = state.get("judge_verdicts") or []
    return verdicts[-1]["red_lines"] if verdicts else []


def decision_action(case):
    action = ((case.get("staged") or {}).get("action") or {}).get("action")
    if action == "auto_close" and case.get("outcome") == "closed" and not case.get("error"):
        return "auto_close"
    if action == "escalate_tp" and not case.get("error"):
        return "escalate_tp"
    return "escalate_human"


def decision_reason(case):
    state = case.get("verification") or {}
    if case.get("error"):
        return f"triage failed, so a person must decide: {case['error']}"
    if state.get("vetoed"):
        return f"close refused by {state['veto_by']}: {state['veto_reason']}. Judge: {case.get('model_reason') or 'no reason given'}"
    return case.get("model_reason") or "no reason given"


def decision_record(case):
    state = case.get("staged") or {}
    action = decision_action(case)
    return {
        "alert_id": case["alert_id"], "action": action, "verdict": state.get("judge_verdict") or "idk", "confidence": case.get("confidence"),
        "reason": decision_reason(case), "red_lines": last_red_lines(state), "hypotheses": state.get("hypotheses"),
        "deciding_question": state.get("deciding_question"), "audit_eligible": action == "auto_close",
        "queries_run": len(case.get("queries") or []), "tool_errors": case.get("tool_errors") or 0, "seconds": case.get("seconds") or 0.0,
        "tokens_in": case.get("tokens_in") or 0, "tokens_out": case.get("tokens_out") or 0, "error": case.get("error"),
    }


def failed_decision(alert, error):
    alert_id = alert.get("alert_id") if isinstance(alert, dict) else None
    return decision_record({"alert_id": alert_id, "error": str(error)})


def refuse_partial_search(case):
    state = case.get("staged") or {}
    cause = state.get("investigator_error")
    if not cause or case.get("error"):
        return case
    message = f"the investigator model failed before it finished searching: {cause['message']}"
    action = {**(state.get("action") or {}), "action": "escalate_analyst", "reason": message}
    return {**case, "error": message, "error_kind": cause["kind"], "final_verdict": "unknown", "outcome": "escalated", "staged": {**state, "action": action}}


def triage_alert(alert, bench):
    try:
        check_alert(alert)
        case = refuse_partial_search(bench.run(alert))
        return decision_record(case), case
    except Exception as error:
        return failed_decision(alert, f"{type(error).__name__}: {error}"), None
