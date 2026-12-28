import json
import re

from .frame import render, unframe
from .runner import run_query as runner_run_query
from .schema import strip_comments

STAGE_TAG = re.compile(r"<(?=/?(?:dossier|hypotheses|missing_evidence|adapter_contract)\b)", re.I)
STAGE_TITLES = {"investigate": "Investigation Evidence", "followup": "Follow-up Evidence"}
DOSSIER_CHARS = 24000
MIN_QUERY_CHARS = 200
EXPR_CHARS = 600
ERROR_CHARS = 1000
COMPACT_CHARS = 200
MAX_FAILED_SHOWN = 12
FOUR_WAY = ("malicious", "non_malicious", "not_enough_evidence", "idk")
FOUR_WAY_ALIASES = {
    "benign": "non_malicious", "false_positive": "non_malicious", "fp": "non_malicious", "not_malicious": "non_malicious",
    "nonmalicious": "non_malicious", "authorized": "non_malicious",
    "suspicious": "malicious", "true_positive": "malicious", "tp": "malicious", "attack": "malicious",
    "insufficient_evidence": "not_enough_evidence", "need_more_evidence": "not_enough_evidence", "needs_more_evidence": "not_enough_evidence",
    "more_evidence_needed": "not_enough_evidence", "not_enough": "not_enough_evidence",
    "unknown": "idk", "uncertain": "idk", "inconclusive": "idk", "i_dont_know": "idk", "escalate": "idk",
}
HARNESS_VERDICT = {"non_malicious": "false_positive", "malicious": "suspicious", "not_enough_evidence": "unknown", "idk": "unknown"}


def frame_text(text):
    return STAGE_TAG.sub(r"\\u003c", unframe(str(text)))


def json_block(value):
    return frame_text(json.dumps(value, indent=1, default=str))


def one_line(text, limit):
    flat = re.sub(r"\s+", " ", str(text or "")).strip()
    return frame_text(flat if len(flat) <= limit else flat[:limit] + "...")


def norm_four_way(value):
    text = re.sub(r"[\s\-']+", "_", str(value or "").strip().lower())
    text = FOUR_WAY_ALIASES.get(text, text)
    return text if text in FOUR_WAY else None


def query_key(expr, start, end):
    return str(expr or "").strip(), str(start).strip(), str(end).strip()


class EvidenceToolbox:
    def __init__(self, adapter, alert, alert_time, as_of):
        self.adapter = adapter
        self.alert = alert
        self.alert_time = alert_time
        self.as_of = as_of
        self.queries = []
        self.texts = []
        self.answered = {}

    def find(self, expr, start, end):
        return self.answered.get(query_key(expr, start, end))

    def run_query(self, expr, start, end, purpose="", stage="investigate"):
        known = self.find(expr, start, end)
        if known is not None:
            return self.queries[known], self.texts[known]
        record, text = runner_run_query(self.adapter, {"query": expr, "start": start, "end": end}, self.alert_time, self.as_of)
        record.update(purpose=str(purpose or "")[:300], stage=stage)
        if not record.get("error"):
            self.answered[query_key(expr, start, end)] = len(self.queries)
        self.queries.append(record)
        self.texts.append(text)
        return record, text

    def succeeded(self):
        return sum(1 for record in self.queries if not record.get("error"))

    def render_results(self, positions, max_chars):
        return "\n".join(evidence_blocks([(i + 1, self.queries[i]) for i in positions], max_chars))

    def render_dossier(self, max_chars=DOSSIER_CHARS):
        return render_dossier(self.queries, max_chars)


def as_result(record):
    return {
        "rows": record.get("rows") or [], "truncated": bool(record.get("truncated")), "aggregated": bool(record.get("aggregated")),
        "clamped": bool(record.get("clamped")), "total_hint": record.get("total_hint"), "untimed_rows": record.get("untimed_rows"),
        "window": record.get("window") or [record.get("start"), record.get("end")],
    }


def query_head(number, record):
    purpose = f" ({one_line(record['purpose'], 300)})" if record.get("purpose") else ""
    window = f"{one_line(record.get('start'), 40)} .. {one_line(record.get('end'), 40)}"
    return f"- [Q{number}]{purpose}: `{one_line(record.get('expr'), EXPR_CHARS)}`  [{window}]"


def query_lines(record):
    if record.get("error"):
        return [f"ERROR: {one_line(record['error'], ERROR_CHARS)}"]
    text, _ = render(as_result(record))
    if not record.get("rows"):
        return [frame_text(text.splitlines()[0]), "(no rows: nothing matched in this window)"]
    return [frame_text(line) for line in text.splitlines()]


def failed_line(number, record):
    return (f"- [Q{number}] FAILED, returned nothing: `{one_line(record.get('expr'), COMPACT_CHARS)}`  "
            f"ERROR: {one_line(record.get('error'), COMPACT_CHARS)}")


def allocate(sizes, budget):
    shares = [0] * len(sizes)
    remaining = list(range(len(sizes)))
    left = budget
    while remaining:
        share = left // len(remaining)
        small = [i for i in remaining if sizes[i] <= share]
        if not small:
            for i in remaining:
                shares[i] = share
            break
        for i in small:
            shares[i] = sizes[i]
            left -= sizes[i]
        remaining = [i for i in remaining if i not in small]
    return shares


def cut_lines(lines, budget):
    if sum(len(line) + 1 for line in lines) <= budget:
        return lines
    out, used = [], 0
    for index, line in enumerate(lines):
        if index and used + len(line) + 1 > budget:
            out.append(f"... {len(lines) - index} more line(s) of this result not shown (display limit)")
            break
        out.append(line)
        used += len(line) + 1
    return out


def evidence_blocks(numbered, max_chars):
    heads = [query_head(number, record) for number, record in numbered]
    bodies = [query_lines(record) for _, record in numbered]
    budget = max(len(numbered) * MIN_QUERY_CHARS, max_chars - sum(len(head) + 1 for head in heads))
    shares = allocate([sum(len(line) + 1 for line in lines) for lines in bodies], budget)
    return ["\n".join([head] + cut_lines(lines, share)) for head, lines, share in zip(heads, bodies, shares)]


def split_failures(queries):
    numbered = list(enumerate(queries, 1))
    answered = {query_key(r.get("expr"), r.get("start"), r.get("end")) for r in queries if not r.get("error")}
    clean = [(n, r) for n, r in numbered if not r.get("error")]
    failed = [(n, r) for n, r in numbered if r.get("error") and query_key(r.get("expr"), r.get("start"), r.get("end")) not in answered]
    return clean, failed


def failure_lines(failed):
    lines = [failed_line(number, record) for number, record in failed[-MAX_FAILED_SHOWN:]]
    hidden = len(failed) - len(lines)
    return ["\n## Failed Queries"] + ([f"... {hidden} earlier failed queries not listed"] if hidden else []) + lines


def render_dossier(queries, max_chars=DOSSIER_CHARS):
    clean, failed = split_failures(queries)
    out, current = [] if clean else ["(no evidence was retrieved)"], None
    for (_, record), block in zip(clean, evidence_blocks(clean, max_chars)):
        if record["stage"] != current:
            current = record["stage"]
            out.append(f"\n## {STAGE_TITLES.get(current, current)}")
        out.append(block)
    return "\n".join(out + (failure_lines(failed) if failed else [])).strip()


class ActionDispatcher:
    dry_run = True

    def decide(self, verdict, case):
        state = case.get("verification") or {}
        if verdict == "non_malicious" and state.get("decision") == "close" and not state.get("vetoed") and not case.get("error"):
            return "auto_close"
        if verdict == "malicious" and not case.get("error"):
            return "escalate_tp"
        if state.get("veto_by") == "gates" and state["gates"]["red_line"] and not case.get("error"):
            return "escalate_tp"
        return "escalate_analyst"

    def dispatch(self, verdict, case, alert):
        action = self.decide(verdict, case)
        state = case.get("verification") or {}
        record = {"action": action, "dry_run": self.dry_run, "alert_id": (alert or {}).get("alert_id", case.get("alert_id")),
                  "verdict": verdict, "reason": state.get("veto_reason") if state.get("vetoed") else case.get("model_reason")}
        result = self.execute(record, case, alert)
        return result if isinstance(result, dict) else record

    def execute(self, record, case, alert):
        return record
