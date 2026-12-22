import json
import re

from .frame import render, unframe
from .models import BackendError

DECISIONS = ("confirm_close", "request_followup", "escalate")
ALIASES = {
    "confirm": "confirm_close", "confirmed": "confirm_close", "close": "confirm_close", "approve": "confirm_close",
    "followup": "request_followup", "follow_up": "request_followup", "request_follow_up": "request_followup",
    "veto": "escalate", "reject": "escalate", "block": "escalate",
}
EVIDENCE_CHARS = 60000
PROTOCOL = """# Reply protocol
Reply with exactly one JSON object and nothing else:
{"decision": "confirm_close" | "request_followup" | "escalate", "reason": "<one or two sentences naming the row or gap that decided it>", "question": "<only with request_followup: the one question the investigator must answer with a query>"}"""
SHORTER = "Your last reply was cut off before it was complete. Keep the reasoning to a few sentences and reply now with one JSON object."
RETRY = "That was not one JSON object with decision confirm_close, request_followup or escalate. Reply with exactly one JSON object as specified."


def build_system(prompt, contract):
    contract = re.sub(r"<!--.*?-->", "", contract, flags=re.S)
    return f"{prompt.strip()}\n\n# Adapter contract\n{contract.strip()}\n\n{PROTOCOL}"


def norm_decision(value):
    text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    text = ALIASES.get(text, text)
    return text if text in DECISIONS else None


def decision_objects(text):
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S)
    decoder = json.JSONDecoder()
    position = text.find("{")
    while position >= 0:
        try:
            obj, length = decoder.raw_decode(text[position:])
        except ValueError:
            obj, length = None, 1
        if isinstance(obj, dict) and "decision" in obj:
            yield obj
        position = text.find("{", position + length)


def parse_decision(text):
    found = list(decision_objects(text))
    decisions = {norm_decision(obj.get("decision")) for obj in found}
    if len(decisions) != 1 or None in decisions:
        return None
    obj = found[0]
    return {"decision": decisions.pop(), "reason": str(obj.get("reason") or "")[:1200], "question": str(obj.get("question") or "").strip()[:600]}


def as_result(query):
    return {
        "rows": query.get("rows") or [], "truncated": bool(query.get("truncated")), "aggregated": bool(query.get("aggregated")),
        "clamped": bool(query.get("clamped")), "total_hint": query.get("total_hint"), "untimed_rows": query.get("untimed_rows"),
        "window": query.get("window") or [query.get("start"), query.get("end")],
    }


def describe(query, number):
    head = f"query {number}: {unframe(str(query.get('expr') or ''))}  [{query.get('start')} .. {query.get('end')}]"
    if query.get("error"):
        return f"{head}\nERROR: {unframe(str(query['error']))}"
    body, _ = render(as_result(query))
    return f"{head}\n{body}"


def evidence(queries, budget=EVIDENCE_CHARS):
    if not queries:
        return "(the investigator ran no queries)"
    blocks, used = [], 0
    for number, query in enumerate(queries, 1):
        block = describe(query, number)
        if used + len(block) > budget:
            blocks.append(f"EVIDENCE CUT: queries {number} to {len(queries)} are not shown (display limit); treat what they returned as not inspected.")
            break
        blocks.append(block)
        used += len(block)
    return "\n\n".join(blocks)


def message(alert, case, proposal, followups_left, asked):
    shown = {k: v for k, v in alert.items() if k != "as_of"}
    claim = {"verdict": proposal["verdict"], "confidence": proposal.get("confidence"), "reason": proposal.get("reason")}
    parts = [
        f"<alert>\n{unframe(json.dumps(shown, indent=1, default=str))}\n</alert>",
        f"Alert time: {case['alert_time']}. Investigation clock (as_of): {case['as_of']}. Nothing after as_of was visible to the investigator.",
        f"<investigation>\n{evidence(case['queries'])}\n</investigation>",
    ]
    for item in asked:
        parts.append(f"<followup>\nYou asked: {unframe(item['question'])}\nThe investigator's queries after that question start at query {item['after_queries'] + 1}.\n</followup>")
    parts.append(f"<proposed_close>\n{unframe(json.dumps(claim, default=str))}\n</proposed_close>")
    parts.append(f"Follow-ups left: {followups_left}." + ("" if followups_left > 0 else " Decide confirm_close or escalate."))
    return "\n".join(parts)


class Skeptic:
    def __init__(self, client, system, max_tokens=None):
        self.client = client
        self.system = system
        self.max_tokens = max_tokens

    def judge(self, alert, case, proposal, followups_left, asked=()):
        messages = [{"role": "user", "content": message(alert, case, proposal, followups_left, asked)}]
        out = {"decision": "escalate", "reason": "", "question": "", "error": None, "seconds": 0.0, "tokens_in": 0, "tokens_out": 0, "replies": []}
        parsed = None
        for attempt in range(2):
            try:
                reply = self.client.complete(self.system, messages, self.max_tokens)
            except BackendError as error:
                out["seconds"] += error.seconds or 0
                out["tokens_out"] += error.tokens_out or 0
                if error.kind == "runaway" and attempt == 0:
                    out["runaways_recovered"] = 1
                    messages[-1] = {"role": "user", "content": f"{messages[-1]['content']}\n{SHORTER}"}
                    continue
                out.update(error=f"{error.kind}: {error}", reason="the verifier failed, so the close is not confirmed")
                return out
            out["seconds"] += reply.get("seconds") or 0
            out["tokens_in"] += reply.get("tokens_in") or 0
            out["tokens_out"] += reply.get("tokens_out") or 0
            text = reply.get("text") or ""
            out["replies"].append(text[:2000])
            parsed = parse_decision(text)
            if parsed:
                break
            messages += [{"role": "assistant", "content": text}, {"role": "user", "content": RETRY}]
        if parsed is None:
            out.update(error="unparseable", reason="the verifier gave no decision, so the close is not confirmed")
            return out
        out.update(parsed)
        if parsed["decision"] == "request_followup" and (followups_left <= 0 or not parsed["question"]):
            why = "no follow-ups were left" if followups_left <= 0 else "it gave no question"
            out.update(decision="escalate", reason=f"asked for a follow-up but {why}: {parsed['reason']}".strip(": "))
        return out
