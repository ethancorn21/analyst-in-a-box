from . import integrity
from .policy import evaluate as evaluate_policy, policy_hash
from .models import public_spec

MODES = ("autonomous", "skeptic", "policy")


def fresh_state(mode):
    return {"mode": mode, "integrity": None, "policy": None, "skeptic": [], "followups": 0,
            "decision": None, "vetoed": False, "veto_by": None, "veto_reason": None}


class Verifier:
    def __init__(self, mode="autonomous", integrity_config=None, policy=None, skeptic=None, max_followups=1):
        if mode not in MODES:
            raise ValueError(f"verify mode {mode!r}: one of {', '.join(MODES)}")
        if mode == "skeptic" and skeptic is None:
            raise ValueError("verify mode skeptic needs a skeptic model")
        if mode == "policy" and policy is None:
            raise ValueError("verify mode policy needs a policy")
        if max_followups < 0:
            raise ValueError("max_followups must be >= 0")
        self.mode = mode
        self.integrity = integrity_config or integrity.integrity_config()
        self.policy = policy
        self.skeptic = skeptic if mode == "skeptic" else None
        self.max_followups = max_followups

    def describe(self):
        out = {"mode": self.mode, "integrity": self.integrity, "max_followups": self.max_followups if self.skeptic else 0}
        if self.policy is not None:
            out["policy"] = {"hash": policy_hash(self.policy), "config": self.policy}
        if self.skeptic is not None:
            out["skeptic_model"] = public_spec(self.skeptic.client.spec)
        return out

    def veto(self, state, by, reason):
        state.update(vetoed=True, veto_by=by, veto_reason=reason, decision="escalate")
        return "escalate", None

    def judge(self, alert, case, proposal):
        state = case["verification"]
        check = integrity.check(proposal["verdict"], case["queries"], self.integrity)
        state["integrity"] = check
        if not check["passed"]:
            return self.veto(state, "integrity", check["reason"])
        if self.policy is not None:
            state["policy"] = evaluate_policy(alert, proposal, self.policy)
            if not state["policy"]["passed"]:
                return self.veto(state, "policy", "; ".join(state["policy"]["reasons"]))
        if self.skeptic is None:
            state["decision"] = "close"
            return "close", None
        asked = [r for r in state["skeptic"] if r["decision"] == "request_followup"]
        verdict = self.skeptic.judge(alert, case, proposal, self.max_followups - state["followups"], asked)
        verdict["after_queries"] = len(case["queries"])
        state["skeptic"].append(verdict)
        case["verify_seconds"] += verdict["seconds"]
        case["verify_tokens_in"] += verdict["tokens_in"]
        case["verify_tokens_out"] += verdict["tokens_out"]
        if verdict["decision"] == "confirm_close":
            state["decision"] = "close"
            return "close", None
        if verdict["decision"] == "request_followup":
            state["followups"] += 1
            state["decision"] = "followup"
            return "followup", verdict["question"]
        return self.veto(state, "verifier_error" if verdict["error"] else "skeptic", verdict["reason"])
