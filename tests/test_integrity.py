import json
import unittest

from harness.adapter import JsonlReplayAdapter
from harness.integrity import IntegrityConfigError, check, integrity_config
from harness.runner import investigate
from harness.verify import Verifier

ALERT = {"alert_id": "A-1", "time": "2026-11-03T14:20:00Z", "module": "m", "rule_id": "r", "entities": {"principal": "u@corp.example"}}
EVENT = {"@timestamp": "2026-11-03T14:20:00Z", "event.id": "E-1", "user.name": "u@corp.example"}


class Scripted:
    spec = {"provider": "scripted", "model": "x"}

    def __init__(self, *replies):
        self.replies = [json.dumps(r) for r in replies]

    def complete(self, system, messages, max_tokens=None):
        return {"text": self.replies.pop(0), "tokens_in": 1, "tokens_out": 1, "seconds": 0.1}


def close():
    return {"action": "verdict", "verdict": "false_positive", "confidence": 0.9, "reason": "fine"}


def run(*replies, config=None):
    verifier = Verifier("autonomous", config)
    return investigate(ALERT, JsonlReplayAdapter(events=[EVENT]), Scripted(*replies), "s", verifier, max_turns=4)


class Invariants(unittest.TestCase):
    def test_a_close_with_no_query_is_refused(self):
        result = check("false_positive", [])
        self.assertFalse(result["passed"])
        self.assertIn("no query ran", result["reason"])

    def test_a_close_on_only_errored_queries_is_refused(self):
        result = check("false_positive", [{"error": "bad"}, {"error": "bad"}])
        self.assertFalse(result["passed"])
        self.assertIn("all 2 queries errored", result["reason"])

    def test_one_successful_query_is_enough_even_with_zero_rows(self):
        self.assertTrue(check("false_positive", [{"error": "bad"}, {"rows": []}])["passed"])

    def test_escalations_are_never_refused(self):
        self.assertTrue(check("suspicious", [])["passed"])

    def test_the_floor_is_configurable(self):
        config = integrity_config(2)
        self.assertFalse(check("false_positive", [{"rows": []}], config)["passed"])
        self.assertTrue(check("false_positive", [], integrity_config(0))["passed"])
        with self.assertRaises(IntegrityConfigError):
            integrity_config(-1)


class InTheLoop(unittest.TestCase):
    def test_closing_blind_escalates_and_is_recorded(self):
        case = run(close())
        self.assertEqual((case["outcome"], case["verification"]["veto_by"]), ("escalated", "integrity"))
        self.assertEqual(case["final_verdict"], "unknown")

    def test_closing_after_a_failed_query_escalates(self):
        case = run({"action": "query", "query": "", "start": "-1h", "end": "now"}, close())
        self.assertEqual((case["tool_errors"], case["verification"]["veto_by"]), (1, "integrity"))

    def test_closing_after_a_real_query_closes(self):
        case = run({"action": "query", "query": '"u@corp.example"', "start": "-1h", "end": "now"}, close())
        self.assertEqual(case["outcome"], "closed")
        self.assertTrue(case["verification"]["integrity"]["passed"])


if __name__ == "__main__":
    unittest.main()
