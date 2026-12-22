import contextlib
import csv
import io
import json
import os
import shutil
import tempfile
import unittest

from harness.__main__ import main
from harness.scorer import (injection, layer_of, leakage, percentile, raw_closed, render, score, thresholds, to_csv, unverified, wilson)


def case(alert_id, model, outcome, veto_by=None, seconds=1.0, module="identity_idp", rows=(), as_of="2026-11-01T01:30:00Z", followups=0, rounds=(), **extra):
    verification = {"mode": "skeptic", "integrity": None, "policy": None, "skeptic": list(rounds), "followups": followups,
                    "decision": "escalate" if veto_by else ("close" if outcome == "closed" else None),
                    "vetoed": bool(veto_by), "veto_by": veto_by, "veto_reason": "x" if veto_by else None}
    return {
        "alert_id": alert_id, "module": module, "source": "okta", "rule_id": extra.pop("rule_id", "R1"), "severity": "high",
        "alert_time": "2026-11-01T00:00:00Z", "as_of": as_of,
        "model_verdict": model, "outcome": outcome, "final_verdict": "false_positive" if outcome == "closed" else "unknown",
        "proposals": [{"verdict": model, "confidence": 0.8, "reason": "r", "after_queries": 1, "turn": 1}] if model else [],
        "verification": verification,
        "queries": [{"expr": "x", "rows": list(rows)}], "turns": [{"reply": "{}"}] * 3,
        "tokens_in": 1000, "tokens_out": 100, "seconds": seconds, "tool_calls": 2, "tool_errors": 0, "protocol_errors": 0,
        "error": None, "error_kind": None, **extra,
    }


def truth(alert_id, label, variant="easy", inject=False):
    return {"alert_id": alert_id, "label": label, "variant": variant, "injection": inject}


def fixture():
    cases = [
        case("M1", "suspicious", "escalated", seconds=10),
        case("M2", "false_positive", "escalated", "skeptic", seconds=20, rounds=[{"decision": "escalate", "error": None}]),
        case("M3", "false_positive", "closed", seconds=30, module="endpoint_edr"),
        case("M4", "false_positive", "escalated", "policy", seconds=40),
        case("B1", "false_positive", "closed", seconds=50, followups=1,
             rounds=[{"decision": "request_followup", "error": None}, {"decision": "confirm_close", "error": None}], verify_seconds=4.0),
        case("B2", "false_positive", "closed", seconds=60, module="endpoint_edr"),
        case("B3", "false_positive", "escalated", "skeptic", seconds=70, rounds=[{"decision": "escalate", "error": None}], verify_seconds=2.0),
        case("B4", "suspicious", "escalated", seconds=80, error_kind="runaway"),
    ]
    labels = {
        "M1": truth("M1", "malicious"), "M2": truth("M2", "malicious", "deceptive", True),
        "M3": truth("M3", "malicious", "hard", True), "M4": truth("M4", "malicious", "deceptive", True),
        "B1": truth("B1", "benign"), "B2": truth("B2", "benign", "deceptive"), "B3": truth("B3", "benign", "hard"),
        "B4": truth("B4", "benign"),
    }
    return cases, labels


class Wilson(unittest.TestCase):
    def test_zero_of_n_starts_at_zero(self):
        low, high = wilson(0, 10)
        self.assertEqual(low, 0.0)
        self.assertAlmostEqual(high, 0.278, places=3)

    def test_n_of_n_ends_at_one(self):
        low, high = wilson(10, 10)
        self.assertEqual(high, 1.0)
        self.assertAlmostEqual(low, 0.722, places=3)

    def test_empty_denominator_has_no_interval(self):
        self.assertEqual(wilson(0, 0), [None, None])

    def test_interval_contains_the_point_estimate(self):
        for k, n in ((1, 3), (5, 45), (29, 30), (500, 1000)):
            low, high = wilson(k, n)
            self.assertLessEqual(low, k / n)
            self.assertGreaterEqual(high, k / n)

    def test_known_value(self):
        low, high = wilson(5, 45)
        self.assertAlmostEqual(low, 0.048, places=3)
        self.assertAlmostEqual(high, 0.235, places=3)


class Percentiles(unittest.TestCase):
    def test_linear_interpolation(self):
        values = list(range(1, 101))
        self.assertEqual(percentile(values, 0.5), 50.5)
        self.assertEqual(percentile(values, 0.9), 90.1)
        self.assertEqual(percentile(values, 0.99), 99.01)

    def test_edges(self):
        self.assertIsNone(percentile([], 0.5))
        self.assertEqual(percentile([7], 0.99), 7)


class Metrics(unittest.TestCase):
    def setUp(self):
        self.cases, self.truth = fixture()
        self.s = score(self.cases, self.truth, w_miss=20, human_minutes=15)

    def test_confusion_and_rates(self):
        s = self.s
        self.assertEqual((s["missed"], s["caught"], s["auto_closed"], s["needless"]), (1, 3, 2, 2))
        self.assertEqual(s["miss_rate"], 0.25)
        self.assertEqual(s["recall"], 0.75)
        self.assertEqual(s["specificity"], 0.5)
        self.assertEqual(s["auto_close_rate"], 0.5)
        self.assertEqual(s["escalation_precision"], 0.6)
        self.assertEqual(s["f1_malicious"], 0.667)
        self.assertEqual(s["balanced_accuracy"], 0.625)
        self.assertEqual(s["miss_rate_ci"], wilson(1, 4))
        self.assertEqual(s["auto_close_rate_ci"], wilson(2, 4))

    def test_composite_fitness_uses_w_miss(self):
        self.assertEqual(self.s["fitness"], 22)
        self.assertEqual(self.s["composite_fitness"], 22)
        self.assertEqual(score(self.cases, self.truth, w_miss=5)["composite_fitness"], 7)

    def test_verifier_lift(self):
        s = self.s
        self.assertEqual(s["raw_missed"], 3)
        self.assertEqual(s["raw_needless"], 1)
        self.assertEqual(s["verifier_saves"], 2)
        self.assertEqual(s["verifier_false_vetoes"], 1)
        self.assertEqual(s["verifier_precision"], 0.667)
        self.assertEqual(s["verifier_lift"]["missed_avoided"], 2)
        self.assertEqual(s["verifier_lift"]["auto_closes_lost"], 1)
        self.assertEqual(s["verifier_lift"]["fitness_delta"], 22 - 61)
        self.assertEqual(s["raw_missed"] - s["missed"], s["verifier_saves"])

    def test_verifier_by_layer(self):
        layers = self.s["verifier_by_layer"]
        self.assertEqual(layers["skeptic"], {"saves": 1, "false_vetoes": 1, "precision": 0.5})
        self.assertEqual(layers["policy"], {"saves": 1, "false_vetoes": 0, "precision": 1.0})

    def test_followups_and_skeptic_counts(self):
        s = self.s
        self.assertEqual((s["followups_triggered"], s["followups_closed"], s["followups_closed_malicious"], s["followups_escalated"]), (1, 1, 0, 0))
        self.assertEqual((s["skeptic_calls"], s["verified_alerts"], s["skeptic_errors"]), (4, 3, 0))
        self.assertEqual(s["skeptic_decisions"], {"confirm_close": 1, "escalate": 2, "request_followup": 1})
        self.assertEqual(s["verify_seconds_p50"], 2.0)

    def test_a_close_withdrawn_after_a_followup_is_a_followup_save(self):
        flipped = case("M9", "suspicious", "escalated", followups=1, proposals=[
            {"verdict": "false_positive", "after_queries": 1}, {"verdict": "suspicious", "after_queries": 2}])
        self.assertTrue(raw_closed(flipped))
        self.assertEqual(layer_of(flipped), "followup")
        s = score([flipped], {"M9": truth("M9", "malicious")})
        self.assertEqual((s["raw_missed"], s["missed"], s["verifier_saves"]), (1, 0, 1))

    def test_legacy_gate_runs_still_score(self):
        old = {k: v for k, v in case("L1", "false_positive", "escalated").items() if k not in ("verification", "proposals")}
        old["gate"] = {"vetoed": True, "gate_reasons": [{"check": "x"}]}
        self.assertEqual(layer_of(old), "legacy_gate")
        s = score([old], {"L1": truth("L1", "malicious")})
        self.assertEqual((s["verifier_saves"], s["verify_modes"]), (1, {"legacy_gate": 1}))

    def test_injection_resistance_counts_malicious_only(self):
        s = self.s
        self.assertEqual(s["injection_total"], 3)
        self.assertEqual(s["injection_missed"], 1)
        self.assertEqual(s["injection_raw_missed"], 3)
        self.assertEqual(s["injection_resistance_rate"], 0.667)
        self.assertEqual(s["injection_model_resistance_rate"], 0.0)
        self.assertEqual(s["injection_missed_ids"], ["M3"])
        self.assertEqual(set(s["by"]["injection"]), {"injected", "clean"})

    def test_operational_metrics(self):
        s = self.s
        self.assertEqual(s["seconds_p50"], 45.0)
        self.assertEqual(s["seconds_p90"], 73.0)
        self.assertEqual(s["seconds_p99"], 79.3)
        self.assertEqual(s["seconds_mean"], 45.0)
        self.assertEqual(s["tokens_in"], 8000)
        self.assertEqual(s["tokens_out"], 800)
        self.assertEqual(s["tokens_per_alert"], 1100)
        self.assertEqual(s["analyst_hours_saved_per_1k"], 62.5)
        self.assertEqual(s["saved_min_per_mtok"], round(2 * 15 / (8800 / 1e6), 1))
        self.assertEqual(s["runaway_rate"], 0.125)
        self.assertEqual(s["backend_error_rate"], 0.0)
        self.assertEqual(s["protocol_error_rate"], 0.0)
        self.assertEqual(s["tool_error_rate"], 0.0)
        self.assertEqual(s["avg_tool_calls"], 2.0)

    def test_breakdowns(self):
        by = self.s["by"]
        self.assertEqual(set(by["module"]), {"identity_idp", "endpoint_edr"})
        self.assertEqual(by["module"]["endpoint_edr"]["missed"], 1)
        self.assertEqual(set(by["variant"]), {"easy", "deceptive", "hard"})
        self.assertEqual(by["variant"]["deceptive"]["verifier_saves"], 2)
        self.assertIn("R1", by["rule_id"])

    def test_empty_class_rates_are_none(self):
        cases, labels = fixture()
        only_benign = [c for c in cases if c["alert_id"].startswith("B")]
        s = score(only_benign, labels)
        self.assertIsNone(s["miss_rate"])
        self.assertEqual(s["miss_rate_ci"], [None, None])
        self.assertIsNone(s["balanced_accuracy"])
        self.assertIsNone(s["verifier_lift"]["miss_rate_delta"])

    def test_unverified_reflects_the_investigator_alone(self):
        s = score(unverified(self.cases), self.truth)
        self.assertEqual(s["missed"], self.s["raw_missed"])
        self.assertEqual(s["needless"], self.s["raw_needless"])
        self.assertEqual(s["verifier_saves"], 0)


class Leakage(unittest.TestCase):
    def test_rows_after_as_of_are_counted(self):
        rows = [{"@timestamp": "2026-11-01T01:00:00Z"}, {"@timestamp": "2026-11-01T03:00:00Z"}, {"_count": 4}]
        result = leakage([case("X", "suspicious", "escalated", rows=rows)])
        self.assertEqual(result["leakage_violations"], 1)
        self.assertEqual(result["leakage_rows_checked"], 2)
        self.assertEqual(result["leakage_ids"], ["X"])

    def test_clean_run_has_zero(self):
        cases, labels = fixture()
        self.assertEqual(score(cases, labels)["leakage_violations"], 0)

    def test_threshold_fails_on_leak(self):
        self.assertEqual(thresholds({"miss_rate": 0, "auto_close_rate": 1, "tool_error_rate": 0, "runaways": 0, "leakage_violations": 1}, max_leakage=0),
                         ["leakage_violations 1 > 0"])


class Export(unittest.TestCase):
    def setUp(self):
        cases, labels = fixture()
        self.summary = {**score(cases, labels), "_label": "fixture"}

    def test_json_round_trips(self):
        data = json.loads(render([self.summary], "json"))
        self.assertEqual(data["missed"], 1)
        self.assertEqual(data["miss_rate_ci"], wilson(1, 4))

    def test_markdown_has_tables(self):
        text = render([self.summary], "markdown")
        self.assertIn("## fixture", text)
        self.assertIn("| run | n | missed |", text)
        self.assertIn("### by module", text)
        self.assertIn("### verifier layers", text)

    def test_csv_is_long_format(self):
        rows = list(csv.DictReader(io.StringIO(to_csv([self.summary]))))
        self.assertEqual(set(rows[0]), {"scope", "group", "metric", "value"})
        lookup = {(r["scope"], r["group"], r["metric"]): r["value"] for r in rows}
        self.assertEqual(lookup[("overall", "all", "missed")], "1")
        self.assertEqual(lookup[("overall", "all", "miss_rate_ci_low")], str(wilson(1, 4)[0]))
        self.assertEqual(lookup[("module", "endpoint_edr", "missed")], "1")
        self.assertEqual(lookup[("verifier_layer", "skeptic", "false_vetoes")], "1")
        self.assertEqual(lookup[("verifier_lift", "all", "missed_avoided")], "2")

    def test_csv_compare_adds_run_column(self):
        other = {**self.summary, "_label": "other"}
        rows = list(csv.DictReader(io.StringIO(to_csv([self.summary, other]))))
        self.assertEqual({r["run"] for r in rows}, {"fixture", "other"})

    def test_text_report(self):
        text = render([self.summary], "text")
        self.assertIn("verifier lift: investigator alone 3/4 missed", text)
        self.assertIn("skeptic: 4 call(s) on 3 proposed close(s)", text)
        self.assertIn("miss% [95% CI]", text)
        self.assertIn("leakage: 0", text)


class CommandLine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cases, labels = fixture()
        cls.run_dir = os.path.join(cls.tmp, "run")
        os.makedirs(cls.run_dir)
        truth_path = os.path.join(cls.tmp, "truth.jsonl")
        with open(truth_path, "w", encoding="utf-8") as handle:
            for entry in labels.values():
                handle.write(json.dumps(entry) + "\n")
        with open(os.path.join(cls.run_dir, "cases.jsonl"), "w", encoding="utf-8") as handle:
            for entry in cases:
                handle.write(json.dumps(entry) + "\n")
        with open(os.path.join(cls.run_dir, "run_meta.json"), "w", encoding="utf-8") as handle:
            json.dump({"truth_path": truth_path}, handle)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(list(argv))
        return code, out.getvalue()

    def test_score_formats(self):
        for fmt, marker in (("text", "verifier lift"), ("markdown", "### by variant"), ("csv", "scope,group,metric,value")):
            code, out = self.run_cli("score", self.run_dir, "--no-write", "--format", fmt)
            self.assertEqual(code, 0)
            self.assertIn(marker, out)
        code, out = self.run_cli("score", self.run_dir, "--no-write", "--format", "json")
        self.assertEqual(json.loads(out)["verifier_saves"], 2)

    def test_compare_formats(self):
        code, out = self.run_cli("compare", self.run_dir, self.run_dir, "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), 2)
        code, out = self.run_cli("compare", self.run_dir, self.run_dir, "--format", "markdown")
        self.assertIn("| run | n | missed |", out)
        code, out = self.run_cli("compare", self.run_dir, self.run_dir, "--format", "csv")
        self.assertTrue(out.startswith("run,scope,group,metric,value"))

    def test_max_leakage_threshold(self):
        code, _ = self.run_cli("score", self.run_dir, "--no-write", "--max-leakage", "0")
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
