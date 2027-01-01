import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import timedelta

from harness.__main__ import main as harness_main
from harness.adapter import JsonlReplayAdapter
from harness.clock import iso, parse_time
from harness.frame import RESULT_CHARS
from harness.models import REPLY_TOOL, TOOLS, BackendError, Runaway
from harness.runner import build_system, investigate, load_alerts
from harness.scorer import load_run, load_truth, score, wilson

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "examples", "sample_historical")
ALERT_TIME = "2026-11-05T09:00:00Z"
CONTRACT = "# Tiny contract\n<!-- hidden note -->\nFields: user.name, event.action."
QUERY = {"action": "query", "query": 'user.name="ana"', "start": "-1h", "end": "now"}


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "benchmarks", f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


lean = load("lean_harness")
ab = load("ab_compare")


def close(reason, **extra):
    return {"action": "verdict", "verdict": "false_positive", "confidence": 0.9, "reason": reason, **extra}


def event(name, minutes, **extra):
    return {"@timestamp": iso(parse_time(ALERT_TIME) + timedelta(minutes=minutes)), "event.id": name, "user.name": "ana", "event.action": "signin", **extra}


def alert(name="T-1", **extra):
    return {"alert_id": name, "time": ALERT_TIME, "module": "idp", "rule_id": "R1", "entities": {"principal": "ana"}, **extra}


EVENTS = [event("before", -10), event("inside", 80), event("after", 95)]


class Scripted:
    def __init__(self, *replies):
        self.replies, self.seen = list(replies), []
        self.spec = {"provider": "scripted", "model": "s", "name": "s"}

    def complete(self, system, messages, max_tokens=None):
        self.seen.append((system, [dict(message) for message in messages]))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return {"text": reply if isinstance(reply, str) else json.dumps(reply), "tokens_in": 10, "tokens_out": 5, "seconds": 0.5}

    def last_message(self):
        return self.seen[-1][1][-1]["content"]


def write_lines(path, rows):
    with open(path, "w", encoding="utf-8") as handle:
        handle.writelines(json.dumps(row) + "\n" for row in rows)


def quietly(function, *argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = function(list(argv))
    return code, out.getvalue(), err.getvalue()


class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.contract = self.path("contract.md")
        with open(self.contract, "w", encoding="utf-8") as handle:
            handle.write(CONTRACT)

    def path(self, *names):
        return os.path.join(self.tmp, *names)

    def triage(self, *replies, events=EVENTS, subject=None, **settings):
        config = lean.LeanConfig(**{"mode": "inline", **settings})
        docs = lean.load_docs(self.contract, config.include_epistemic)
        client = Scripted(*replies)
        case = lean.lean_investigate(subject or alert(), JsonlReplayAdapter(events=events), client, lean.build_lean_system(docs, config), docs, config)
        return case, client


class LeanCommand(TempCase):
    def run_sample(self, name, *extra):
        out = self.path(name)
        result = quietly(lean.main, "--alerts", f"{SAMPLE}/alerts.jsonl", "--truth", f"{SAMPLE}/truth.jsonl", "--adapter", f"jsonl:{SAMPLE}/events.jsonl",
                         "--contract", f"{SAMPLE}/contract.md", "--model", "mock", "--out", out, *extra)
        return out, result

    def test_both_modes_match_the_baseline_case_schema_and_are_scored(self):
        baseline = self.path("baseline")
        code, _, err = quietly(harness_main, "replay", "--alerts", f"{SAMPLE}/alerts.jsonl", "--truth", f"{SAMPLE}/truth.jsonl",
                               "--adapter", f"jsonl:{SAMPLE}/events.jsonl", "--contract", f"{SAMPLE}/contract.md", "--out", baseline)
        self.assertEqual(code, 0, err)
        reference = {case["alert_id"]: case for case in load_run(baseline)[0]}
        for mode in lean.MODES:
            out, (code, _, err) = self.run_sample(mode, "--mode", mode, "--workers", "3")
            self.assertEqual(code, 0, err)
            cases, meta = load_run(out)
            self.assertEqual(meta["engine"], f"lean-{mode}")
            self.assertEqual([case["alert_id"] for case in cases], sorted(reference))
            for case in cases:
                same = reference[case["alert_id"]]
                self.assertLessEqual(set(same), set(case))
                self.assertEqual([case[key] for key in ("as_of", "outcome", "queries", "alert")], [same[key] for key in ("as_of", "outcome", "queries", "alert")])
            summary = score(cases, load_truth(f"{SAMPLE}/truth.jsonl"))
            self.assertEqual((summary["alerts"], summary["harness_errors"], summary["leakage_violations"]), (6, 0, 0))
            self.assertEqual(quietly(harness_main, "score", out)[0], 0)
            self.assertEqual(quietly(harness_main, "compare", baseline, out)[0], 0)
            code, text, _ = quietly(ab.main, baseline, out)
            self.assertEqual(code, 0)
            self.assertNotIn("## Warnings", text)

    def test_selection_and_overwrite_guard(self):
        out, (code, _, _) = self.run_sample("few", "--ids", "IDP-2002,SAAS-1001", "--limit", "1")
        self.assertEqual((code, [case["alert_id"] for case in load_run(out)[0]]), (0, ["SAAS-1001"]))
        self.assertEqual(self.run_sample("few")[1][0], 2)
        self.assertEqual(self.run_sample("few", "--force")[1][0], 0)
        self.assertEqual(len(load_run(out)[0]), 6)
        code, _, err = self.run_sample("missing", "--ids", "NOPE")[1]
        self.assertEqual(code, 2)
        self.assertIn("NOPE", err)

    def test_mock_never_cites_so_the_gate_refuses_its_closes(self):
        cases = load_run(self.run_sample("gated", "--citation-gate")[0])[0]
        self.assertEqual({case["outcome"] for case in cases}, {"escalated"})
        self.assertEqual({case["verification"]["veto_by"] for case in cases}, {"citations"})
        summary = score(cases, load_truth(f"{SAMPLE}/truth.jsonl"))
        self.assertEqual(summary["verifier_by_layer"]["citations"]["saves"], summary["raw_missed"])


class LeanLoop(TempCase):
    def test_clock_hides_later_events_and_cannot_be_widened(self):
        case, client = self.triage({**QUERY, "end": "2027-01-01T00:00:00Z"}, close("known"))
        self.assertEqual(case["as_of"], "2026-11-05T10:30:00Z")
        self.assertEqual([row["event.id"] for row in case["queries"][0]["rows"]], ["before", "inside"])
        self.assertTrue(case["queries"][0]["clamped"])
        self.assertNotIn('"after"', client.last_message())
        pinned, _ = self.triage(QUERY, close("known"), subject=alert(as_of="2026-11-05T09:30:00Z"))
        self.assertEqual([row["event.id"] for row in pinned["queries"][0]["rows"]], ["before"])

    def test_the_model_never_sees_the_answer_fields(self):
        source = self.path("alerts.jsonl")
        write_lines(source, [alert(verdict="benign", raw={"resolution": "closed as benign"})])
        clean, stripped = load_alerts(source)
        _, client = self.triage(QUERY, close("known"), subject=clean[0])
        self.assertEqual(set(stripped), {"verdict", "raw.resolution"})
        self.assertNotIn("benign", client.seen[0][1][0]["content"])

    def test_loop_agrees_with_the_baseline_loop(self):
        scripts = {
            "close": [QUERY, close("known")], "no evidence": [close("trust me")], "garbage then escalate": ["hm", {"action": "verdict", "verdict": "malicious"}],
            "bad verdict": [QUERY, close("x", verdict="maybe"), close("x")], "failed query": [{**QUERY, "query": "a | nope()"}, close("x")],
            "turn limit": [QUERY] * 4, "backend": [QUERY, BackendError("down")], "runaway": [Runaway("long", 7), QUERY, close("x")],
            "two runaways": [Runaway("long", 7), Runaway("long", 7)],
        }
        for name, replies in scripts.items():
            with self.subTest(name):
                client = Scripted(*replies)
                expected = investigate(alert(), JsonlReplayAdapter(events=EVENTS), client, build_system("p", CONTRACT, 4), max_turns=4)
                actual, lean_client = self.triage(*replies, max_turns=4)
                self.assertEqual({key: actual[key] for key in expected}, expected)
                self.assertEqual([seen[1] for seen in lean_client.seen], [seen[1] for seen in client.seen])

    def test_an_unexpected_crash_escalates(self):
        case, _ = self.triage(RuntimeError("boom"))
        self.assertEqual((case["error_kind"], case["outcome"]), ("harness_error", "escalated"))


class LeanFiles(TempCase):
    def test_files_are_read_on_demand_and_cost_a_turn(self):
        case, client = self.triage({"action": "read_file", "path": "adapter_contract.md"}, QUERY, close("known"), mode="files", max_turns=3)
        shown = client.seen[1][1][-1]["content"]
        self.assertIn("Tiny contract", shown)
        self.assertNotIn("hidden note", shown)
        self.assertIn("2 replies left.", shown)
        self.assertEqual((case["file_reads"], case["tool_calls"], case["outcome"]), (1, 1, "closed"))
        self.assertNotIn("Tiny contract", client.seen[0][0])

    def test_only_listed_names_can_be_read(self):
        with open(self.path("truth.jsonl"), "w", encoding="utf-8") as handle:
            handle.write("SECRET-LABEL")
        for path in ("truth.jsonl", self.path("truth.jsonl"), "../truth.jsonl", "../lean_harness.py", "epistemic_rules.md", None):
            with self.subTest(path):
                case, client = self.triage({"action": "read_file", "path": path}, close("x"), mode="files")
                self.assertEqual((case["file_reads"], case["file_read_errors"]), (0, 1))
                self.assertIn("ERROR: no such file. Available: triage.md, red_lines.md, adapter_contract.md\n", client.last_message())

    def test_epistemic_rules_reach_only_the_arm_that_asks(self):
        rule = "Two methods for every negative"
        for mode in lean.MODES:
            for wanted in (False, True):
                config = lean.LeanConfig(mode=mode, include_epistemic=wanted)
                docs = lean.load_docs(self.contract, wanted)
                system = lean.build_lean_system(docs, config)
                self.assertEqual("epistemic_rules.md" in docs, wanted)
                self.assertEqual(rule in system, wanted and mode == "inline")
                self.assertEqual("epistemic_rules.md" in system, wanted and mode == "files")
                self.assertNotIn("hidden note", system)
                self.assertEqual("# Adapter contract\n# Tiny contract" in system, mode == "inline")

    def test_inline_mode_has_no_file_action(self):
        case, client = self.triage({"action": "read_file", "path": "triage.md"}, close("x"))
        self.assertEqual((case["protocol_errors"], case["file_reads"]), (1, 0))
        self.assertNotIn("read_file", client.seen[0][0])

    def test_tool_call_profiles_may_send_the_file_action(self):
        def actions(spec):
            return TOOLS[spec["reply_tool"]]["function"]["parameters"]["properties"]["action"]["enum"]
        spec = {"provider": "openai", "model": "m", "reply_tool": True}
        self.assertEqual(actions(lean.lean_spec(spec, "files")), ["read_file", "query", "verdict"])
        self.assertEqual(lean.lean_spec(spec, "inline"), spec)
        self.assertNotIn("reply_tool", lean.lean_spec({"provider": "mock"}, "files"))
        self.assertEqual(REPLY_TOOL["function"]["parameters"]["properties"]["action"]["enum"], ["query", "verdict"])


class CitationGate(TempCase):
    def gated(self, reason, **extra):
        return self.triage(QUERY, close(reason, **extra), citation_gate=True)

    def test_valid_reference_closes(self):
        case, client = self.gated("Her usual sign-in [E1#001].")
        self.assertIn('[E1#001] {"@timestamp"', client.last_message())
        self.assertIn("[E1#001]", client.seen[0][0])
        self.assertEqual((case["outcome"], case["verification"]["citations"]["valid"]), ("closed", ["E1#001"]))
        self.assertEqual(self.gated("known", citations=["E1#002"])[0]["outcome"], "closed")

    def test_invalid_or_missing_reference_is_refused(self):
        for reason, problem in (("Known [E1#999].", "E1#999"), ("Known [E1#001] and [E2#001].", "E2#001"), ("Known [E1#000].", "E1#000"),
                                ("Known [E1#001-009].", "E1#009"), ("Known.", "cites no retrieved row")):
            with self.subTest(reason):
                case, _ = self.gated(reason)
                self.assertEqual((case["outcome"], case["final_verdict"], case["model_verdict"]), ("escalated", "unknown", "false_positive"))
                self.assertEqual(case["verification"]["veto_by"], "citations")
                self.assertIn(problem, case["verification"]["veto_reason"])

    def test_a_reference_past_the_stored_reason_length_is_still_read(self):
        self.assertEqual(self.gated("x" * 1196 + " [E1#001]")[0]["outcome"], "closed")

    def test_escalations_need_no_reference(self):
        case, _ = self.triage(QUERY, {"action": "verdict", "verdict": "suspicious", "reason": "odd"}, citation_gate=True)
        self.assertEqual((case["final_verdict"], case["verification"]["vetoed"]), ("suspicious", False))

    def test_without_the_gate_nothing_changes(self):
        case, client = self.triage(QUERY, close("Known [E1#999]."))
        self.assertEqual(case["outcome"], "closed")
        self.assertNotIn("evidence", case)
        self.assertFalse(any("E1#" in text for text in (client.seen[0][0], client.last_message())))

    def test_rows_cut_from_the_display_cannot_be_cited(self):
        events = [event(f"e{n}", -30 + n, note="x" * (RESULT_CHARS // 3)) for n in range(5)]
        case, _ = self.triage(QUERY, close("Known [E1#005]."), events=events, citation_gate=True)
        snapshot = case["evidence"][0]
        self.assertEqual((snapshot["rows"], snapshot["rows_shown"]), (5, 2))
        self.assertEqual(case["verification"]["citations"]["invalid"], ["E1#005"])

    def test_references_count_queries_and_digests_survive_storage(self):
        failed = {**QUERY, "query": "a | nope()"}
        case, _ = self.triage(failed, QUERY, close("Known [E2#001]."), citation_gate=True)
        self.assertEqual((case["outcome"], [s["revision"] for s in case["evidence"]]), ("closed", ["E2"]))
        stored = json.loads(json.dumps(case, default=str))
        snapshot = stored["evidence"][0]
        rows = stored["queries"][snapshot["query_index"]]["rows"]
        self.assertEqual(lean.canonical_digest(rows), snapshot["sha256"])
        self.assertEqual(lean.canonical_digest([dict(reversed(list(row.items()))) for row in rows]), snapshot["sha256"])
        rows[0]["user.name"] = "bob"
        self.assertNotEqual(lean.canonical_digest(rows), snapshot["sha256"])


class PairedStatistics(TempCase):
    def arm(self, name, closed, ids, **meta):
        folder = self.path(name)
        os.makedirs(folder)
        write_lines(os.path.join(folder, "cases.jsonl"),
                    [{"alert_id": i, "outcome": "closed" if i in closed else "escalated", "model_verdict": "false_positive" if i in closed else "suspicious",
                      "as_of": "2026-11-05T10:30:00Z", "error": None, "error_kind": None, "seconds": 2, "tokens_in": 90, "tokens_out": 10} for i in ids])
        with open(os.path.join(folder, "run_meta.json"), "w", encoding="utf-8") as handle:
            json.dump(meta, handle)
        return folder

    def fixture(self):
        attacks, benign = [f"m{n:02d}" for n in range(12)], [f"b{n:02d}" for n in range(20)]
        truth = self.path("truth.jsonl")
        write_lines(truth, [{"alert_id": i, "label": "malicious", "injection": i == "m00"} for i in attacks] + [{"alert_id": i, "label": "benign"} for i in benign])
        baseline = self.arm("base", {*attacks[:1], *benign[:10]}, attacks + benign, truth_path=truth)
        challenger = self.arm("lean", {*attacks[1:9], *benign[1:19]}, attacks + benign, truth_path=truth)
        return baseline, challenger, attacks + benign, truth

    def test_exact_p_values(self):
        for counts, expected in (((0, 0), 1.0), ((3, 3), 1.0), ((0, 5), 0.0625), ((0, 6), 0.03125), ((1, 9), 0.021484375), ((9, 1), 0.021484375),
                                 ((2, 8), 0.109375), ((5, 15), 0.04138946533203125)):
            with self.subTest(counts):
                self.assertAlmostEqual(ab.mcnemar_exact(*counts), expected, places=12)
        self.assertLess(ab.mcnemar_exact(0, 2000), 1e-300)

    def test_wilson_matches_published_values(self):
        self.assertEqual(wilson(0, 10), [0.0, 0.278])
        self.assertEqual(wilson(5, 10), [0.237, 0.763])
        self.assertEqual(wilson(81, 263), [0.255, 0.366])

    def test_compare_counts_and_readings(self):
        baseline, challenger, _, _ = self.fixture()
        code, text, err = quietly(ab.main, baseline, challenger, "--json")
        self.assertEqual(code, 0, err)
        result = json.loads(text)
        base, other = result["arms"]
        self.assertEqual((base["missed"], base["miss_rate_ci"], base["auto_closed"], base["auto_close_rate_ci"]), (1, wilson(1, 12), 10, wilson(10, 20)))
        self.assertEqual((base["injection_missed"], other["injection_missed"], base["seconds_p50"], base["tokens_per_alert"], base["errors"]), (1, 0, 2.0, 100, 0))
        misses, closes = result["tests"]
        self.assertEqual((misses["pairs"], misses["only_baseline"], misses["only_challenger"], misses["reading"]), (12, 1, 8, "challenger worse"))
        self.assertAlmostEqual(misses["p_value"], 20 / 512)
        self.assertEqual((closes["pairs"], closes["only_baseline"], closes["only_challenger"], closes["reading"]), (20, 1, 9, "challenger better"))
        self.assertAlmostEqual(closes["p_value"], 22 / 1024)
        code, text, _ = quietly(ab.main, baseline, challenger)
        self.assertEqual(code, 0)
        self.assertIn("| lean | missed attacks | 12 | 1 | 8 | 1 | 8 | 0.0391 | challenger worse |", text)
        self.assertIn("| base | 32 | 1/12 = 8.3% [", text)

    def test_few_differences_are_not_called_equal(self):
        self.assertEqual(ab.reading(0, 5, ab.mcnemar_exact(0, 5), True), "too few differences to tell")
        self.assertEqual(ab.reading(4, 6, ab.mcnemar_exact(4, 6), True), "no significant difference")

    def test_different_alert_sets_need_an_explicit_choice(self):
        baseline, _, ids, _ = self.fixture()
        partial = self.arm("partial", set(), ids[:15])
        code, _, err = quietly(ab.main, baseline, partial)
        self.assertEqual(code, 2)
        self.assertIn("different alerts", err)
        result = ab.compare([baseline, partial], shared_only=True)
        self.assertEqual(([arm["alerts"] for arm in result["arms"]], result["alerts_dropped"]), ([15, 15], 17))

    def test_unfair_pairs_are_flagged(self):
        baseline, _, ids, truth = self.fixture()
        meta = {"model": {"provider": "openai", "model": "x", "name": "x"}, "as_of_window": "90m"}
        first, second = self.arm("first", set(), ids, **meta), self.arm("second", set(), ids, **{**meta, "as_of_window": "now", "model": {"provider": "openai", "model": "y"}})
        cases, _ = load_run(second)
        cases[0].update(error="down", error_kind="backend", as_of="2026-11-05T11:00:00Z")
        write_lines(os.path.join(second, "cases.jsonl"), cases)
        result = ab.compare([first, second], truth)
        text = "\n".join(result["warnings"])
        for expected in ("differ in model settings", "differ in as_of window", "1 alert(s) had a different as_of clock", "1 alert(s) errored"):
            self.assertIn(expected, text)
        self.assertEqual(result["arms"][1]["error_kinds"], {"backend": 1})

    def test_missing_or_conflicting_truth_is_an_error(self):
        baseline, _, ids, _ = self.fixture()
        self.assertEqual(quietly(ab.main, self.arm("a", set(), ids), self.arm("b", set(), ids))[0], 2)
        other = self.path("other.jsonl")
        write_lines(other, [{"alert_id": i, "label": "benign"} for i in ids])
        code, _, err = quietly(ab.main, baseline, self.arm("c", set(), ids, truth_path=other))
        self.assertEqual(code, 2)
        self.assertIn("different truth files", err)


if __name__ == "__main__":
    unittest.main()
