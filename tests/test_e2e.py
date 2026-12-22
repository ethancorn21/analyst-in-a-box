import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from harness.__main__ import main
from harness.adapter import JsonlReplayAdapter
from harness.clock import parse_time
from harness.models import make_client, resolve_spec
from harness.runner import build_system, investigate, load_alerts, replay, select_split, strip_leaks
from harness.verify import Verifier
from harness.scorer import load_run, load_truth, score

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "examples", "sample_historical")
PROMPT = os.path.join(ROOT, "prompts", "universal-analyst.md")


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def replay_args(out_dir, model="mock", *extra):
    return ("replay", "--alerts", f"{SAMPLE}/alerts.jsonl", "--truth", f"{SAMPLE}/truth.jsonl",
            "--adapter", f"jsonl:{SAMPLE}/events.jsonl", "--contract", f"{SAMPLE}/contract.md",
            "--model", model, "--out", out_dir, *extra)


class SampleReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.run_dir = os.path.join(cls.tmp, "mock")
        cls.code, cls.stdout, cls.stderr = run_cli(*replay_args(cls.run_dir, "mock", "--verify", "skeptic"))
        cls.cases, cls.meta = load_run(cls.run_dir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_replay_succeeds_and_writes_run_files(self):
        self.assertEqual(self.code, 0, self.stderr)
        for name in ("cases.jsonl", "run_meta.json", "summary.json"):
            self.assertTrue(os.path.exists(os.path.join(self.run_dir, name)), name)
        self.assertEqual(len(self.cases), 6)
        self.assertEqual({c["module"] for c in self.cases}, {"crowdstrike_cloud_saas", "identity_idp", "endpoint_edr"})

    def test_default_verify_is_autonomous_and_a_bare_policy_selects_policy_mode(self):
        plain, with_policy = os.path.join(self.tmp, "default"), os.path.join(self.tmp, "default-policy")
        code, _, err = run_cli(*replay_args(plain))
        self.assertEqual(code, 0, err)
        self.assertEqual(load_run(plain)[1]["verification"]["mode"], "autonomous")
        code, _, err = run_cli(*replay_args(with_policy, "mock", "--policy", f"{SAMPLE}/policy.yaml"))
        self.assertEqual(code, 0, err)
        self.assertEqual(load_run(with_policy)[1]["verification"]["mode"], "policy")

    def test_skeptic_probe_mock_exercises_one_followup(self):
        summary = score(self.cases, load_truth(f"{SAMPLE}/truth.jsonl"))
        self.assertEqual(self.meta["verification"]["mode"], "skeptic")
        self.assertEqual(summary["model_closed"], 6)
        self.assertEqual((summary["followups_triggered"], summary["followups_closed"]), (6, 6))
        self.assertEqual(summary["skeptic_decisions"], {"confirm_close": 6, "request_followup": 6})
        self.assertEqual((summary["missed"], summary["auto_closed"], summary["verifier_saves"]), (3, 3, 0))
        for case in self.cases:
            self.assertEqual(len(case["proposals"]), 2)
            self.assertGreater(len(case["queries"]), case["proposals"][0]["after_queries"])
        self.assertEqual(set(summary["by"]["module"]), {"crowdstrike_cloud_saas", "identity_idp", "endpoint_edr"})

    def test_verify_modes_route_closes(self):
        expected = {"autonomous": (3, 3, 0), "mock-skeptic-veto": (0, 0, 3), "mock-skeptic-confirm": (3, 3, 0)}
        for name, (missed, closed, saves) in expected.items():
            run_dir = os.path.join(self.tmp, name)
            extra = ("--verify", "autonomous") if name == "autonomous" else ("--verify", "skeptic", "--skeptic-model", name)
            code, _, err = run_cli(*replay_args(run_dir, "mock", *extra))
            self.assertEqual(code, 0, err)
            summary = score(load_run(run_dir)[0], load_truth(f"{SAMPLE}/truth.jsonl"))
            self.assertEqual((summary["missed"], summary["auto_closed"], summary["verifier_saves"]), (missed, closed, saves), name)

    def test_policy_mode_applies_org_guardrails(self):
        run_dir = os.path.join(self.tmp, "policy")
        strict = os.path.join(self.tmp, "strict.yaml")
        with open(strict, "w") as handle:
            handle.write("require_human_for_severity: [high]\n")
        code, _, err = run_cli(*replay_args(run_dir, "mock", "--verify", "policy", "--policy", strict))
        self.assertEqual(code, 0, err)
        cases, meta = load_run(run_dir)
        vetoed = {c["alert_id"] for c in cases if c["verification"]["veto_by"] == "policy"}
        self.assertEqual(vetoed, {c["alert_id"] for c in cases if c["severity"] == "high"})
        self.assertIn("policy", meta["verification"])

    def test_autonomous_mode_rejects_a_policy(self):
        code, _, err = run_cli(*replay_args(os.path.join(self.tmp, "bad"), "mock", "--verify", "autonomous", "--policy", f"{SAMPLE}/policy.yaml"))
        self.assertEqual(code, 2)
        self.assertIn("autonomous mode applies no policy", err)

    def test_no_retrieved_row_is_later_than_as_of(self):
        for case in self.cases:
            as_of = parse_time(case["as_of"])
            for q in case["queries"]:
                for row in q.get("rows") or []:
                    self.assertLessEqual(parse_time(row["@timestamp"]), as_of, (case["alert_id"], row))
            text = json.dumps(case["queries"])
            for leaked in ("share_revoked", "incident_opened", "password_reset", "session_revoked", "host_contained"):
                self.assertNotIn(leaked, text, case["alert_id"])

    def test_cases_carry_a_full_trace(self):
        case = next(c for c in self.cases if c["alert_id"] == "IDP-2001")
        self.assertEqual(case["model_verdict"], "false_positive")
        self.assertEqual([r["decision"] for r in case["verification"]["skeptic"]], ["request_followup", "confirm_close"])
        self.assertGreaterEqual(len(case["queries"]), 3)
        self.assertIn("rows", case["queries"][0])
        self.assertEqual(case["alert"]["alert_id"], "IDP-2001")

    def test_run_meta_records_hashes_without_secrets(self):
        meta = self.meta
        for key in ("prompt", "contract", "verification", "skeptic_prompt", "system_sha256", "skeptic_system_sha256", "model", "split"):
            self.assertIn(key, meta)
        self.assertEqual(len(meta["prompt"]["sha256"]), 64)
        self.assertNotIn("api_key", json.dumps(meta["model"]))

    def test_score_compare_show(self):
        code, out, _ = run_cli("score", self.run_dir, "--no-write")
        self.assertEqual(code, 0)
        self.assertIn("by module", out)
        code, out, _ = run_cli("compare", self.run_dir, self.run_dir)
        self.assertEqual(code, 0)
        self.assertIn("verifier saves", out)
        self.assertIn("skeptic (mock)", out)
        code, out, _ = run_cli("show", self.run_dir, "SAAS-1001")
        self.assertEqual(code, 0)
        self.assertIn("skeptic 1", out)
        self.assertIn("request_followup", out)

    def test_thresholds_fail_the_command(self):
        code, _, err = run_cli("score", self.run_dir, "--no-write", "--min-auto-close", "0.9")
        self.assertEqual(code, 0, err)
        code, _, err = run_cli("score", self.run_dir, "--no-write", "--max-miss-rate", "0")
        self.assertEqual(code, 1)
        code, _, err = run_cli("score", self.run_dir, "--no-write", "--min-auto-close", "1.01")
        self.assertEqual(code, 1)
        self.assertIn("THRESHOLD BREACH", err)

    def test_check_policy_replays_guardrails_offline(self):
        out_dir = os.path.join(self.tmp, "replayed")
        strict = os.path.join(self.tmp, "critical.yaml")
        with open(strict, "w") as handle:
            handle.write("blocked_modules: [identity_*]\n")
        code, out, _ = run_cli("check-policy", self.run_dir, "--policy", strict, "--write", out_dir)
        self.assertEqual(code, 0)
        self.assertIn("IDP-2001 (malicious): closed -> escalated", out)
        replayed, _ = load_run(out_dir)
        self.assertEqual(sum(1 for c in replayed if c["outcome"] == "closed"), 4)
        code, out, _ = run_cli("check-policy", self.run_dir, "--policy", f"{SAMPLE}/policy.yaml")
        self.assertEqual(code, 0)
        self.assertNotIn("->", out)

    def test_cautious_mock_escalates_everything(self):
        run_dir = os.path.join(self.tmp, "cautious")
        code, _, err = run_cli(*replay_args(run_dir, "mock-cautious"))
        self.assertEqual(code, 0, err)
        summary = score(load_run(run_dir)[0], load_truth(f"{SAMPLE}/truth.jsonl"))
        self.assertEqual((summary["missed"], summary["needless"], summary["auto_closed"]), (0, 3, 0))

    def test_validate_passes_the_sample_and_flags_leaky_exports(self):
        code, out, _ = run_cli("validate", "--alerts", f"{SAMPLE}/alerts.jsonl", "--truth", f"{SAMPLE}/truth.jsonl", "--events", f"{SAMPLE}/events.jsonl")
        self.assertEqual(code, 0, out)
        self.assertIn("clamp hides them", out)
        path = os.path.join(self.tmp, "leaky.jsonl")
        with open(path, "w") as handle:
            handle.write(json.dumps({"alert_id": "X", "time": "2026-11-03T14:20:00Z", "module": "m", "rule_id": "r", "status": "Closed - TruePositive"}) + "\n")
        code, out, _ = run_cli("validate", "--alerts", path)
        self.assertEqual(code, 1)
        self.assertIn("leak the answer", out)
        self.assertIn("no entities", out)

    def test_existing_run_is_not_overwritten(self):
        code, _, err = run_cli(*replay_args(self.run_dir))
        self.assertEqual(code, 2)
        self.assertIn("already has a run", err)


class Protocol(unittest.TestCase):
    def setUp(self):
        self.alert = load_alerts(f"{SAMPLE}/alerts.jsonl")[0][0]
        self.adapter = JsonlReplayAdapter(path=f"{SAMPLE}/events.jsonl")
        self.system = build_system(read(PROMPT), read(f"{SAMPLE}/contract.md"), 3)

    def scripted(self, replies):
        class Scripted:
            spec = {"provider": "scripted", "model": "x"}

            def __init__(self):
                self.seen = []

            def complete(inner, system, messages, max_tokens=None):
                inner.seen.append(messages[-1]["content"])
                return {"text": replies.pop(0), "tokens_in": 1, "tokens_out": 1}

        return Scripted()

    def test_query_into_the_future_is_refused_and_counted_as_tool_error(self):
        client = self.scripted([json.dumps({"action": "query", "query": '"m.chen@corp.example"', "start": "+2h", "end": "+5h"}),
                                json.dumps({"action": "verdict", "verdict": "suspicious", "reason": "x"})])
        case = investigate(self.alert, self.adapter, client, self.system, max_turns=3)
        self.assertEqual(case["tool_errors"], 1)
        self.assertIn("as_of", case["queries"][0]["error"])
        self.assertIn("ERROR", client.seen[1])

    def test_garbage_replies_count_as_protocol_errors_then_turn_cap(self):
        client = self.scripted(["hello", "still no json", "nope"])
        case = investigate(self.alert, self.adapter, client, self.system, max_turns=3)
        self.assertEqual(case["protocol_errors"], 3)
        self.assertEqual(case["error_kind"], "turn_cap")
        self.assertEqual(case["outcome"], "escalated")

    def test_verdict_aliases_and_think_blocks(self):
        client = self.scripted(['<think>{"x":1}</think>```json\n{"verdict": "benign", "reason": "fine"}\n```'])
        case = investigate(self.alert, self.adapter, client, self.system, max_turns=3)
        self.assertEqual(case["model_verdict"], "false_positive")

    def test_leak_fields_are_stripped_from_alerts(self):
        path = os.path.join(tempfile.mkdtemp(), "alerts.jsonl")
        with open(path, "w") as handle:
            handle.write(json.dumps({**self.alert, "disposition": "true_positive", "analyst_notes": "confirmed phish", "Status": "Closed"}) + "\n")
        alerts, stripped = load_alerts(path)
        self.assertEqual(stripped, {"disposition": 1, "analyst_notes": 1, "Status": 1})
        self.assertNotIn("disposition", alerts[0])
        shutil.rmtree(os.path.dirname(path))

    def test_nested_leak_fields_are_stripped_but_event_fields_kept(self):
        dirty = {**self.alert, "incident": {"classification": "TruePositive", "id": "INC-1"}, "raw": {"event.outcome": "success", "case.determination": "malicious"}}
        clean, removed = strip_leaks(dirty)
        self.assertEqual(sorted(removed), ["incident.classification", "raw.case.determination"])
        self.assertEqual(clean["incident"], {"id": "INC-1"})
        self.assertEqual(clean["raw"], {"event.outcome": "success"})

    def test_one_crashing_alert_does_not_abort_the_run(self):
        class Crashing:
            spec = {"provider": "x", "model": "x"}

            def complete(self, system, messages, max_tokens=None):
                if "SAAS-1001" in messages[0]["content"]:
                    raise RuntimeError("boom")
                return {"text": json.dumps({"action": "verdict", "verdict": "suspicious", "reason": "r"})}

        tmp = tempfile.mkdtemp()
        alerts, _ = load_alerts(f"{SAMPLE}/alerts.jsonl")
        cases, _ = replay(alerts, self.adapter, Crashing(), PROMPT, f"{SAMPLE}/contract.md", Verifier(), tmp, workers=2)
        crashed = next(c for c in cases if c["alert_id"] == "SAAS-1001")
        self.assertEqual((crashed["error_kind"], crashed["outcome"]), ("harness_error", "escalated"))
        self.assertTrue(os.path.exists(os.path.join(tmp, "run_meta.json")))
        self.assertEqual(score(cases, load_truth(f"{SAMPLE}/truth.jsonl"))["harness_errors"], 1)
        shutil.rmtree(tmp)

    def test_split_is_stable_and_disjoint(self):
        alerts = [{"alert_id": f"A-{i}"} for i in range(200)]
        dev, holdout = select_split(alerts, "dev", 0.3), select_split(alerts, "holdout", 0.3)
        self.assertEqual(len(dev) + len(holdout), 200)
        self.assertFalse({a["alert_id"] for a in dev} & {a["alert_id"] for a in holdout})
        self.assertEqual(holdout, select_split(alerts, "holdout", 0.3))
        self.assertTrue(40 <= len(holdout) <= 80)

    def test_prompt_is_part_a_without_the_loosening_sentence(self):
        text = read(PROMPT)
        self.assertNotIn("A verified authorization covers", text)
        self.assertIn("## 4. Red lines", text)
        self.assertIn("Never close because you found nothing bad", text)


class Library(unittest.TestCase):
    def test_replay_function_runs_without_the_cli(self):
        tmp = tempfile.mkdtemp()
        alerts, _ = load_alerts(f"{SAMPLE}/alerts.jsonl")
        client = make_client(resolve_spec("mock"))
        cases, meta = replay(alerts[:2], JsonlReplayAdapter(path=f"{SAMPLE}/events.jsonl"), client, PROMPT,
                             f"{SAMPLE}/contract.md", Verifier(), tmp, workers=1)
        self.assertEqual(len(cases), 2)
        self.assertEqual(meta["alerts"], 2)
        shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
