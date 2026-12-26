import contextlib
import io
import json
import os
import shlex
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from harness.__main__ import alerts_in, main
from harness.adapter import JsonlReplayAdapter, MockSIEMAdapter
from harness.clock import iso, parse_time, window_end
from harness.models import BackendError, Runaway
from harness.runner import as_of_for, read_jsonl
from harness.scorer import load_run
from harness.staged import StagedConfig, build_bench, triage_alert
from harness.verify import Verifier

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "examples", "sample_historical")
CONTRACT = os.path.join(SAMPLE, "contract.md")
EVENTS = os.path.join(SAMPLE, "events.jsonl")
ALERTS = read_jsonl(os.path.join(SAMPLE, "alerts.jsonl"))
SHARE = ALERTS[0]
KEYS = ["alert_id", "action", "verdict", "confidence", "reason", "red_lines", "hypotheses", "deciding_question", "audit_eligible", "queries_run",
        "tool_errors", "seconds", "tokens_in", "tokens_out", "error"]
CLAIMS = {"hypotheses": {"malicious": "m", "non_malicious": "n"}, "deciding_question": "q"}
SEARCH = [{"action": "query", **CLAIMS, "queries": [{"query": 'event.id="E-1001"', "start": "-1h", "end": "now"}]}, {"action": "hand_off", **CLAIMS}]
CLOSE = {"verdict": "non_malicious", "confidence": 0.8, "reason": "owner"}
ATTACK = {"verdict": "malicious", "confidence": 0.9, "reason": "look-alike domain", "red_lines": ["external share"]}


class Scripted:
    def __init__(self, replies):
        self.replies = list(replies)
        self.spec = {"provider": "scripted", "model": "s", "name": "s"}

    def complete(self, system, messages, max_tokens=None):
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return {"text": reply if isinstance(reply, str) else json.dumps(reply), "tokens_in": 10, "tokens_out": 5, "seconds": 0.5}


def triage(investigator, judge, alert=SHARE, adapter=None, verifier=None, window="90m"):
    prompts = [os.path.join(ROOT, "prompts", name) for name in ("evidence-investigator.md", "dossier-judge.md")]
    bench = build_bench(adapter or JsonlReplayAdapter(path=EVENTS), Scripted(investigator), Scripted(judge), *prompts, CONTRACT, verifier or Verifier(),
                        StagedConfig(window=window))
    return triage_alert(alert, bench)


def run_cli(*argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(sys, "stdin", io.StringIO(stdin)):
        code = main(list(argv))
    return code, [json.loads(line) for line in out.getvalue().splitlines()], err.getvalue()


BASE = ("--adapter", f"jsonl:{EVENTS}", "--contract", CONTRACT, "--window", "90m")


class Clock(unittest.TestCase):
    def test_now_is_the_current_time_but_never_before_the_alert(self):
        alert_time = parse_time("2026-11-05T09:00:00Z")
        later = alert_time + timedelta(minutes=7)
        self.assertEqual(window_end(alert_time, "now", later), later)
        self.assertEqual(window_end(alert_time, " NOW ", alert_time - timedelta(hours=1)), alert_time)
        self.assertEqual(window_end(alert_time, "90m", later), alert_time + timedelta(minutes=90))

    def test_as_of_for_now(self):
        before = datetime.now(timezone.utc)
        _, as_of = as_of_for({"time": "2026-11-05T09:00:00Z"}, "now")
        self.assertTrue(before <= as_of <= datetime.now(timezone.utc))
        future = before + timedelta(days=2)
        self.assertEqual(as_of_for({"time": iso(future)}, "now"), (future, future))
        pinned = {"time": "2026-11-05T09:00:00Z", "as_of": "2026-11-05T09:30:00Z"}
        self.assertEqual(as_of_for(pinned, "now")[1], parse_time(pinned["as_of"]))


class Decisions(unittest.TestCase):
    def test_close(self):
        decision, case = triage(SEARCH, [CLOSE])
        self.assertEqual(list(decision), KEYS)
        self.assertEqual((decision["action"], decision["verdict"], decision["audit_eligible"]), ("auto_close", "non_malicious", True))
        self.assertEqual((decision["queries_run"], decision["tokens_in"], decision["tokens_out"], decision["seconds"]), (1, 30, 15, 1.5))
        self.assertEqual((decision["hypotheses"], decision["deciding_question"]), (CLAIMS["hypotheses"], "q"))
        self.assertEqual(case["outcome"], "closed")

    def test_attack(self):
        decision, _ = triage(SEARCH, [ATTACK])
        self.assertEqual((decision["action"], decision["verdict"], decision["audit_eligible"]), ("escalate_tp", "malicious", False))
        self.assertEqual((decision["red_lines"], decision["reason"]), (["external share"], "look-alike domain"))

    def test_undecided(self):
        decision, _ = triage(SEARCH, [{"verdict": "idk", "confidence": 0.4, "reason": "conflict"}])
        self.assertEqual((decision["action"], decision["verdict"], decision["error"]), ("escalate_human", "idk", None))

    def test_policy_refuses_a_close(self):
        from harness.policy import normalize
        verifier = Verifier("policy", policy=normalize({"require_human_for_severity": ["high"]}))
        decision, _ = triage(SEARCH, [CLOSE], verifier=verifier)
        self.assertEqual((decision["action"], decision["verdict"], decision["audit_eligible"]), ("escalate_human", "non_malicious", False))
        self.assertIn("close refused by policy: severity high requires a human", decision["reason"])

    def test_every_failure_goes_to_a_human(self):
        class Down(MockSIEMAdapter):
            def query(self, expr, start, end, limit):
                raise RuntimeError("siem down")
        cases = {
            "backend": ([BackendError("down")], [], {}),
            "judge backend": (SEARCH, [BackendError("down")], {}),
            "runaway": (SEARCH, [Runaway("cut"), Runaway("cut")], {}),
            "unparseable": (SEARCH, ["prose", "more prose"], {}),
            "conflicting verdicts": (SEARCH, [json.dumps(CLOSE) + json.dumps(ATTACK)] * 2, {}),
            "crash": ([ZeroDivisionError("bug")], [], {}),
            "bad as_of": ([], [], {"alert": {**SHARE, "as_of": "garbage"}}),
            "bad time": ([], [], {"alert": {**SHARE, "time": "yesterday"}}),
            "missing fields": ([], [], {"alert": {"alert_id": "A"}}),
            "not an object": ([], [], {"alert": None}),
        }
        for name, (investigator, judge, extra) in cases.items():
            with self.subTest(name):
                decision, _ = triage(investigator, judge, **extra)
                self.assertEqual(list(decision), KEYS)
                self.assertEqual((decision["action"], decision["audit_eligible"]), ("escalate_human", False))
                self.assertTrue(decision["error"])
        decision, _ = triage([SEARCH[0], SEARCH[1], SEARCH[1]], [CLOSE], adapter=Down())
        self.assertEqual((decision["action"], decision["tool_errors"]), ("escalate_human", 1))
        self.assertIn("close refused by integrity", decision["reason"])

    def test_an_investigator_cut_short_after_evidence_never_closes(self):
        need = {"verdict": "not_enough_evidence", "confidence": 0.3, "reason": "r", "missing_evidence": ["the ticket"]}
        extra = {"action": "query", "query": '"SAAS"', "start": "-1h", "end": "now"}
        for name, investigator, judge in (("backend", [SEARCH[0], BackendError("down")], [CLOSE]),
                                          ("runaway", [SEARCH[0], Runaway("cut"), Runaway("cut")], [CLOSE]),
                                          ("follow-up", SEARCH + [extra, BackendError("down")], [need, CLOSE]),
                                          ("attack", [SEARCH[0], BackendError("down")], [ATTACK])):
            with self.subTest(name):
                decision, case = triage(investigator, judge)
                self.assertEqual((decision["action"], decision["audit_eligible"]), ("escalate_human", False))
                self.assertRegex(decision["error"], "investigator model failed.*(down|cut)")
                self.assertEqual((case["outcome"], case["staged"]["action"]["action"]), ("escalated", "escalate_analyst"))

    def test_the_live_clock_bounds_every_query(self):
        now = datetime.now(timezone.utc)
        adapter = MockSIEMAdapter(default=[{"@timestamp": iso(now + timedelta(hours=1)), "event.id": "LATER"}])
        _, case = triage(SEARCH, [{"verdict": "idk", "confidence": 0, "reason": "r"}], alert={**SHARE, "time": iso(now - timedelta(minutes=5))}, adapter=adapter, window="now")
        self.assertLess(adapter.calls[0]["end"] - now, timedelta(minutes=1))
        self.assertEqual((case["queries"][0]["rows"], case["queries"][0]["future_rows_dropped"]), ([], 1))


class Input(unittest.TestCase):
    def test_shapes(self):
        two = [{"alert_id": 1}, {"alert_id": 2}]
        self.assertEqual(alerts_in(json.dumps(two[0], indent=2)), two[:1])
        self.assertEqual(alerts_in(json.dumps(two)), two)
        self.assertEqual(alerts_in("\n".join(json.dumps(a) for a in two) + "\n"), two)
        self.assertEqual(alerts_in(json.dumps(two[0]) + "\n{broken"), [two[0], None])
        self.assertEqual(alerts_in("{\n broken\n}"), [None])


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def path(self, *parts):
        return os.path.join(self.tmp, *parts)

    def hook(self, source):
        path = self.path("hook.py")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(source)
        return f"{shlex.quote(sys.executable)} {shlex.quote(path)}"

    def test_stdin_file_and_jsonl_print_one_decision_per_alert(self):
        path = self.path("alert.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(SHARE, handle, indent=1)
        code, decisions, err = run_cli("triage", "--alert", path, *BASE)
        self.assertEqual((code, len(decisions), decisions[0]["alert_id"]), (0, 1, "SAAS-1001"), err)
        self.assertIn("mock model is a test stand-in", err)
        code, decisions, _ = run_cli("triage", "--alert", "-", *BASE, stdin=json.dumps(SHARE))
        self.assertEqual((code, [d["action"] for d in decisions]), (0, ["auto_close"]))
        code, decisions, _ = run_cli("triage", "--alerts", f"{SAMPLE}/alerts.jsonl", *BASE)
        self.assertEqual((code, {d["alert_id"] for d in decisions}), (0, {a["alert_id"] for a in ALERTS}))

    def test_bad_lines_escalate_beside_good_ones(self):
        text = json.dumps(SHARE) + '\nnot json\n{"alert_id": "X"}\n'
        code, decisions, _ = run_cli("triage", "--alert", "-", *BASE, stdin=text)
        self.assertEqual(code, 0)
        self.assertEqual({d["alert_id"]: d["action"] for d in decisions}, {"SAAS-1001": "auto_close", None: "escalate_human", "X": "escalate_human"})

    def test_an_unreachable_model_escalates_with_exit_0(self):
        code, decisions, _ = run_cli("triage", "--alert", "-", *BASE, "--model", "cli:no-such-command-xyz", stdin=json.dumps(SHARE))
        self.assertEqual((code, decisions[0]["action"]), (0, "escalate_human"))
        self.assertIn("command not found", decisions[0]["error"])

    def test_a_separate_judge_model_decides(self):
        code, decisions, _ = run_cli("triage", "--alert", "-", *BASE, "--judge-model", "mock-cautious", stdin=json.dumps(SHARE))
        self.assertEqual((code, decisions[0]["action"]), (0, "escalate_tp"))

    def test_policy_flag_selects_policy_mode(self):
        code, decisions, _ = run_cli("triage", "--alert", "-", *BASE, "--policy", f"{SAMPLE}/policy.yaml", "--trace-dir", self.path("t"),
                                     stdin=json.dumps({**SHARE, "severity": "critical"}))
        self.assertEqual((code, decisions[0]["action"]), (0, "escalate_human"))
        self.assertEqual(load_run(self.path("t"))[1]["verification"]["mode"], "policy")

    def test_disposition_fields_never_reach_the_model(self):
        _, _, err = run_cli("triage", "--alert", "-", *BASE, "--trace-dir", self.path("t"), stdin=json.dumps({**SHARE, "verdict": "benign"}))
        self.assertIn("dropped disposition field(s) before triage: verdict", err)
        self.assertNotIn("verdict", load_run(self.path("t"))[0][0]["alert"])

    def test_the_trace_directory_accumulates_and_can_be_audited(self):
        for alert in ALERTS[:2]:
            self.assertEqual(run_cli("triage", "--alert", "-", *BASE, "--trace-dir", self.path("t"), stdin=json.dumps(alert))[0], 0)
        cases, meta = load_run(self.path("t"))
        self.assertEqual([c["alert_id"] for c in cases], ["SAAS-1001", "SAAS-1002"])
        self.assertEqual((meta["live"], meta["engine"], meta["adapter_spec"]), (True, "staged", f"jsonl:{EVENTS}"))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["audit", self.path("t"), "--sample-rate", "1.0"]), 0)
        self.assertEqual(len(read_jsonl(self.path("t", "audit", "audit_cases.jsonl"))), 2)

    def test_the_audit_queue_holds_only_closes_and_can_be_audited(self):
        queue = self.path("queue", "cases.jsonl")
        run_cli("triage", "--alert", "-", *BASE, "--audit-queue", queue, stdin=json.dumps(SHARE))
        run_cli("triage", "--alert", "-", *BASE, "--audit-queue", queue, "--judge-model", "mock-cautious", stdin=json.dumps(ALERTS[1]))
        records = read_jsonl(queue)
        self.assertEqual([r["alert_id"] for r in records], ["SAAS-1001"])
        self.assertEqual(parse_time(records[0]["audit_due"]) - parse_time(records[0]["as_of"]), timedelta(hours=6))
        self.assertTrue(records[0]["decision"]["audit_eligible"])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["audit", self.path("queue"), "--adapter", f"jsonl:{EVENTS}", "--contract", CONTRACT, "--model", "mock", "--sample-rate", "1.0"]), 0)

    def test_a_replay_run_is_not_overwritten_by_a_live_trace(self):
        os.makedirs(self.path("run"))
        with open(self.path("run", "run_meta.json"), "w", encoding="utf-8") as handle:
            json.dump({"engine": "staged"}, handle)
        code, decisions, err = run_cli("triage", "--alert", "-", *BASE, "--trace-dir", self.path("run"), stdin=json.dumps(SHARE))
        self.assertEqual((code, decisions), (2, []))
        self.assertIn("holds a replay run", err)

    def test_on_decision_gets_the_decision_and_cannot_change_it(self):
        saved = self.path("seen.json")
        command = self.hook(f"import sys\nopen({saved!r}, 'w').write(sys.stdin.read())\nprint('ticket T-1')\nsys.exit(4)")
        code, decisions, err = run_cli("triage", "--alert", "-", *BASE, "--on-decision", command, stdin=json.dumps(SHARE))
        self.assertEqual((code, len(decisions)), (0, 1))
        with open(saved, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), decisions[0])
        self.assertIn("ticket T-1", err)
        self.assertIn("--on-decision failed: RuntimeError: exited with status 4", err)

    def test_usage_errors_exit_2_and_print_no_decision(self):
        good = json.dumps(SHARE)
        for extra, stdin in ((("--window", "soon"), good), (("--model", "nonsense"), good), (("--workers", "0"), good), (("--followup-turns", "0"), good),
                             (("--contract", self.path("none.md")), good), ((), ""), ((), "[]")):
            with self.subTest(extra=extra, stdin=stdin[:5]):
                code, decisions, err = run_cli("triage", "--alert", "-", *BASE, *extra, stdin=stdin)
                self.assertEqual((code, decisions), (2, []))
                self.assertIn("error:", err)

    def test_base_url_is_not_applied_to_a_judge_from_another_provider(self):
        from harness.__main__ import build_parser, staged_parts
        from harness.models import resolve_spec
        def judge_spec(judge):
            args = build_parser().parse_args(["triage", "--alert", "-", "--adapter", "mock", "--base-url", "http://box", "--judge-model", judge])
            return staged_parts(args, resolve_spec("openai:local", None, {"base_url": "http://box"}))[1].spec
        self.assertNotIn("base_url", judge_spec("gemini:g"))
        self.assertEqual(judge_spec("openai:other")["base_url"], "http://box")


class JudgePrompt(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "prompts", "dossier-judge.md"), encoding="utf-8") as handle:
            self.text = handle.read()

    def test_ownership_does_not_authorize_consents_persistence_or_egress(self):
        owner = next(line for line in self.text.splitlines() if line.startswith("  - Owner:"))
        red_line = next(line for line in self.text.splitlines() if line.startswith("- Persistence, privilege escalation"))
        for part in ("ordinary internal work", "authorization record", "adapter contract lists as approved or verified"):
            self.assertIn(part, owner)
        for part in ("It does not cover consenting", "MFA method", "weakening policy or logging", "outside the organization"):
            self.assertIn(part, owner)
        self.assertIn("never authorizes an action this red line names", red_line)
        self.assertIn("application consents", red_line)

    def test_names_no_vendor_and_no_field(self):
        self.assertNotRegex(self.text, r"(?i)\b(crowdstrike|falcon|splunk|sentinel|elastic|okta|entra|microsoft|google|aws|azure|oauth2?)\b")
        self.assertNotRegex(self.text, r"\b(user|event|source|device|session|host|target|ticket|destination|file)\.[a-z_]+\b")


if __name__ == "__main__":
    unittest.main()
