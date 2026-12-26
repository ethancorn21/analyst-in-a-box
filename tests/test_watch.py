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

from harness import audit, watch
from harness.__main__ import main
from harness.clock import iso, parse_time
from harness.runner import read_jsonl
from harness.scorer import load_run

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "examples", "sample_historical")
CONTRACT = os.path.join(SAMPLE, "contract.md")
EVENTS = os.path.join(SAMPLE, "events.jsonl")
ALERTS = read_jsonl(os.path.join(SAMPLE, "alerts.jsonl"))
IDS = [alert["alert_id"] for alert in ALERTS]
ATTACKS = ["EDR-3001", "IDP-2001", "SAAS-1001"]


def lines(records):
    return "".join(json.dumps(record) + "\n" for record in records)


class WatchCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.alerts = self.path("alerts.jsonl")

    def path(self, *parts):
        return os.path.join(self.tmp, *parts)

    def state(self, name):
        path = self.path("state", name)
        return read_jsonl(path) if os.path.exists(path) else []

    def read(self, *parts):
        with open(self.path(*parts), encoding="utf-8") as handle:
            return handle.read()

    def write(self, name, text):
        with open(self.path(name), "w", encoding="utf-8") as handle:
            handle.write(text)
        return self.path(name)

    def script(self, name, source):
        return f"{shlex.quote(sys.executable)} {shlex.quote(self.write(name, source))}"

    def watch(self, *extra, source=None, adapter=f"jsonl:{EVENTS}"):
        source = source or ("--alerts", self.alerts)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["watch", *source, "--adapter", adapter, "--contract", CONTRACT, "--window", "90m", "--interval", "0s",
                         "--state-dir", self.path("state"), *extra])
        return code, [json.loads(line) for line in out.getvalue().splitlines()], err.getvalue()


class Source(unittest.TestCase):
    def test_every_accepted_shape(self):
        two = [{"alert_id": 1}, {"alert_id": 2}]
        for text in (json.dumps(two), json.dumps({"alerts": two}, indent=1), lines(two), "\ufeff" + lines(two)):
            with self.subTest(text[:12]):
                self.assertEqual(watch.parse_alerts(text), two)
        self.assertEqual(watch.parse_alerts(json.dumps(two[0], indent=1)), two[:1])
        for text in ("", " \n", "[]", '{"alerts": []}'):
            with self.subTest(text):
                self.assertEqual(watch.parse_alerts(text), [])

    def test_an_error_page_is_a_failed_poll_and_not_an_alert(self):
        for text in ('{"error": "unauthorized"}', "<html>502</html>", "null", '{"alerts": null}'):
            with self.subTest(text), self.assertRaises(watch.WatchError):
                watch.parse_alerts(text)

    def test_a_line_still_being_written_waits_for_the_next_tick(self):
        whole = lines(ALERTS[:1])
        self.assertEqual(watch.parse_alerts(watch.without_unfinished_line(whole + '{"alert_id": "B')), ALERTS[:1])
        self.assertEqual(watch.parse_alerts(watch.without_unfinished_line(whole + json.dumps(ALERTS[1]))), ALERTS[:2])

    def test_sampling_is_stable_and_close_to_the_rate(self):
        ids = [f"A-{number}" for number in range(4000)]
        picked = {i for i in ids if audit.sampled(7, i, 0.2)}
        self.assertAlmostEqual(len(picked) / len(ids), 0.2, delta=0.03)
        self.assertTrue(picked <= {i for i in ids if audit.sampled(7, i, 0.5)})
        self.assertTrue(all(audit.sampled(7, i, 1.0) for i in ids))
        self.assertFalse(any(audit.sampled(7, i, 0.0) for i in ids))


class Ticks(WatchCase):
    def test_a_second_run_skips_alerts_already_triaged(self):
        self.write("alerts.jsonl", lines(ALERTS[:2]))
        code, decisions, err = self.watch("--once")
        self.assertEqual((code, sorted(d["alert_id"] for d in decisions)), (0, sorted(IDS[:2])), err)
        self.assertIn("mock model is a test stand-in", err)
        self.write("alerts.jsonl", lines(ALERTS[:3] + ALERTS[2:3]))
        code, decisions, _ = self.watch("--once")
        self.assertEqual((code, [d["alert_id"] for d in decisions]), (0, IDS[2:3]))
        self.assertEqual(self.watch("--once")[:2], (0, []))
        self.assertEqual(sorted(d["alert_id"] for d in self.state("decisions.jsonl")), sorted(IDS[:3]))
        cases, meta = load_run(self.path("state"))
        self.assertEqual((sorted(c["alert_id"] for c in cases), meta["live"], meta["engine"]), (sorted(IDS[:3]), True, "staged"))

    def test_poll_cmd_gets_the_latest_alert_time_even_after_a_restart(self):
        log = self.path("since.log")
        command = self.script("poll.py", f"import json, os\nopen({log!r}, 'a').write(os.environ.get('WATCH_SINCE', 'none') + '\\n')\n"
                                         f"print(json.dumps({{'alerts': {ALERTS[:3]!r}}}))\n")
        with mock.patch.dict(os.environ):
            os.environ.pop("WATCH_SINCE", None)
            for expected in (3, 0):
                code, decisions, err = self.watch("--once", source=("--poll-cmd", command))
                self.assertEqual((code, len(decisions)), (0, expected), err)
        latest = max(parse_time(alert["time"]) for alert in ALERTS[:3])
        self.assertEqual(self.read("since.log").splitlines(), ["none", iso(latest)])

    def test_a_future_or_unreadable_time_does_not_move_the_cursor(self):
        state = watch.State(self.path("state"))
        now = datetime.now(timezone.utc)
        state.advance([{"time": iso(now + timedelta(days=9))}, {"time": "soon"}, {}, None], now)
        self.assertIsNone(state.since)
        state.advance([ALERTS[0]], now)
        state.advance([{"time": "2020-01-01T00:00:00Z"}], now)
        self.assertEqual(parse_time(watch.State(self.path("state")).load().since), parse_time(ALERTS[0]["time"]))

    def test_the_hook_runs_once_per_new_alert_with_its_decision(self):
        self.write("alerts.jsonl", lines(ALERTS[:2]))
        log = self.path("hook.jsonl")
        hook = self.script("hook.py", f"import sys\nopen({log!r}, 'a').write(sys.stdin.read())\n")
        _, decisions, _ = self.watch("--max-ticks", "2", "--workers", "1", "--on-decision", hook)
        self.assertEqual(len(decisions), 2)
        self.assertEqual(read_jsonl(log), decisions)
        self.watch("--once", "--on-decision", hook)
        self.assertEqual(len(read_jsonl(log)), 2)

    def test_a_failing_hook_does_not_stop_the_loop(self):
        self.write("alerts.jsonl", lines(ALERTS[:2]))
        code, decisions, err = self.watch("--once", "--on-decision", self.script("hook.py", "raise SystemExit(4)"))
        self.assertEqual((code, len(decisions), err.count("--on-decision failed")), (0, 2, 2))

    def test_unreadable_alerts_reach_a_person_once(self):
        self.write("alerts.jsonl", lines(ALERTS[:1]) + 'not json\n{"title": "no id"}\n')
        code, decisions, _ = self.watch("--max-ticks", "3")
        self.assertEqual((code, sorted(d["action"] for d in decisions)), (0, ["auto_close", "escalate_human", "escalate_human"]))

    def test_poll_errors_do_not_stop_the_loop(self):
        flag = self.path("flag")
        flaky = self.script("poll.py", f"import json, os, sys\nif not os.path.exists({flag!r}):\n    open({flag!r}, 'w').close()\n"
                                       f"    sys.exit('siem down')\nprint(json.dumps({ALERTS[:1]!r}))\n")
        code, decisions, err = self.watch("--max-ticks", "2", source=("--poll-cmd", flaky))
        self.assertEqual((code, [d["alert_id"] for d in decisions]), (0, IDS[:1]))
        self.assertRegex(err, "poll failed: .*status 1: siem down")
        code, decisions, err = self.watch("--max-ticks", "2", source=("--poll-cmd", "exit 3"))
        self.assertEqual((code, decisions, err.count("exited with status 3")), (0, [], 2))

    def test_once_exits_1_when_the_poll_fails_and_0_when_it_is_empty(self):
        self.assertEqual(self.watch("--once", source=("--poll-cmd", "exit 3"))[:2], (1, []))
        self.assertEqual(self.watch("--once", source=("--alerts", self.path("missing.jsonl")))[:2], (1, []))
        self.assertEqual(self.watch("--once", source=("--poll-cmd", "true"))[:2], (0, []))

    def test_a_hung_poll_command_times_out(self):
        with self.assertRaises(watch.subprocess.TimeoutExpired):
            watch.command_source("sleep 5", print, timeout=0.2)(None)

    def test_the_loop_waits_between_ticks_but_not_after_the_last(self):
        self.write("alerts.jsonl", "")
        with mock.patch.object(watch, "sleep") as sleep:
            self.assertEqual(self.watch("--max-ticks", "3", "--interval", "30s")[0], 0)
        self.assertEqual(sleep.call_count, 2)
        self.assertTrue(all(25 < call.args[0] <= 30 for call in sleep.call_args_list))

    def test_ctrl_c_stops_cleanly_and_releases_the_state(self):
        self.write("alerts.jsonl", lines(ALERTS[:1]))
        with mock.patch.object(watch, "sleep", side_effect=KeyboardInterrupt):
            code, decisions, err = self.watch()
        self.assertEqual((code, len(decisions)), (130, 1))
        self.assertIn("resume", err)
        self.assertEqual(self.watch("--once")[:2], (0, []))


class Restart(WatchCase):
    def test_an_alert_that_was_not_marked_seen_is_triaged_again(self):
        self.write("alerts.jsonl", lines(ALERTS[:1]))
        with mock.patch.object(watch.State, "mark_seen", side_effect=KeyboardInterrupt):
            self.assertEqual(self.watch("--once")[0], 130)
        self.assertFalse(os.path.exists(self.path("state", watch.CURSOR)))
        self.assertEqual([d["alert_id"] for d in self.watch("--once")[1]], IDS[:1])

    def test_a_half_written_last_line_is_dropped_and_a_whole_one_kept(self):
        half, whole = self.write("half", '{"a": 1}\n{"a": '), self.write("whole", '{"a": 1}\n{"a": 2}')
        for path in (half, whole, self.path("absent")):
            watch.repair_last_line(path)
        self.assertEqual((self.read("half"), self.read("whole")), ('{"a": 1}\n', '{"a": 1}\n{"a": 2}\n'))

    @unittest.skipIf(watch.fcntl is None, "file locks need fcntl")
    def test_two_loops_cannot_share_a_state_directory(self):
        self.write("alerts.jsonl", lines(ALERTS[:1]))
        with watch.State(self.path("state")).locked():
            code, decisions, err = self.watch("--once")
        self.assertEqual((code, decisions), (2, []))
        self.assertIn("in use by another watch process", err)


class DelayedAudit(WatchCase):
    def test_closes_are_queued_then_audited_on_the_next_tick(self):
        self.write("alerts.jsonl", lines(ALERTS))
        self.assertEqual(self.watch("--once", "--audit-rate", "1.0")[0], 0)
        queue = self.state("audit_queue.jsonl")
        self.assertEqual(sorted(entry["alert_id"] for entry in queue), sorted(IDS))
        self.assertTrue(all(parse_time(e["audit_due"]) - parse_time(e["as_of"]) == timedelta(hours=6) for e in queue))
        self.assertEqual(self.state("audit_cases.jsonl"), [])

        code, decisions, err = self.watch("--once", "--audit-rate", "1.0")
        self.assertEqual((code, decisions, self.state("audit_queue.jsonl")), (0, [], []))
        audits = self.state("audit_cases.jsonl")
        self.assertEqual(sorted(a["alert_id"] for a in audits), sorted(IDS))
        self.assertEqual({a["alert_id"]: a["as_of"] for a in audits}, {e["alert_id"]: e["audit_due"] for e in queue})
        self.assertTrue(all(a["error"] is None for a in audits))
        summary = json.loads(self.read("state", "audit_summary.json"))
        self.assertEqual((summary["closed_total"], summary["audited_count"], summary["reopened_ids"]), (6, 6, ATTACKS))
        self.assertEqual((summary["sample_rate"], summary["delay"], summary["audit_model"]), (1.0, "6h", "mock"))
        self.assertIn("[audit] SAAS-1001: reopened", err)
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            self.assertEqual(main(["score", self.path("state"), "--truth", f"{SAMPLE}/truth.jsonl", "--audit", self.path("state"), "--no-write"]), 0)
        self.assertIn("triage + audit: missed 0/3", shown.getvalue())

    def test_the_audit_clock_follows_a_late_triage_clock(self):
        self.write("alerts.jsonl", lines(ALERTS[:1]))
        self.watch("--once", "--audit-rate", "1.0", "--window", "30h")
        self.watch("--once", "--audit-rate", "1.0", "--window", "30h")
        record = self.state("audit_cases.jsonl")[0]
        self.assertIsNone(record["error"])
        self.assertEqual(parse_time(record["as_of"]) - parse_time(record["alert_time"]), timedelta(hours=36))

    def test_an_audit_waits_until_it_is_due(self):
        self.write("alerts.jsonl", lines(ALERTS[:1]))
        self.watch("--max-ticks", "3", "--audit-rate", "1.0", "--window", "now")
        self.assertEqual((len(self.state("audit_queue.jsonl")), self.state("audit_cases.jsonl")), (1, []))

    def test_only_closes_are_queued_and_only_at_the_sample_rate(self):
        self.write("alerts.jsonl", lines(ALERTS))
        self.watch("--once", "--audit-rate", "1.0", "--judge-model", "mock-cautious")
        self.assertEqual(self.state("audit_queue.jsonl"), [])
        shutil.rmtree(self.path("state"))
        self.watch("--once", "--audit-rate", "0.5")
        self.assertEqual({e["alert_id"] for e in self.state("audit_queue.jsonl")}, {i for i in IDS if audit.sampled(audit.DEFAULT_SEED, i, 0.5)})

    def test_due_audits_run_when_the_poll_fails(self):
        self.write("alerts.jsonl", lines(ALERTS[:1]))
        self.watch("--once", "--audit-rate", "1.0")
        self.assertEqual(self.watch("--once", source=("--poll-cmd", "exit 3"))[0], 1)
        self.assertEqual((len(self.state("audit_cases.jsonl")), self.state("audit_queue.jsonl")), (1, []))

    def test_an_interrupted_drain_does_not_audit_twice(self):
        self.write("alerts.jsonl", lines(ALERTS[:2]))
        self.watch("--once", "--audit-rate", "1.0")
        with mock.patch.object(watch.State, "drop_audits", side_effect=OSError("disk full")):
            code, _, err = self.watch("--once")
        self.assertEqual(code, 0)
        self.assertIn("delayed audit failed: OSError: disk full", err)
        self.assertEqual(len(self.state("audit_queue.jsonl")), 2)
        self.watch("--once")
        self.assertEqual((len(self.state("audit_cases.jsonl")), self.state("audit_queue.jsonl")), (2, []))


class Usage(WatchCase):
    def test_bad_settings_exit_2_before_any_triage(self):
        self.write("alerts.jsonl", lines(ALERTS[:1]))
        for extra in (("--interval", "soon"), ("--interval=-5s",), ("--max-ticks", "0"), ("--audit-rate", "1.5"), ("--audit-delay", "0h"),
                      ("--audit-delay", "later"), ("--audit-model", "nonsense"), ("--audit-max-turns", "0"), ("--window", "soon"), ("--workers", "0"),
                      ("--contract", self.path("none.md"))):
            with self.subTest(extra):
                code, decisions, err = self.watch("--max-ticks", "1", *extra)
                self.assertEqual((code, decisions), (2, []))
                self.assertIn("error:", err)

    def test_exclusion_needs_an_adapter_that_supports_it(self):
        self.write("alerts.jsonl", "")
        code, _, err = self.watch("--once", "--audit-exclude-actions", "host_contained", adapter="cmd:true")
        self.assertEqual(code, 2)
        self.assertIn("cannot hide events", err)

    def test_one_alert_source_is_required(self):
        for source in ((), ("--alerts", "a", "--poll-cmd", "b")):
            with self.subTest(source), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                main(["watch", *source, "--adapter", "mock"])

    def test_a_replay_run_is_not_reused_as_state(self):
        self.write("alerts.jsonl", "")
        os.makedirs(self.path("state"))
        self.write("state/run_meta.json", json.dumps({"engine": "staged"}))
        code, _, err = self.watch("--once")
        self.assertEqual(code, 2)
        self.assertIn("holds a replay run", err)

    def test_a_base_url_reaches_the_default_auditor_and_never_another_provider(self):
        from harness.__main__ import build_parser, live_auditor, live_bench
        def url(*extra):
            argv = ["watch", "--alerts", "a", "--adapter", "mock", "--contract", CONTRACT, "--model", "openai:local", "--base-url", "http://box", *extra]
            args = build_parser().parse_args(argv)
            return live_auditor(args, live_bench(args)[0]).client.spec.get("base_url")
        self.assertEqual(url(), "http://box")
        self.assertEqual(url("--audit-model", "openai:other"), "http://box")
        self.assertIsNone(url("--audit-model", "gemini:g"))


if __name__ == "__main__":
    unittest.main()
