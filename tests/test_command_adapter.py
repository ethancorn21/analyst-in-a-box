import json
import os
import shlex
import shutil
import sys
import tempfile
import time
import unittest
from datetime import timedelta
from unittest import mock

from harness.adapter import AdapterError, CommandSIEMAdapter, load_adapter, parse_command_output
from harness.clock import parse_time

ALERT = parse_time("2026-11-05T09:12:00Z")
AS_OF = ALERT + timedelta(minutes=90)
EARLY = {"@timestamp": "2026-11-05T09:00:00Z", "event.id": "E1"}
LATE = {"@timestamp": "2026-11-05T12:00:00Z", "event.id": "E2"}
ECHO = """
import json, os, sys
request = json.load(sys.stdin)
names = ("SIEM_QUERY", "SIEM_START", "SIEM_END", "SIEM_LIMIT")
print(json.dumps([{"@timestamp": "2026-11-05T09:00:00Z", "stdin": json.dumps(request), "env": json.dumps([os.environ[n] for n in names])}]))
"""


class CommandCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def script(self, source):
        path = os.path.join(self.tmp, f"script{len(os.listdir(self.tmp))}.py")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(source)
        return f"{shlex.quote(sys.executable)} {shlex.quote(path)}"

    def printing(self, text):
        return self.script(f"import sys\nsys.stdout.reconfigure(encoding='utf-8')\nprint({text!r})")

    def ask(self, command, expr="user=a", end=AS_OF, **options):
        return load_adapter(f"cmd:{command}", options).guarded_query(expr, ALERT - timedelta(hours=1), end, AS_OF)


class Request(CommandCase):
    def test_query_window_and_limit_arrive_on_stdin_and_in_the_environment(self):
        hostile = "user=\"a\" | where x='$(touch pwned)' `id`; echo hi\nnext"
        row = self.ask(self.script(ECHO), hostile, AS_OF + timedelta(hours=9), max_rows=10)["rows"][0]
        expected = {"expr": hostile, "start": "2026-11-05T08:12:00Z", "end": "2026-11-05T10:42:00Z", "limit": 11}
        self.assertEqual(json.loads(row["stdin"]), expected)
        self.assertEqual(json.loads(row["env"]), [hostile, expected["start"], expected["end"], "11"])

    def test_the_query_is_never_part_of_the_command_line(self):
        with mock.patch("harness.adapter.subprocess.run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="[]", stderr="")
            self.ask("./query.sh --flag", "user=$(id)")
        self.assertEqual(run.call_args.args, ("./query.sh --flag",))
        self.assertTrue(run.call_args.kwargs["shell"])

    def test_a_command_may_hold_colons_and_pipes(self):
        self.assertEqual(load_adapter("cmd:curl http://box:1/x | jq .").command, "curl http://box:1/x | jq .")
        self.assertEqual(len(self.ask(f"{self.printing(json.dumps([EARLY]))} | cat")["rows"]), 1)

    def test_a_command_that_ignores_stdin_works(self):
        self.assertEqual(self.ask(self.printing("[]"), "x" * 100000)["rows"], [])


class Output(CommandCase):
    def test_list_object_and_json_lines(self):
        lines = "\n\n".join(json.dumps(row) for row in (EARLY, EARLY))
        for text, count in ((json.dumps([EARLY, EARLY]), 2), (json.dumps({"rows": [EARLY]}, indent=1), 1), (lines, 2), (json.dumps(EARLY), 1),
                            ("[]", 0), ("", 0), ("\ufeff[]", 0)):
            with self.subTest(text=text[:30]):
                self.assertEqual(len(self.ask(self.printing(text))["rows"]), count)

    def test_object_metadata_reaches_the_result(self):
        result = self.ask(self.printing(json.dumps({"rows": [EARLY], "truncated": True, "total_hint": 900, "aggregated": True})))
        self.assertEqual((result["truncated"], result["total_hint"], result["aggregated"]), (True, 900, True))

    def test_raw_unicode_line_separators_inside_a_value_do_not_split_a_row(self):
        text = "\n".join(json.dumps({"n": i, "note": "a\u2028b\u0085c"}, ensure_ascii=False) for i in range(2))
        self.assertEqual([row["n"] for row in parse_command_output(text)["rows"]], [0, 1])

    def test_unreadable_output_is_an_error(self):
        for text in ("<html>login</html>", json.dumps(EARLY) + "\nTraceback", '{"a": 1}\n[1]', json.dumps({"rows": "none"}), "7"):
            with self.subTest(text=text), self.assertRaises(AdapterError):
                self.ask(self.printing(text))

    def test_silence_with_a_complaint_on_stderr_is_an_error_not_zero_rows(self):
        with self.assertRaisesRegex(AdapterError, "could not resolve host"):
            self.ask(self.script("import sys; sys.stderr.write('could not resolve host')"))


class Failures(CommandCase):
    def test_exit_status_carries_stderr(self):
        with self.assertRaisesRegex(AdapterError, "status 3: bad token near"):
            self.ask(self.script("import sys; print('[]'); sys.stderr.write('bad token near x'); sys.exit(3)"))

    def test_missing_command(self):
        with self.assertRaisesRegex(AdapterError, "status 127"):
            self.ask("no-such-command-xyz")

    def test_timeout_is_prompt_even_with_a_pipeline(self):
        started = time.time()
        with self.assertRaisesRegex(AdapterError, "timed out after 0.3 s"):
            self.ask("sleep 5 | cat", timeout=0.3)
        self.assertLess(time.time() - started, 3)

    def test_an_unpassable_query_is_an_adapter_error(self):
        with self.assertRaises(AdapterError):
            self.ask(self.printing("[]"), "user=\x00")

    def test_bad_options(self):
        for spec, options in (("cmd:", {}), ("cmd:  ", {}), ("cmd:x", {"timeout": "soon"}), ("cmd:x", {"timeout": 0}), ("cmd:x", {"timeout": "nan"})):
            with self.subTest(spec=spec, options=options), self.assertRaises(AdapterError):
                load_adapter(spec, options)


class Guard(CommandCase):
    def test_writes_never_reach_the_command(self):
        marker = os.path.join(self.tmp, "ran")
        with self.assertRaisesRegex(AdapterError, "refused"):
            self.ask(f"touch {shlex.quote(marker)}", "* | delete")
        self.assertFalse(os.path.exists(marker))

    def test_clamp_future_rows_untimed_rows_and_cap(self):
        rows = [EARLY, LATE, {"event.id": "no-time"}] + [EARLY] * 4
        result = self.ask(self.printing(json.dumps(rows)), end=AS_OF + timedelta(days=1), max_rows=3)
        self.assertEqual((result["clamped"], result["future_rows_dropped"], result["untimed_rows"]), (True, 1, 1))
        self.assertEqual((len(result["rows"]), result["truncated"]), (3, True))
        self.assertNotIn(LATE, result["rows"])


class Options(CommandCase):
    def test_defaults_and_overrides(self):
        plain = load_adapter("cmd:x")
        self.assertIsInstance(plain, CommandSIEMAdapter)
        self.assertEqual((plain.timeout, plain.max_rows, plain.dialect, plain.discover_schema()), (120, 50, "", None))
        chosen = load_adapter("cmd:x", {"timeout": 5, "max_rows": 7, "dialect": "Splunk SPL"})
        self.assertEqual((chosen.timeout, chosen.max_rows, chosen.dialect), (5, 7, "Splunk SPL"))

    def test_schema_cmd(self):
        schema = {"fields": ["user.name"], "modules": {"idp": ["signin"]}}
        self.assertEqual(load_adapter("cmd:x", {"schema_cmd": self.printing(json.dumps(schema))}).discover_schema(), schema)
        for source in ("print('not json')", "print(3)", "import sys; sys.exit(1)"):
            with self.subTest(source=source), self.assertRaises(AdapterError):
                load_adapter("cmd:x", {"schema_cmd": self.script(source)}).discover_schema()


if __name__ == "__main__":
    unittest.main()
