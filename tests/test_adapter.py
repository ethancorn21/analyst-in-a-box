import os
import unittest
from datetime import timedelta

from harness.adapter import AdapterError, JsonlReplayAdapter, MockSIEMAdapter, SIEMAdapter, load_adapter
from harness.clock import parse_time, resolve
from harness.query import QueryError, execute

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "examples", "sample_historical")
ALERT = parse_time("2026-11-05T09:12:00Z")
AS_OF = ALERT + timedelta(minutes=90)

EVENTS = [
    {"@timestamp": "2026-11-05T09:00:00Z", "user": {"name": "k.osei"}, "event": {"action": "authentication"}, "device": {"id": "D-1"}},
    {"@timestamp": "2026-11-05T09:30:00Z", "user": {"name": "k.osei"}, "event": {"action": "mfa_method_added"}, "device": {"id": ""}},
    {"@timestamp": "2026-11-05T11:30:00Z", "user": {"name": "responder"}, "event": {"action": "password_reset"}, "target": {"user": {"name": "k.osei"}}},
]


class AsOfClamp(unittest.TestCase):
    def test_end_in_the_future_is_clamped_to_as_of(self):
        adapter = MockSIEMAdapter(default=[])
        result = adapter.guarded_query("x", ALERT - timedelta(hours=1), ALERT + timedelta(days=3), AS_OF)
        self.assertTrue(result["clamped"])
        self.assertEqual(adapter.calls[0]["end"], AS_OF)
        self.assertEqual(parse_time(result["window"][1]), AS_OF)

    def test_window_starting_after_as_of_is_refused(self):
        adapter = MockSIEMAdapter()
        with self.assertRaises(AdapterError):
            adapter.guarded_query("x", AS_OF + timedelta(minutes=1), AS_OF + timedelta(hours=2), AS_OF)
        self.assertEqual(adapter.calls, [])

    def test_rows_after_as_of_are_dropped_even_if_the_backend_ignores_end(self):
        leaky = MockSIEMAdapter(default=[{"@timestamp": "2026-11-05T09:00:00Z", "a": 1}, {"@timestamp": "2026-11-05T12:00:00Z", "a": 2}])
        result = leaky.guarded_query("x", ALERT - timedelta(hours=1), AS_OF, AS_OF)
        self.assertEqual([r["a"] for r in result["rows"]], [1])
        self.assertEqual(result["future_rows_dropped"], 1)

    def test_jsonl_replay_cannot_see_post_incident_remediation(self):
        adapter = JsonlReplayAdapter(events=EVENTS)
        result = adapter.guarded_query('"k.osei"', ALERT - timedelta(days=1), ALERT + timedelta(days=1), AS_OF)
        actions = [r["event.action"] for r in result["rows"]]
        self.assertEqual(actions, ["authentication", "mfa_method_added"])
        self.assertTrue(result["clamped"])

    def test_timestamp_formats(self):
        expected = parse_time("2026-11-03T14:20:00Z")
        self.assertEqual(parse_time("2026-11-03T14:20:00.0000000Z"), expected)
        self.assertEqual(parse_time("2026-11-03T16:20:00+02:00"), expected)
        self.assertEqual(parse_time(expected.timestamp() * 1000), expected)
        self.assertEqual(parse_time(str(int(expected.timestamp()))), expected)

    def test_rows_with_unreadable_time_are_counted(self):
        adapter = MockSIEMAdapter(default=[{"@timestamp": "garbage", "a": 1}, {"a": 2}])
        self.assertEqual(adapter.guarded_query("x", ALERT - timedelta(hours=1), AS_OF, AS_OF)["untimed_rows"], 2)

    def test_relative_now_resolves_to_as_of(self):
        self.assertEqual(resolve("now", ALERT, AS_OF), AS_OF)
        self.assertEqual(resolve("-30d", ALERT, AS_OF), ALERT - timedelta(days=30))
        self.assertEqual(resolve("+30m", ALERT, AS_OF), ALERT + timedelta(minutes=30))


class ReadOnly(unittest.TestCase):
    def test_write_operations_are_refused_before_reaching_the_backend(self):
        adapter = MockSIEMAdapter()
        for expr in ("index=main | delete", "index=x | outputlookup bad.csv", ".drop table SigninLogs", "POST _delete_by_query", "DROP TABLE events"):
            with self.subTest(expr=expr), self.assertRaises(AdapterError):
                adapter.guarded_query(expr, ALERT - timedelta(hours=1), AS_OF, AS_OF)
        self.assertEqual(adapter.calls, [])

    def test_row_cap_marks_truncation(self):
        rows = [{"@timestamp": "2026-11-05T09:00:00Z", "n": i} for i in range(30)]
        adapter = MockSIEMAdapter(default=rows, max_rows=10)
        result = adapter.guarded_query("x", ALERT - timedelta(hours=1), AS_OF, AS_OF)
        self.assertEqual(len(result["rows"]), 10)
        self.assertTrue(result["truncated"])

    def test_base_class_requires_query(self):
        with self.assertRaises(NotImplementedError):
            SIEMAdapter().guarded_query("x", ALERT - timedelta(hours=1), AS_OF, AS_OF)

    def test_aggregation_detected_from_expression_for_custom_adapters(self):
        adapter = MockSIEMAdapter(default=[{"user": "a", "count": 3}])
        self.assertTrue(adapter.guarded_query("user=a | stats count by host", ALERT - timedelta(hours=1), AS_OF, AS_OF)["aggregated"])
        self.assertFalse(adapter.guarded_query("user=a", ALERT - timedelta(hours=1), AS_OF, AS_OF)["aggregated"])


class QueryLanguage(unittest.TestCase):
    rows = [
        {"@timestamp": "1", "user.name": "a", "event.action": "signin", "n": 5, "ip": "10.0.0.1"},
        {"@timestamp": "2", "user.name": "a", "event.action": "mfa", "n": 1, "ip": "10.0.0.2"},
        {"@timestamp": "3", "user.name": "b", "event.action": "signin", "n": 9, "ip": ""},
    ]

    def run_query(self, expr):
        return execute(self.rows, expr)[0]

    def test_filters(self):
        self.assertEqual(len(self.run_query('user.name="a"')), 2)
        self.assertEqual(len(self.run_query("user.name=a event.action=signin")), 1)
        self.assertEqual(len(self.run_query("user.name!=a")), 1)
        self.assertEqual(len(self.run_query("n>4")), 2)
        self.assertEqual(len(self.run_query("ip=10.0.*")), 2)
        self.assertEqual(len(self.run_query("ip=*")), 2)
        self.assertEqual(len(self.run_query("event.action=/^sign/")), 2)
        self.assertEqual(len(self.run_query("in(event.action, values=[mfa, signin])")), 3)
        self.assertEqual(len(self.run_query('"10.0.0.2"')), 1)

    def test_stages(self):
        grouped, aggregated = execute(self.rows, "| groupBy(event.action)")
        self.assertTrue(aggregated)
        self.assertEqual({r["event.action"]: r["_count"] for r in grouped}, {"signin": 2, "mfa": 1})
        dated = [{"@timestamp": f"2026-11-0{day}T00:00:00Z", "k": "x"} for day in (3, 1, 2)]
        self.assertEqual(execute(dated, "| groupBy(k)")[0], [{"k": "x", "_count": 3, "_first": "2026-11-01T00:00:00Z"}])
        self.assertEqual(self.run_query("user.name=a | count()"), [{"_count": 2}])
        self.assertEqual(self.run_query("| tail(1) | select([user.name])"), [{"user.name": "b"}])
        self.assertEqual([r["n"] for r in self.run_query("| sort(n, order=desc)")], [9, 5, 1])

    def test_errors(self):
        for expr in ("", "user.name=a | frobnicate()", 'user.name="a', "n>abc"):
            with self.subTest(expr=expr), self.assertRaises(QueryError):
                execute(self.rows, expr)


class Loading(unittest.TestCase):
    def test_load_adapter_specs(self):
        self.assertIsInstance(load_adapter("mock"), MockSIEMAdapter)
        adapter = load_adapter("jsonl:" + os.path.join(SAMPLE, "events.jsonl"))
        self.assertIn("identity_idp", adapter.discover_schema()["modules"])
        self.assertIsInstance(load_adapter("harness.adapter:JsonlReplayAdapter", {"events": EVENTS}), JsonlReplayAdapter)
        with self.assertRaises(AdapterError):
            load_adapter("harness.adapter:parse_time")

    def test_template_adapters_import(self):
        import adapters.template_siem as template

        for name in ("LogScaleAdapter", "SplunkAdapter", "SentinelAdapter", "ElasticAdapter"):
            self.assertTrue(issubclass(getattr(template, name), SIEMAdapter))


if __name__ == "__main__":
    unittest.main()
