import json
import os
import re
import tempfile
import unittest

from harness import heal
from harness.box_session import OPERATIONS, AnalystBox, BoxError
from harness.engineer import EngineerError, audit_rules, audit_siem_health, contract_expectations, soc_grade, suggest_fields, suggest_rule_tuning, validate_rule
from harness.mcp_server import McpServer
from harness.query import QueryError, execute
from harness.runner import read_jsonl
from tests.test_box_mcp_http import CONTRACT, SAMPLE, ask, raw_box, rpc, serving
from tests.test_soc import read, run_cli, write_json

AS_OF = "2026-11-05T12:00:00Z"
FIELDS = ["event.action", "eventName", "event.id", "user.name", "source.ip", "host.id", "user_agent.original"]
RULE = {"rule_id": "LOGIN-FAIL", "name": "Failed sign-ins", "query": "event.action=login_failed"}
RULE_CHECKS = ["read_only_and_syntax", "schema_fields", "exclusion_safety", "tp_recall", "fp_noise"]


def event(number, user="ana", address="192.0.2.10", host="H-1", action="login_failed", agent="Mozilla/5.0", module="idp", **more):
    return {"@timestamp": f"2026-11-05T{8 + number // 3600:02d}:{number // 60 % 60:02d}:{number % 60:02d}Z", "event.id": f"E-{action}-{user}-{number}", "module": module, "event.action": action, "user.name": user,
            "source.ip": address, "host.id": host, "user_agent.original": agent, **more}


ORDINARY = [event(number, f"user{number % 40}", f"192.0.2.{100 + number % 40}", f"H-{100 + number % 40}", "login_ok") for number in range(200)]
SCANNER = [event(number, "svc_scanner", "192.0.2.50", "H-SCAN", agent="scanner/2") for number in range(48)]
STRAYS = [event(60, "bea", "192.0.2.61", "H-61"), event(61, "cal", "192.0.2.62", "H-62")]
ATTACKS = [event(number, "svc_scanner", "198.51.100.9", "H-EVIL", agent="scanner/2") for number in range(3)] + [event(9, "ana", "198.51.100.9", "H-EVIL")]


def verdict(rule, **given):
    return validate_rule(rule, **{"schema_fields": FIELDS, **given})


def risks(found):
    return [(item["severity"], item["kind"]) for item in found["evasion_risks"]]


class NegatedGroupTests(unittest.TestCase):
    ROWS = [{"user": "svc", "ip": "1"}, {"user": "svc", "ip": "2"}, {"user": "bob", "ip": "1"}]

    def test_a_group_drops_only_rows_that_match_all_of_it(self):
        for query in ("user=* not(user=svc ip=1)", 'user=* | not(user="svc" ip=1)'):
            self.assertEqual(execute(self.ROWS, query)[0], self.ROWS[1:])
        self.assertEqual(execute(self.ROWS, "user=* not(user=svc) not(ip=1)")[0], [])

    def test_values_keep_their_quotes_and_backslashes(self):
        rows = [{"user": "CORP\\ana b"}, {"user": "other (x)"}]
        self.assertEqual(execute(rows, 'not(user="CORP\\ana b")')[0], rows[1:])
        self.assertEqual(execute(rows, 'not(user="other (x)")')[0], rows[:1])

    def test_bad_groups_are_refused(self):
        for query in ("not()", "not(user=a OR user=b)"):
            with self.assertRaises(QueryError):
                execute(self.ROWS, query)

    def test_a_backtest_measures_a_rule_with_a_group(self):
        for query in ("event.action=login_failed not(user.name=svc_scanner source.ip=192.0.2.50)", "event.action=login_failed | not(user.name=svc_scanner source.ip=192.0.2.50)"):
            proof = heal.backtest_detection(query, ATTACKS, [*ORDINARY, *SCANNER])
            self.assertEqual((proof["passed"], proof["attack_hits"], proof["benign_hits"]), (True, 4, 0))


class ValidateTests(unittest.TestCase):
    def test_a_clean_rule_gets_an_a(self):
        found = verdict({**RULE, "exclude": 'user.name="svc_scanner" AND source.ip="192.0.2.50"'}, attack_rows=ATTACKS, benign_rows=[*ORDINARY, *SCANNER])
        self.assertEqual((found["passed"], found["grade"], found["score"], found["not_run"], found["recommendations"]), (True, "A", 100.0, [], []))
        self.assertEqual(list(found["checks"]), RULE_CHECKS)
        self.assertEqual((found["backtest"]["attack_hits"], found["backtest"]["benign_hits"]), (4, 0))

    def test_the_exclusion_is_part_of_the_tested_rule(self):
        rows = {"attack_rows": ATTACKS, "benign_rows": [*ORDINARY, *SCANNER]}
        self.assertFalse(verdict(RULE, **rows)["checks"]["fp_noise"]["passed"])
        blind = verdict({**RULE, "exclude": 'source.ip="198.51.100.9"'}, **rows)
        self.assertFalse(blind["checks"]["tp_recall"]["passed"])

    def test_every_way_to_write_an_exclusion_means_the_same(self):
        expected = "event.action=login_failed not(user.name=svc_scanner source.ip=192.0.2.50)"
        for exclude in ("user.name=svc_scanner source.ip=192.0.2.50", "user.name=svc_scanner AND source.ip=192.0.2.50", "NOT (user.name=svc_scanner AND source.ip=192.0.2.50)",
                        ["not(user.name=svc_scanner source.ip=192.0.2.50)"]):
            self.assertEqual(verdict({**RULE, "exclude": exclude})["tested_query"], expected)
        self.assertEqual(verdict({**RULE, "exclude": {"user.name": "svc_scanner", "source.ip": "192.0.2.50"}})["tested_query"], 'event.action=login_failed not(user.name="svc_scanner" source.ip="192.0.2.50")')
        self.assertEqual(verdict({**RULE, "exclude": "(host.id=H-1 AND user.name=a) OR host.id=H-2"})["tested_query"], "event.action=login_failed not(host.id=H-1 user.name=a) not(host.id=H-2)")

    def test_an_exclusion_cannot_break_out_of_its_group(self):
        for exclude in ("user.name=x) user.name!=(y", "user.name=x | head(5)", "user.name = root", "user.name= root", "(user.name=a) (user.name=b)", 5):
            with self.subTest(exclude):
                self.assertFalse(verdict({**RULE, "exclude": exclude})["checks"]["read_only_and_syntax"]["passed"])
        self.assertEqual(verdict({**RULE, "exclude": 'user.name="a||b" || host.id=H-1'})["tested_query"], 'event.action=login_failed not(user.name="a||b") not(host.id=H-1)')
        self.assertFalse(verdict("event.action = login_failed")["checks"]["read_only_and_syntax"]["passed"])

    def test_syntax_errors_fail(self):
        for query in ("event.action=a OR event.action=b", 'user.name="open', "event.action=a | explode(x)", "event.action=a |", "", "user.name=/[/"):
            with self.subTest(query):
                found = verdict(query)
                self.assertEqual((found["passed"], found["grade"], found["checks"]["read_only_and_syntax"]["passed"]), (False, "F", False))

    def test_writes_are_refused_in_the_query_and_the_exclusion(self):
        for rule in ("event.action=a | delete", {**RULE, "exclude": "user.name=x | outputlookup y"}, {"query": "index=main | collect index=copy", "dialect": "spl"}):
            found = verdict(rule)
            self.assertEqual((found["passed"], found["score"]), (False, 0.0))
            self.assertIn("refused", found["checks"]["read_only_and_syntax"]["detail"])

    def test_unknown_fields_come_with_the_closest_names(self):
        found = verdict("event_name=login_failed")
        self.assertEqual((found["passed"], found["grade"], found["unknown_fields"]), (False, "F", ["event_name"]))
        self.assertEqual(found["field_suggestions"], {"event_name": ["eventName", "event.action"]})
        self.assertIn("did you mean eventName or event.action?", found["recommendations"][0])
        self.assertEqual(suggest_fields("src_ip", ["source.ip", "destination.ip"]), ["source.ip"])
        self.assertEqual(suggest_fields("zzz", FIELDS), [])

    def test_fields_are_read_from_every_part_of_a_rule(self):
        rule = {"query": 'in(event.action, values=[a, b]) "free text" bare not(q1=1 q2=2) | groupBy([g1, g2]) | _count>5 | sort(_first)', "exclude": "x1=1"}
        self.assertEqual(verdict(rule)["unknown_fields"], ["q1", "q2", "x1", "g1", "g2"])
        self.assertEqual(verdict({**RULE, "group_by": ["g1"], "distinct_field": "d1", "threshold": 3})["unknown_fields"], ["g1", "d1"])

    def test_the_contract_supplies_fields_but_does_not_prove_absence(self):
        found = validate_rule("user.name=x process.hash=y", contract=CONTRACT)
        self.assertEqual((found["passed"], found["unknown_fields"], found["grade"]), (False, ["process.hash"], "C"))
        self.assertIsNone(validate_rule("user.name=x")["checks"]["schema_fields"]["passed"])

    def test_blinding_exclusions_are_blocked(self):
        for rule in ("event.action=x user.name!=*", {"query": "event.action=x NOT user.name=*", "dialect": "cql"}, "event.action=x user.name!=/.*/", {**RULE, "exclude": "user.name=*"},
                     {**RULE, "exclude": 'user.name="*" source.ip="*"'}, {**RULE, "exclude": "user.name!=bob"}):
            with self.subTest(rule):
                found = verdict(rule)
                self.assertEqual((found["passed"], found["grade"], risks(found)), (False, "D", [("block", "blinds_the_rule")]))

    def test_an_unreadable_rule_still_has_its_exclusions_checked(self):
        self.assertEqual(risks(verdict("NOT user.name=*")), [("block", "blinds_the_rule")])

    def test_privileged_accounts_need_an_exact_origin(self):
        for name in ("root", "admin", "Administrator", "SYSTEM", "backup", "svc_backup02", "CORP\\administrator", "admin@corp.example", "adm*", "*@corp.example"):
            with self.subTest(name):
                self.assertEqual(risks(verdict({**RULE, "exclude": {"user.name": name}})), [("block", "privileged_account_excluded_everywhere")])
        self.assertEqual(risks(verdict("event.action=x user.name!=root source.ip!=192.0.2.5")), [("block", "privileged_account_excluded_everywhere")])
        for scope in ("source.ip=192.0.2.5", "host.id=H-7", "device.id=D-7", "ComputerName=DC-7"):
            self.assertEqual(verdict({**RULE, "exclude": f"user.name=root {scope}"})["checks"]["exclusion_safety"]["passed"], True, scope)
        for scope in ("source.ip=192.0.2.0/24", "host.id=*", "host.id=H-*", "source.ip!=192.0.2.5", "event.action=x"):
            self.assertEqual(verdict({**RULE, "exclude": f"user.name=root {scope}"})["checks"]["exclusion_safety"]["passed"], False, scope)

    def test_text_an_attacker_can_write_is_a_warning(self):
        for field in ("user_agent", "user_agent.original", "message", "summary", "title", "description", "ticket.summary", "email.subject", "comment"):
            found = validate_rule({**RULE, "exclude": {field: "trusted value"}})
            self.assertEqual((risks(found), found["grade"]), ([("warning", "attacker_controlled_text")], "C"), field)
            self.assertEqual(risks(validate_rule({**RULE, "exclude": {field: "trusted value", "source.ip": "192.0.2.5"}})), [])

    def test_a_bare_service_account_and_a_pattern_are_warnings(self):
        self.assertEqual(risks(verdict({**RULE, "exclude": "user.name=svc_scanner"})), [("warning", "service_account_excluded_everywhere")])
        self.assertEqual(risks(verdict({**RULE, "exclude": "file.path=/tmp/x*"})), [("warning", "pattern_exclusion")])

    def test_native_rules_are_read_but_not_run(self):
        spl = {"query": "index=main EventCode=4625 user!=root | eval hour=strftime(_time) | stats count as total by src_ip, hour | where total > 5", "dialect": "spl"}
        found = validate_rule(spl, schema_fields=["EventCode", "user", "src_ip", "_time"])
        self.assertEqual((found["unknown_fields"], risks(found)), ([], [("block", "privileged_account_excluded_everywhere")]))
        kql = {"query": 'SigninLogs | where ResultType == 0 and Account !in ("admin", "bob") | summarize total = count() by UserPrincipalName', "dialect": "kql"}
        found = validate_rule(kql, schema_fields=["ResultType", "UserPrincipalName", "AccountName"])
        self.assertEqual((found["unknown_fields"], found["field_suggestions"]["Account"][0], found["grade"]), (["Account"], "AccountName", "D"))
        self.assertIn('Account !in ("admin", "bob")', found["evasion_risks"][0]["clause"])
        measured = validate_rule({"query": "EventCode=1", "dialect": "spl"}, attack_rows=[{"EventCode": 1}])
        self.assertEqual((measured["passed"], measured["backtest"], measured["checks"]["tp_recall"]["passed"]), (False, None, False))

    def test_sigma_names_are_not_judged(self):
        found = validate_rule({"query": "logsource: {product: m365}\ndetection:\n  a: {eventName: [x]}\n  condition: a", "dialect": "sigma"}, schema_fields=FIELDS)
        self.assertEqual((found["passed"], found["not_run"]), (True, RULE_CHECKS[1:]))

    def test_a_missed_attack_fails(self):
        found = verdict("event.action=login_blocked", attack_rows=ATTACKS, benign_rows=ORDINARY)
        self.assertEqual((found["passed"], found["checks"]["tp_recall"]["passed"], found["checks"]["fp_noise"]["passed"], found["grade"]), (False, False, True, "F"))
        self.assertFalse(verdict(RULE, attack_rows=[])["checks"]["tp_recall"]["passed"])

    def test_a_noisy_rule_fails(self):
        found = verdict("module=idp", attack_rows=ATTACKS, benign_rows=ORDINARY)
        self.assertEqual((found["passed"], found["checks"]["tp_recall"]["passed"], found["checks"]["fp_noise"]["passed"], found["grade"]), (False, True, False, "F"))
        self.assertTrue(verdict("module=idp", attack_rows=ATTACKS, benign_rows=ORDINARY, max_fp_rate=1)["passed"])

    def test_a_rule_that_counts_is_measured_in_groups(self):
        rule = {**RULE, "group_by": "source.ip", "threshold": 4}
        found = verdict(rule, attack_rows=ATTACKS, benign_rows=[*ORDINARY, *STRAYS])
        self.assertEqual((found["passed"], found["backtest"]["unit"], found["backtest"]["attack_hits"]), (True, "groups", 1))
        self.assertFalse(verdict({**rule, "threshold": 5}, attack_rows=ATTACKS)["checks"]["tp_recall"]["passed"])
        self.assertFalse(verdict({**RULE, "threshold": 5})["checks"]["read_only_and_syntax"]["passed"])

    def test_untested_rules_say_so(self):
        found = verdict(RULE)
        self.assertEqual((found["passed"], found["grade"], found["not_run"]), (True, "B", ["tp_recall", "fp_noise"]))

    def test_bad_input(self):
        for call in (lambda: validate_rule(7), lambda: validate_rule(RULE, schema_fields="user"), lambda: validate_rule(RULE, attack_rows=["x"]), lambda: validate_rule(RULE, max_fp_rate=2)):
            with self.assertRaises(ValueError):
                call()


CATALOG = [
    {"rule_id": "GOOD", "query": "event.action=login_failed", "source": "idp"},
    {"rule_id": "NOISY", "query": "event.action=login_ok", "source": "idp"},
    {"rule_id": "BROKEN", "query": "evnt.action=login_failed", "source": "idp"},
    {"rule_id": "BLIND", "query": "event.action=login_failed user.name=* user.name!=root", "source": "idp", "group_by": "user.name", "threshold": 3},
    {"rule_id": "DEAD", "query": "event.action=dns_query", "source": "dns"},
    {"rule_id": "COPY", "query": 'event.action="login_failed"  user.name=*', "source": "idp"},
]


def fired(rule_id, count, action):
    return [{"alert_id": f"{rule_id}-{action}-{number}", "rule_id": rule_id, "action": action} for number in range(count)]


class AuditRulesTests(unittest.TestCase):
    def setUp(self):
        self.alerts = [*fired("GOOD", 4, "escalate_tp"), *fired("GOOD", 1, "auto_close"), *fired("NOISY", 40, "auto_close"), *fired("NOISY", 1, "escalate_human")]
        decisions = [{"alert_id": alert["alert_id"], "action": alert.pop("action")} for alert in self.alerts]
        self.report = audit_rules(CATALOG, self.alerts, decisions, [*ORDINARY, *ATTACKS, *SCANNER], active_sources=["idp"])
        self.rules = {item["rule_id"]: item for item in self.report["rules"]}

    def test_every_rule_gets_its_grade_and_status(self):
        self.assertEqual({name: (item["grade"], item["status"]) for name, item in self.rules.items()},
                         {"GOOD": ("A", "healthy"), "NOISY": ("F", "noisy"), "BROKEN": ("F", "broken"), "BLIND": ("D", "blinded"), "DEAD": ("F", "dead"), "COPY": ("C", "duplicate")})
        self.assertEqual(self.report["counts"], {"total": 6, "healthy": 1, "needs_review": 0, "broken": 1, "dead": 1, "blinded": 1, "noisy": 1, "duplicate": 1})
        self.assertEqual(self.report["grade"], "F")

    def test_noise_is_counted_in_analyst_time(self):
        noisy = self.rules["NOISY"]
        self.assertEqual((noisy["total_alerts"], noisy["auto_closed"], noisy["escalate_human"], noisy["wasted_analyst_minutes"]), (41, 40, 1, 600))
        self.assertAlmostEqual(noisy["fp_rate"], 40 / 41, 3)
        self.assertEqual(self.report["wasted_analyst_minutes"], 615)
        self.assertEqual((self.rules["GOOD"]["escalate_tp"], self.rules["GOOD"]["fp_rate"], self.rules["DEAD"]["fp_rate"]), (4, 0.2, None))

    def test_live_matches_come_from_the_rules_own_source(self):
        self.assertEqual((self.rules["GOOD"]["live_matches"], self.rules["NOISY"]["live_matches"], self.rules["DEAD"]["live_matches"], self.rules["BROKEN"]["live_matches"]), (52, 200, None, 0))
        self.assertEqual(self.rules["BLIND"]["live_matches"], 1)

    def test_fixes_are_ordered_by_impact(self):
        fixes = self.report["priority_fixes"]
        self.assertEqual([item["rule_id"] for item in fixes], ["BROKEN", "DEAD", "BLIND", "NOISY", "COPY"])
        self.assertIn("did you mean event.action?", fixes[0]["fix"])
        self.assertEqual(sorted((item["impact"] for item in fixes), reverse=True), [item["impact"] for item in fixes])

    def test_duplicates_name_the_rule_they_repeat(self):
        self.assertEqual((self.rules["COPY"]["duplicate_of"], self.rules["COPY"]["overlap"]), ("GOOD", 1.0))
        same = audit_rules([{"rule_id": "A", "query": "a=1 b=2"}, {"rule_id": "B", "query": "b=2   a=1"}, {"rule_id": "C", "query": "a=1 b=2", "group_by": "c", "threshold": 9}])
        self.assertEqual([item["duplicate_of"] for item in same["rules"]], [None, "A", None])
        apart = audit_rules([{"rule_id": "A", "query": "a=1", "source": "x"}, {"rule_id": "B", "query": "a=1", "source": "y"}])
        self.assertEqual(apart["counts"]["duplicate"], 0)
        native = audit_rules([{"rule_id": "A", "query": "EventCode=1 | stats count", "dialect": "spl"}, {"rule_id": "B", "query": "eventcode=1 |  stats count", "dialect": "spl"}])
        self.assertEqual(native["counts"]["duplicate"], 1)

    def test_partial_overlap_needs_eighty_percent(self):
        rows = [{"n": number, "a": "1", "b": "1" if number < 8 else "2", "c": "1" if number < 7 else "2"} for number in range(10)]
        found = audit_rules([{"rule_id": "A", "query": "a=1"}, {"rule_id": "B", "query": "b=1"}, {"rule_id": "C", "query": "c=1"}], events=rows)
        self.assertEqual([item["duplicate_of"] for item in found["rules"]], [None, "A", None])

    def test_the_document_lists_every_rule(self):
        text = self.report["markdown"]
        self.assertTrue(text.startswith("# Detection health"))
        for name in self.rules:
            self.assertIn(f"| {name} |", text)
        self.assertIn("615 minutes", text)

    def test_one_bad_rule_does_not_stop_the_audit(self):
        found = audit_rules([{"rule_id": "EMPTY"}, {"rule_id": "BAD", "query": "a=1", "group_by": 7}, {"rule_id": "FINE", "query": "a=1"}])
        self.assertEqual([item["status"] for item in found["rules"]], ["broken", "broken", "healthy"])

    def test_a_field_that_only_the_contract_lacks_is_not_called_broken(self):
        found = audit_rules([{"rule_id": "A", "query": "process.command_hash=x"}], contract=CONTRACT)
        self.assertEqual((found["rules"][0]["status"], found["counts"]["broken"]), ("needs_review", 0))

    def test_dispositions_on_the_alerts_count_when_no_decision_is_given(self):
        alerts = [{"alert_id": str(number), "rule_name": "Failed sign-ins", "disposition": "False Positive"} for number in range(6)]
        self.assertEqual(audit_rules([RULE], alerts)["rules"][0]["status"], "noisy")

    def test_rule_text_cannot_break_the_document(self):
        found = audit_rules([{"rule_id": "x | y\n# Fake", "query": "a=1"}])
        self.assertNotIn("\n# Fake", found["markdown"])
        self.assertIn("x \\| y", found["markdown"])

    def test_bad_input(self):
        for call in (lambda: audit_rules([]), lambda: audit_rules("x"), lambda: audit_rules([7]), lambda: audit_rules([RULE], alerts=[1]), lambda: audit_rules([RULE], decisions="x"), lambda: audit_rules([RULE], active_sources="x")):
            with self.assertRaises(EngineerError):
                call()


class TuningTests(unittest.TestCase):
    def tune(self, noise, attacks=ATTACKS, benign=ORDINARY, rule=RULE, **given):
        return suggest_rule_tuning(rule, noise, attacks, benign, **given)

    def test_a_scanner_is_excluded_by_account_and_address_with_no_attack_lost(self):
        found = self.tune([*SCANNER, *STRAYS])
        best = found["suggestions"][0]
        self.assertEqual((found["status"], best["kind"], best["exclusion"]), ("suggested", "paired_exclusion", 'user.name="svc_scanner" AND source.ip="192.0.2.50"'))
        self.assertEqual((best["before_fp_hits"], best["after_fp_hits"], best["noise_reduction_pct"]), (50, 2, 96.0))
        self.assertEqual((best["tp_preserved"], best["tp_hits_before"], best["tp_hits_after"]), (100.0, 4, 4))
        self.assertEqual((best["backtest"]["passed"], best["backtest"]["attack_hits"], best["backtest"]["rule_query"], best["evasion_safety"]["level"]), (True, 4, best["tuned_query"], "strong"))
        self.assertEqual(len(execute(heal.indexed(ATTACKS, "rows"), best["tuned_query"])[0]), 4)

    def test_the_suggestion_can_be_pasted_back_as_an_exclusion(self):
        best = self.tune([*SCANNER, *STRAYS])["suggestions"][0]
        found = verdict({**RULE, "exclude": best["exclusion"]}, attack_rows=ATTACKS, benign_rows=[*ORDINARY, *SCANNER])
        self.assertEqual((found["tested_query"], found["grade"]), (best["tuned_query"], "A"))

    def test_the_plan_passes_the_safety_gates_unchanged(self):
        plan = self.tune([*SCANNER, *STRAYS])["suggestions"][0]["heal_plan"]
        self.assertEqual(plan["kind"], "detection_deploy")
        self.assertIn(RULE["query"], plan["rollback"])
        self.assertEqual([heal.plan_heal(**plan, autonomy_tier=tier)["status"] for tier in (0, 1)], ["pending_approval", "ready_to_apply"])

    def test_it_refuses_when_only_the_user_agent_differs(self):
        noise = [event(number, agent="scanner/2") for number in range(30)]
        found = self.tune(noise, [event(40, agent="curl/8")])
        self.assertEqual((found["status"], found["suggestions"], found["unsafe_discriminators"]), ("refused", [], ["user_agent.original"]))
        self.assertIn("overlap", found["reason"])
        self.assertIn("user_agent.original, which an attacker can write", found["reason"])
        self.assertIn("rewrite", found["reason"])

    def test_no_suggestion_ever_hides_a_known_attack(self):
        noise = [*SCANNER, *STRAYS, *(event(number, "dee", "192.0.2.70", "H-70") for number in range(30))]
        for attacks in (ATTACKS, [event(1, "dee", "192.0.2.70", "H-70")], [event(1, "svc_scanner", "192.0.2.50", "H-OTHER")], [*SCANNER[:1], *ATTACKS]):
            rows = heal.indexed(attacks, "rows")
            for item in self.tune(noise, attacks, max_exclusions=20)["suggestions"]:
                if item["kind"] != "threshold":
                    self.assertEqual(len(execute(rows, item["tuned_query"])[0]), len(rows), item["tuned_query"])

    def test_odd_values_in_the_rows_are_quoted_or_left_alone(self):
        for value in ('a"b', "C:\\x\\", "(x", "x)", "a|b", "/etc/x/", "not(a=1)", "x*", "o'k", "NOT", "a=b", '""', '\\"', "a OR b"):
            noise = [event(number, value, "192.0.2.5", "H-5") for number in range(20)]
            for item in self.tune(noise, max_exclusions=20)["suggestions"]:
                with self.subTest(value=value, query=item["tuned_query"]):
                    self.assertEqual((item["after_fp_hits"], item["tp_hits_after"]), (0, 4))
                    self.assertEqual(verdict({**RULE, "exclude": item["exclusion"]})["tested_query"] if item["exclusion"] else item["tuned_query"], item["tuned_query"])

    def test_text_times_and_ids_are_never_used(self):
        noise = [event(number, "eve", "192.0.2.80", "H-80", message="nightly job", **{"session.id": "s-1", "ticket.summary": "nightly", "process.command_line": "job --run"}) for number in range(30)]
        used = " ".join(item["tuned_query"] for item in self.tune(noise, max_exclusions=20)["suggestions"])
        self.assertIn("eve", used)
        for field in ("message", "session.id", "ticket.summary", "command_line", "event.id", "@timestamp", "user_agent", "module"):
            self.assertNotIn(field, used)

    def test_privileged_accounts_are_only_excluded_with_an_address_or_host(self):
        noise = [event(number, "root", f"192.0.2.{number + 1}", f"H-{number}") for number in range(30)]
        self.assertEqual(self.tune(noise, ATTACKS[:2])["status"], "refused")
        best = self.tune([event(number, "root", "192.0.2.7", "H-7") for number in range(30)])["suggestions"][0]
        self.assertIn("source.ip", best["exclusion"])

    def test_a_bare_service_account_is_last_and_has_no_plan(self):
        noise = [event(number, "svc_probe", f"192.0.2.{number + 1}", f"H-{number}") for number in range(30)]
        found = self.tune(noise)["suggestions"]
        self.assertEqual([(item["kind"], item["exclusion"]) for item in found], [("threshold", None), ("single_exclusion", 'user.name="svc_probe"')])
        self.assertEqual((found[1]["evasion_safety"]["level"], found[1]["heal_plan"]), ("weak", None))
        self.assertIn("stolen service account", found[1]["heal_plan_withheld"])

    def test_an_address_that_many_people_share_is_weak(self):
        noise = [event(number, f"user{number}", "192.0.2.10", f"H-{number}") for number in range(30)]
        found = self.tune(noise, [event(1, "mallory", "198.51.100.9", "H-EVIL")])["suggestions"]
        self.assertEqual([(item["exclusion"], item["evasion_safety"]["level"]) for item in found], [('source.ip="192.0.2.10"', "weak")])
        lone = [event(number, "fay", "192.0.2.10", "H-90") for number in range(30)]
        singles = [item for item in self.tune(lone, shared_values=["192.0.2.0/24"], max_exclusions=20)["suggestions"] if item["exclusion"] == 'source.ip="192.0.2.10"']
        self.assertEqual(singles, [])

    def test_two_causes_of_noise_are_combined_when_one_is_not_enough(self):
        noise = [*SCANNER[:25], *(event(number, "svc_probe", "192.0.2.51", "H-PROBE") for number in range(25))]
        best = self.tune(noise)["suggestions"][0]
        self.assertEqual((best["kind"], best["after_fp_hits"], best["tp_preserved"], best["backtest"]["passed"], len(best["exclusions"])), ("combined_exclusions", 0, 100.0, True, 2))
        self.assertEqual(verdict({**RULE, "exclude": best["exclusion"]})["tested_query"], best["tuned_query"])
        self.assertEqual(heal.plan_heal(**best["heal_plan"], autonomy_tier=1)["status"], "ready_to_apply")

    def test_bursts_are_separated_from_single_events_by_a_threshold(self):
        noise = [event(number, f"user{number}", "192.0.2.10", "H-GATE") for number in range(30)]
        attacks = [event(number, "ana", "192.0.2.10", "H-GATE") for number in range(100, 112)]
        found = self.tune(noise, attacks)["suggestions"]
        self.assertEqual([(item["kind"], item["group_by"], item["threshold"], item["after_fp_hits"], item["tp_preserved"]) for item in found], [("threshold", ["user.name"], 2, 0, 100.0)])
        plan = heal.plan_heal(**found[0]["heal_plan"], autonomy_tier=1)
        self.assertEqual((plan["status"], plan["reasons"]), ("pending_approval", []))
        self.assertIn("slow attack", " ".join(plan["held_because"]))
        self.assertEqual((plan["action_payload"]["group_by"], plan["action_payload"]["threshold"]), (["user.name"], 2))

    def test_a_grouped_rule_keeps_its_grouping(self):
        rule = {**RULE, "group_by": "user.name", "threshold": 3}
        best = self.tune(SCANNER, [event(number, "mallory", "198.51.100.9", "H-EVIL") for number in range(5)], rule=rule)["suggestions"][0]
        self.assertEqual((best["group_by"], best["before_fp_hits"], best["after_fp_hits"], best["tp_hits_after"]), (["user.name"], 1, 0, 1))
        self.assertGreaterEqual(best["threshold"], 3)

    def test_without_known_attacks_nothing_is_ready_to_apply(self):
        best = self.tune([*SCANNER, *STRAYS], None)["suggestions"][0]
        self.assertEqual((best["tp_preserved"], best["heal_plan"], best["backtest"]["passed"]), (None, None, False))
        self.assertIn("No tp_rows", best["heal_plan_withheld"])

    def test_known_noise_always_counts_in_the_backtest(self):
        best = self.tune([*SCANNER, *STRAYS])["suggestions"][0]
        self.assertEqual((best["backtest"]["benign_total"], best["backtest"]["benign_hits"]), (250, 2))

    def test_rules_that_do_not_fit_their_rows_are_explained(self):
        self.assertIn("matches none of fp_rows", self.tune(ORDINARY)["reason"])
        self.assertIn("already misses", self.tune(SCANNER, ORDINARY[:3])["reason"])

    def test_bad_input(self):
        for rule, noise, given in ((RULE, [], {}), ({**RULE, "query": "a=1 | delete"}, SCANNER, {}), ({**RULE, "query": "a=1 OR b=2"}, SCANNER, {}), ({**RULE, "dialect": "spl"}, SCANNER, {}),
                                   (RULE, SCANNER, {"max_exclusions": 0}), (RULE, SCANNER, {"max_exclusions": True}), (RULE, SCANNER, {"max_fp_rate": 5}), ({**RULE, "query": "event.action=* | head(5)"}, SCANNER, {})):
            with self.assertRaises(EngineerError):
                self.tune(noise, rule=rule, **given)


SIMPLE_CONTRACT = """## Connected modules and event types

| Module | What it logs | Event-type field | Event types present |
|---|---|---|---|
| okta | sign-ins | event.action | signin |
| edr | endpoint processes | event.action | process_start |

## Shared keys

| Concept | Field(s) | Notes |
|---|---|---|
| principal | user.name (all modules) | |
| asset | device.id (okta), host.id (edr) | |
| origin | source.ip | |
"""


def health(**given):
    return audit_siem_health(**{"as_of": AS_OF, **given})


def issues(report, category):
    return [item for item in report["issues"] if item["category"] == category]


def clean(module="okta", count=10, **more):
    return [event(number, f"ana{number}@corp.example", action="signin", module=module, **{"device.id": f"D-{number}", **more}) for number in range(count)]


class SiemHealthTests(unittest.TestCase):
    def test_a_healthy_pipeline_gets_an_a(self):
        report = health(sources=[{"name": "okta", "enabled": True, "last_event": "2026-11-05T11:59:00Z", "daily_events": 100, "baseline_daily_events": 110}], events=clean(), contract=SIMPLE_CONTRACT,
                        rules=[{"rule_id": "R", "query": "event.action=signin", "source": "okta"}])
        self.assertEqual((report["grade"], report["score"], report["issues"], report["not_checked"]), ("A", 100.0, [], []))

    def test_alerts_that_could_not_be_used_are_reported(self):
        rules, events = [{"rule_id": "R1", "query": "event.action=signin"}], clean()
        alerts = [{"alert_id": "A1", "ruleName": "R1"}, {"alert_id": "A2", "rule_id": "R1"}]
        report = audit_rules(rules, alerts, [{"alert_id": "A2", "resolution": "zzz"}], events)
        self.assertEqual((report["unmatched_alerts"], report["undecided_alerts"]), (1, 1))
        self.assertIn("1 alert(s) name no rule", report["markdown"])
        self.assertIn("Noise was not measured", report["markdown"])
        decided = audit_rules(rules, alerts[1:], [{"alert_id": "A2", "action": "auto_close"}], events)
        self.assertEqual((decided["unmatched_alerts"], decided["undecided_alerts"]), (0, 0))
        self.assertNotIn("Noise was not measured", decided["markdown"])

    def test_the_sample_corpus_has_no_false_drift_or_parser_problem(self):
        report = health(events=read_jsonl(os.path.join(SAMPLE, "events.jsonl")), contract=CONTRACT, as_of="2026-12-30T00:00:00Z")
        self.assertEqual([item["detail"] for item in report["issues"] if item["category"] in ("schema_drift", "parser_failure", "timestamp_lag")], [])

    def test_silent_and_dropped_sources(self):
        sources = [{"name": "off", "enabled": False}, {"name": "stale", "last_event": "2026-11-03T00:00:00Z"}, {"name": "dropped", "last_event": AS_OF, "daily_events": 25, "baseline_daily_events": 100},
                   {"name": "never", "expected": True}, {"name": "retired", "enabled": False, "expected": False}, {"name": "unreadable", "last_event": "yesterday"}, {"name": "unknown"}]
        report = health(sources=sources, rules=[{"rule_id": "DNS-1", "query": "a=1", "source": "stale"}])
        found = {item["source"]: item for item in issues(report, "silent_source")}
        self.assertEqual({name: item["severity"] for name, item in found.items()}, {"off": "high", "stale": "critical", "dropped": "high", "never": "critical", "unreadable": "medium"})
        self.assertIn("fell 75%", found["dropped"]["detail"])
        self.assertEqual((found["stale"]["impacted_rules"], found["stale"]["heal_kind"]), (["DNS-1"], "telemetry_enable"))
        self.assertEqual({item["source"]: item["grade"] for item in report["sources"]}, {"off": "D", "stale": "F", "dropped": "D", "never": "F", "unreadable": "B", "retired": "not measured", "unknown": "not measured"})
        self.assertEqual(report["unmeasured_sources"], ["unknown"])
        self.assertEqual(issues(health(sources=[{"name": "stale", "last_event": "2026-11-03T00:00:00Z"}], stale_hours=72), "silent_source"), [])

    def test_quiet_event_driven_sources_get_a_note_and_not_an_f(self):
        old = "2026-11-01T00:00:00Z"
        sources = [{"name": name, "last_event": old, "daily_events": 0, "baseline_daily_events": 50} for name in ("ufw", "ufw.log", "/var/log/ufw.log", "fail2ban", "audit_alerts", "ids", "ips", "firewall_blocks", "waf_blocks")]
        sources += [{"name": "door alarms", "last_event": old, "cadence": "event-driven"}]
        report = health(sources=sources)
        self.assertEqual((report["issues"], report["grade"], {item["grade"] for item in report["sources"]}, report["ignored_source_keys"]), ([], "A", {"A"}, []))
        self.assertEqual({item["source"] for item in report["notes"]}, {item["name"] for item in sources})
        self.assertIn("quiet window may be normal", report["notes"][0]["note"])
        self.assertIn("Quiet, not counted as broken: ufw.log. No event for 108 hours", report["markdown"])

    def test_an_event_driven_source_never_seen_is_not_measured(self):
        for given in ({"expected": True}, {"last_event": None}, {"expected": True, "daily_events": 0}):
            with self.subTest(given):
                report = health(sources=[{"name": "okta", "last_event": AS_OF}, {"name": "ufw.log", **given}])
                self.assertEqual({item["source"]: item["grade"] for item in report["sources"]}, {"okta": "A", "ufw.log": "not measured"})
                self.assertEqual((report["issues"], report["unmeasured_sources"], len(report["notes"])), ([], ["ufw.log"], 1))

    def test_event_driven_sources_can_still_fail(self):
        old = "2026-11-01T00:00:00Z"
        sources = [{"name": "ufw.log", "enabled": False, "last_event": old}, {"name": "fail2ban", "cadence": "continuous", "last_event": old}, {"name": "journal", "last_event": old},
                   {"name": "customer_ids", "last_event": old}, {"name": "sshd", "enabled": False, "expected": True}]
        report = health(sources=sources)
        self.assertEqual({item["source"]: item["grade"] for item in report["sources"]}, {item["name"]: "F" for item in sources})
        self.assertEqual(report["notes"], [])
        unreadable, = issues(health(sources=[{"name": "ufw", "last_event": "yesterday"}]), "silent_source")
        self.assertEqual(unreadable["severity"], "medium")
        self.assertEqual(len(issues(health(sources=[{"name": "ufw", "last_event": AS_OF, "daily_events": 400, "baseline_daily_events": 100}]), "volume_spike")), 1)
        with self.assertRaisesRegex(EngineerError, "cadence"):
            health(sources=[{"name": "a", "last_event": AS_OF, "cadence": "sometimes"}])

    def test_a_source_that_nothing_describes_is_not_graded(self):
        alive = {"name": "okta", "last_event": AS_OF}
        report = health(sources=[alive, {"name": "firewall", "last_seen": "2026-11-01T00:00:00Z"}])
        self.assertEqual({item["source"]: (item["grade"], item["score"]) for item in report["sources"]}, {"okta": ("A", 100.0), "firewall": ("not measured", None)})
        self.assertEqual((report["unmeasured_sources"], report["ignored_source_keys"]), (["firewall"], ["last_seen"]))
        self.assertIn("Not measured, so not graded: firewall", report["markdown"])
        self.assertIn("were ignored: last_seen", report["markdown"])
        with self.assertRaisesRegex(EngineerError, "last_event or daily_events"):
            health(sources=[{"name": "firewall", "enabled": True}])

    def test_parser_failures_come_with_the_fields_to_extract(self):
        blobs = [{"@timestamp": f"2026-11-05T09:00:{number:02d}Z", "module": "fw", "tags": ["_grokparsefailure"], "message": f'act=deny src=192.0.2.{number} dst=198.51.100.4 user="ana b" zone=dmz'} for number in range(5)]
        report = health(events=[*blobs, *clean()])
        found, = issues(report, "parser_failure")
        self.assertEqual((found["source"], found["severity"], found["failed_events"], found["heal_kind"]), ("fw", "high", 5, "telemetry_enable"))
        self.assertEqual({item["raw_key"]: item["field"] for item in found["extractions"]}, {"act": "event.action", "src": "source.ip", "dst": "destination.ip", "user": "user.name", "zone": "zone"})
        pattern = next(item["pattern"] for item in found["extractions"] if item["raw_key"] == "user")
        self.assertEqual(re.search(pattern, blobs[0]["message"]).group(1), '"ana b"')
        self.assertIn("src into source.ip", found["recommended_fix"])
        self.assertNotIn("192.0.2.1", json.dumps(found))

    def test_unparsed_text_is_found_without_an_error_tag(self):
        parsed = [event(number, module="app") for number in range(8)]
        blobs = [{"@timestamp": "2026-11-05T09:00:00Z", "module": "app", "message": 'prefix {"actor": {"name": "ana"}, "src_ip": "192.0.2.4"}'} for _ in range(2)]
        found, = issues(health(events=[*parsed, *blobs]), "parser_failure")
        self.assertEqual({item["raw_key"]: (item["field"], item["format"]) for item in found["extractions"]}, {"actor.name": ("actor.name", "json"), "src_ip": ("source.ip", "json")})
        self.assertEqual(issues(health(events=[*parsed, *parsed, *blobs]), "parser_failure"), [])

    def test_every_parse_error_mark_is_known(self):
        for mark in ({"tags": "_jsonparsefailure"}, {"parse_error": "bad json"}, {"parser_error": True}, {"unparsed": True}):
            self.assertEqual(len(issues(health(events=[event(1, **mark)]), "parser_failure")), 1, mark)
        self.assertEqual(issues(health(events=[event(1, unparsed=False, parse_error=None, tags=["prod"])]), "parser_failure"), [])

    def test_a_renamed_field_names_the_broken_rules_and_the_migration(self):
        renamed = [{"event_name" if name == "event.action" else name: value for name, value in row.items()} for row in clean()]
        rules = [{"rule_id": "SIGNIN", "query": 'event.action=signin user.name="event.action x"', "source": "okta"}, {"rule_id": "PROC", "query": "event.action=process_start", "source": "edr"},
                 {"rule_id": "NATIVE", "query": "event.action=signin | stats count", "dialect": "spl", "source": "okta"}]
        report = health(events=[*renamed, *clean("edr", 3)], rules=rules, contract=SIMPLE_CONTRACT)
        found = next(item for item in issues(report, "schema_drift") if item["field"] == "event.action")
        self.assertEqual((found["source"], found["severity"], found["renamed_to"], found["impacted_rules"], found["heal_kind"]), ("okta", "high", ["event_name"], ["SIGNIN", "NATIVE"], "detection_deploy"))
        self.assertEqual(found["rule_migrations"], [{"rule_id": "SIGNIN", "query": 'event_name=signin user.name="event.action x"'}])
        self.assertEqual(report["impacted_rules"], ["NATIVE", "SIGNIN"])

    def test_a_missing_field_without_a_new_name_is_only_a_lead(self):
        found, = issues(health(events=clean(), rules=[{"rule_id": "R", "query": "registry.path=x"}]), "schema_drift")
        self.assertEqual((found["severity"], found["renamed_to"], found["impacted_rules"], found["heal_kind"]), ("medium", [], ["R"], None))

    def test_contract_fields_belong_to_their_modules(self):
        expected, modules = contract_expectations(SIMPLE_CONTRACT)
        self.assertEqual((expected["asset"], expected["principal"], expected["event type"]), ({"device.id": {"okta"}, "host.id": {"edr"}}, {"user.name": set()}, {"event.action": {"okta", "edr"}}))
        self.assertEqual(set(modules), {"okta", "edr"})
        self.assertEqual(issues(health(events=clean(), contract=SIMPLE_CONTRACT), "schema_drift"), [])

    def test_missing_future_and_late_times(self):
        rows = [*clean("okta", 5), event(1, module="okta", **{"@timestamp": "2026-11-05T12:10:00Z"}), event(1, module="okta", **{"@timestamp": "not a time"}),
                event(1, module="okta", **{"@timestamp": "2026-11-05T09:00:00Z", "ingested_at": "2026-11-05T09:30:00Z"}), event(1, module="okta", **{"@timestamp": "2026-11-05T09:00:00Z", "_indextime": 1793869500})]
        found = issues(health(events=rows), "timestamp_lag")
        self.assertEqual([item["affected_events"] for item in found], [1, 1, 1])
        self.assertEqual(next(item["max_lag_seconds"] for item in found if "max_lag_seconds" in item), 1800.0)
        self.assertEqual(len(issues(health(events=rows, max_lag_seconds=3600), "timestamp_lag")), 2)
        early = event(1, **{"@timestamp": "2026-11-05T09:00:00Z", "ingested_at": "2026-11-05T08:00:00Z"})
        self.assertIn("future", issues(health(events=[early]), "timestamp_lag")[0]["detail"])

    def test_empty_device_ids_cut_values_and_mixed_account_formats(self):
        okta = [{**row, "device.id": None if number < 4 else row["device.id"]} for number, row in enumerate(clean())]
        edr = [event(number, f"CORP\\ana{number}", module="edr", action="process_start", **{"process.args": "x" * 1024}) for number in range(4)]
        report = health(events=[*okta, *edr])
        found = {item.get("field", "accounts"): item for item in issues(report, "normalization")}
        self.assertEqual(set(found), {"device.id", "process.args", "accounts"})
        self.assertEqual((found["device.id"]["empty_pct"], found["accounts"]["severity"], found["accounts"]["sources"]), (40.0, "high", ["edr", "okta"]))
        self.assertIn("4 account(s) appear under more than one spelling", found["accounts"]["detail"])
        self.assertEqual(issues(health(events=[*clean("okta", 5), *clean("vpn", 5)]), "normalization"), [])

    def test_volume_spikes_and_a_dominant_source(self):
        report = health(sources=[{"name": "fw", "daily_events": 400, "baseline_daily_events": 100}], events=[*clean("okta", 30), *clean("edr", 5)])
        found = issues(report, "volume_spike")
        self.assertIn("4.0 times", found[0]["detail"])
        self.assertEqual([(item["severity"], item["source"]) for item in found], [("medium", "fw"), ("low", "okta")])
        self.assertEqual(issues(health(events=clean("okta", 30)), "volume_spike"), [])

    def test_grades_and_the_document(self):
        report = health(sources=[{"name": "dns", "last_event": "2026-11-01T00:00:00Z"}, {"name": "okta", "last_event": AS_OF}], events=clean())
        self.assertEqual({item["source"]: item["grade"] for item in report["sources"]}, {"dns": "F", "okta": "A"})
        self.assertEqual((report["grade"], report["counts"]["silent_source"]), ("C", 1))
        self.assertTrue(report["markdown"].startswith("# SIEM health"))
        self.assertIn("| critical | silent source | dns |", report["markdown"])
        self.assertIn("No source list was given", health(events=clean())["markdown"])

    def test_bad_input(self):
        for given in ({}, {"sources": [{}]}, {"sources": "x"}, {"events": [1]}, {"events": clean(), "rules": "x"}, {"events": clean(), "stale_hours": 0}, {"events": clean(), "max_lag_seconds": "x"},
                      {"events": clean(), "as_of": "soon"}, {"sources": [{"name": "a", "daily_events": -1}]}):
            with self.subTest(given), self.assertRaises(ValueError):
                health(**given)


class SocGradeTests(unittest.TestCase):
    WORLD = {"permission_audit": {"posture": "least_privilege"}, "detected_stack": ["a"], "connected_stack": ["a"], "blind_spots": [], "discovered_at": AS_OF}
    REPORT = {"score": 95.0, "counts": {"total": 3}}
    PURPLE = {"findings": 4, "visibility_rate": 1.0, "detection_rate": 1.0, "triage_catch_rate": 1.0, "gap_count": 0}

    def test_all_pillars(self):
        found = soc_grade(self.WORLD, self.REPORT, self.REPORT, self.PURPLE, {"healed_and_verified": 2}, {"auto_closed": 5, "escalate_tp": 5, "audited": 2})
        self.assertEqual((found["grade"], found["score"], found["measured"], [item["grade"] for item in found["pillars"]]), ("A", 98.0, 5, ["A"] * 5))
        self.assertIn("**A** (98 of 100)", found["markdown"])

    def test_what_was_not_measured_is_never_an_a(self):
        found = soc_grade(detection_audit=self.REPORT)
        self.assertEqual((found["grade"], found["measured"], [item["grade"] for item in found["pillars"]]), ("B", 1, [None, "A", None, None, None]))
        empty = soc_grade()
        self.assertEqual((empty["grade"], empty["score"], empty["weakest"]), (None, None, None))
        self.assertIn("not measured yet", empty["markdown"])

    def test_one_failing_pillar_caps_the_grade(self):
        found = soc_grade(self.WORLD, self.REPORT, {"score": 30, "counts": {"silent_source": 2}}, self.PURPLE, None, {"escalate_tp": 5, "audited": 1})
        self.assertEqual((found["grade"], found["weakest"]), ("C", "siem_pipeline"))
        self.assertEqual(found["pillars"][2]["note"], "2 silent source")

    def test_a_wrong_close_or_a_due_rollback_costs(self):
        self.assertEqual(soc_grade(triage_stats={"decided": 50, "reopened": 1})["pillars"][4]["score"], 50)
        self.assertEqual(soc_grade(heal_summary={"healed_and_verified": 9, "rollback_required": 1})["pillars"][3]["score"], 40)


class BoxTests(unittest.TestCase):
    def test_a_tuning_plan_is_accepted_with_the_boxs_own_proof(self):
        box = raw_box()
        box.update_world_model(autonomy_tier=1)
        plan = box.suggest_rule_tuning(RULE, [*SCANNER, *STRAYS], tp_rows=ATTACKS, benign_rows=ORDINARY)["suggestions"][0]["heal_plan"]
        self.assertEqual(box.plan_heal(**plan)["status"], "ready_to_apply")
        self.assertEqual(box.plan_heal(**{**plan, "backtest": {"backtest_id": plan["backtest"]["backtest_id"]}})["status"], "ready_to_apply")

    def test_corporate_egress_is_never_a_strong_exclusion(self):
        box = raw_box()
        box.update_world_model(corporate_egress=["192.0.2.0/24"])
        noise = [{name: value for name, value in event(number, module="idp").items() if name in ("event.action", "source.ip")} for number in range(20)]
        self.assertEqual([item["evasion_safety"]["level"] for item in box.suggest_rule_tuning(RULE, noise)["suggestions"]], ["weak"])

    def test_reports_survive_a_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            box = AnalystBox(state_dir=folder)
            self.assertIn("No audit has run yet", box.engineering_document("siem"))
            audited = box.audit_rules(CATALOG, events=ORDINARY)
            box.audit_siem_health(events=clean(), as_of=AS_OF)
            self.assertEqual(read(folder, "detection-health.md"), audited["markdown"])
            self.assertTrue(read(folder, "siem-health.md").startswith("# SIEM health"))
            self.assertIn("Pillars measured: 2 of 5", read(folder, "soc-grade.md"))
            again = AnalystBox(state_dir=folder)
            self.assertEqual(again.engineering_document("detection"), audited["markdown"])
            self.assertEqual(again.soc_grade()["measured"], 2)
            self.assertEqual(again.status()["soc"]["grade"], again.soc_grade()["grade"])

    def test_a_damaged_report_file_does_not_stop_the_box(self):
        for text in ("{", "[]", '{"detection": 5}', '{"detection": {"grade": "A"}}'):
            with tempfile.TemporaryDirectory() as folder:
                with open(os.path.join(folder, "engineering.json"), "w", encoding="utf-8") as handle:
                    handle.write(text)
                self.assertIn("No audit has run yet", AnalystBox(state_dir=folder).engineering_document("detection"), text)

    def test_the_boxs_own_decisions_are_the_default(self):
        box = raw_box()
        box.decided = {str(number): "auto_close" for number in range(6)}
        report = box.audit_rules([RULE], alerts=[{"alert_id": str(number), "rule_id": "LOGIN-FAIL"} for number in range(6)])
        self.assertEqual(report["rules"][0]["status"], "noisy")

    def test_engineer_rules_picks_the_operation(self):
        box = raw_box()
        self.assertIn("rules", box.engineer_rules(rules=[RULE]))
        self.assertIn("checks", box.engineer_rules("validate", rule=RULE))
        self.assertIn("suggestions", box.engineer_rules("tune", rule=RULE, fp_rows=SCANNER))
        for call in (lambda: box.engineer_rules("deploy"), lambda: box.engineer_rules("validate", rules=[RULE]), lambda: box.engineer_rules("tune", rule=RULE), lambda: box.engineer_rules()):
            with self.assertRaises(BoxError):
                call()


class ServerTests(unittest.TestCase):
    def test_mcp_tools_resources_and_prompt(self):
        server = McpServer(raw_box())
        for name, arguments, key in (("audit_rules", {"rules": CATALOG, "events": ORDINARY}, "priority_fixes"), ("validate_rule", {"rule": RULE["query"]}, "checks"),
                                     ("suggest_rule_tuning", {"rule": RULE, "fp_rows": SCANNER, "tp_rows": ATTACKS}, "suggestions"), ("audit_siem_health", {"events": clean(), "as_of": AS_OF}, "issues")):
            answer = server.answer(rpc("tools/call", {"name": name, "arguments": arguments}))["result"]
            self.assertFalse(answer["isError"], answer)
            self.assertIn(key, answer["structuredContent"])
        for uri, title in (("analyst://detection-health", "- Catalog grade:"), ("analyst://siem-health", "- Pipeline grade:")):
            self.assertIn(title, server.read_resource({"uri": uri})["contents"][0]["text"])
        text = server.get_prompt({"name": "green-beret-standup", "arguments": {"focus": "mail"}})["messages"][0]["content"]["text"]
        for name in ("focus: mail", "soc_discover", "audit_siem_health", "audit_rules", "suggest_rule_tuning", "validate_rule", "plan_heal", "soc_grade"):
            self.assertIn(name, text)
        self.assertTrue(server.answer(rpc("tools/call", {"name": "audit_rules", "arguments": {"rules": []}}))["result"]["isError"])
        self.assertNotIn("engineer_rules", OPERATIONS)

    def test_http_routes(self):
        with serving(raw_box()) as server:
            for path, body, key in (("/v1/soc/rules/engineer", {"rules": CATALOG}, "priority_fixes"), ("/v1/soc/rules/engineer", {"mode": "audit", "rules": CATALOG}, "priority_fixes"),
                                    ("/v1/soc/rules/engineer", {"mode": "validate", "rule": RULE}, "checks"), ("/v1/soc/rules/engineer", {"mode": "tune", "rule": RULE, "fp_rows": SCANNER, "tp_rows": ATTACKS}, "suggestions"),
                                    ("/v1/soc/siem/health", {"events": clean(), "as_of": AS_OF}, "issues")):
                status, answer, _ = ask(server, "POST", path, body)
                self.assertEqual((status, key in answer), (200, True), answer)
            for path, body in (("/v1/soc/rules/engineer", {"mode": "deploy"}), ("/v1/soc/rules/engineer", {"nope": 1}), ("/v1/soc/rules/engineer", {"mode": "validate"}), ("/v1/soc/siem/health", {}),
                               ("/v1/soc/siem/health", {"sources": [{"name": "a"}], "as_of": "soon"})):
                status, answer, _ = ask(server, "POST", path, body)
                self.assertEqual((status, "error" in answer), (400, True), body)

    def test_openapi_stays_at_the_import_limit(self):
        with serving(raw_box()) as server:
            paths = ask(server, "GET", "/openapi.json")[1]["paths"]
            for path in ("/SKILL.md", "/v1/health"):
                self.assertEqual((ask(server, "GET", path)[0], path in paths), (200, False))
        operations = [item["operationId"] for methods in paths.values() for item in methods.values()]
        self.assertEqual(len(operations), 30)
        self.assertLessEqual({"engineerRules", "auditSiemHealth", "getStatus"}, set(operations))


class CliTests(unittest.TestCase):
    def test_everything_from_the_shell(self):
        with tempfile.TemporaryDirectory() as folder:
            files = {name: write_json(folder, f"{name}.json", value) for name, value in {
                "rules": CATALOG, "events": [*ORDINARY, *ATTACKS], "alerts": fired("NOISY", 6, "auto_close"), "decisions": fired("NOISY", 6, "auto_close"), "rule": RULE, "fp": [*SCANNER, *STRAYS], "tp": ATTACKS,
                "benign": ORDINARY, "sources": {"sources": [{"name": "idp", "last_event": AS_OF}, {"name": "dns", "enabled": False}]}}.items()}
            state = ("--state-dir", os.path.join(folder, "state"))
            code, out, _ = run_cli("soc", "engineer", "--rules", files["rules"], "--events", files["events"], "--alerts", files["alerts"], "--decisions", files["decisions"], "--sources", files["sources"],
                                   "--siem-health", "--as-of", AS_OF, "--contract", os.path.join(SAMPLE, "contract.md"), *state)
            self.assertEqual(code, 0)
            for text in ("# SIEM health", "# Detection health", "| DEAD | F | dead |", "SOC grade:", "detection-health.md"):
                self.assertIn(text, out)
            self.assertTrue(read(folder, "state", "siem-health.md").startswith("# SIEM health"))
            code, out, _ = run_cli("soc", "engineer", "--validate-rule", files["rule"], "--tp-rows", files["tp"], "--benign-rows", files["benign"], *state)
            self.assertEqual(code, 0)
            self.assertIn("passed, grade A", out)
            code, out, _ = run_cli("soc", "engineer", "--tune-rule", files["rule"], "--fp-rows", files["fp"], "--tp-rows", files["tp"], "--benign-rows", files["benign"], *state)
            self.assertEqual(code, 0)
            self.assertIn("ready to submit", out)
            code, out, _ = run_cli("soc", "engineer", "--tune-rule", files["rule"], "--fp-rows", files["fp"], "--tp-rows", files["tp"], "--json", *state)
            self.assertEqual(json.loads(out)["suggest_rule_tuning"]["suggestions"][0]["tp_preserved"], 100.0)

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as folder:
            state = ("--state-dir", folder)
            bad = write_json(folder, "bad.json", {"rule": {"query": "user.name!=root"}})
            same = write_json(folder, "same.json", [event(number) for number in range(9)])
            rule = write_json(folder, "rule.json", RULE)
            self.assertEqual(run_cli("soc", "engineer", "--validate-rule", bad, *state)[0], 1)
            self.assertEqual(run_cli("soc", "engineer", "--tune-rule", rule, "--fp-rows", same, "--tp-rows", same, *state)[0], 1)
            for arguments in ((), ("--tune-rule", rule), ("--siem-health",), ("--rules", os.path.join(folder, "none.json"))):
                code, _, err = run_cli("soc", "engineer", *arguments, *state)
                self.assertEqual((code, "error:" in err), (2, True), arguments)


if __name__ == "__main__":
    unittest.main()
