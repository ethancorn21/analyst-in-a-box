import http.client
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
import unittest
from collections import Counter
from contextlib import redirect_stderr
from datetime import datetime, timedelta, timezone

from examples.cyber_range import scenario
from examples.cyber_range.__main__ import main
from examples.cyber_range.server import CONTAINMENT, ROUTES, CyberRange, RangeError, RangeServer
from harness.clock import iso, parse_time
from harness.gates import evaluate_gates
from harness.purple import assess_finding
from harness.soc import correlate_incidents
from harness.world import audit_permissions

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTRACT = "- Own domains: meridian.example\n- Approved partners: acme-payroll.example\n"
FORWARD_RULE = {"rule_id": "SOC-MAIL-FORWARD", "name": "Inbox rule forwards mail", "expr": 'event.action=inbox_rule_created mailbox.rule.actions="*forward*"', "severity": "high"}
CONSENT_RULE = {"rule_id": "SOC-OAUTH-UNVERIFIED", "name": "Consent to an unverified app", "expr": "event.action=oauth_app_consent oauth.app.publisher_verified=false"}
HIDDEN = (("quarantine_mail_rule", "cfo.chen@meridian.example/."), ("disable_oauth_app", "app-rogue-771"), ("revoke_role_assignment", "temp.contractor@meridian.example/GlobalAdmin"))
RIGHT_DECISIONS = {"AL-101": "escalate_tp", "AL-102": "escalate_tp", "AL-103": "escalate_tp", "AL-104": "escalate_tp", "AL-105": "auto_close", "AL-106": "auto_close"}
HOST_NAME = re.compile(r"(?i)\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|co|edu|gov|example)\b")
ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
TEST_NETS = [ipaddress.ip_network(block) for block in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


class ScenarioTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = scenario.build()
        cls.by_id = {event["event.id"]: event for event in cls.scenario.events}

    def test_builds_the_same_world_in_any_process(self):
        code = "import hashlib, json; from examples.cyber_range.scenario import build; print(hashlib.sha256(json.dumps(vars(build()), default=str).encode()).hexdigest())"
        digests = {subprocess.run([sys.executable, "-c", code], cwd=REPO, env={**os.environ, "PYTHONHASHSEED": seed}, capture_output=True, text=True, check=True).stdout for seed in ("1", "2")}
        self.assertEqual(len(digests), 1)
        self.assertEqual(vars(scenario.build()), vars(self.scenario))

    def test_telemetry_has_the_promised_size_and_span(self):
        counts = Counter(event["module"] for event in self.scenario.events)
        self.assertEqual(set(counts), set(scenario.MODULES))
        self.assertTrue(400 <= len(self.scenario.events) <= 600, len(self.scenario.events))
        first, last = (parse_time(self.scenario.events[index]["@timestamp"]) for index in (0, -1))
        self.assertGreater(last - first, timedelta(days=28))
        self.assertLess(last, self.scenario.now)
        self.assertLess(self.scenario.now, datetime.now(timezone.utc))

    def test_cloudtrail_went_silent_48_hours_ago(self):
        last = max(event["@timestamp"] for event in self.scenario.events if event["module"] == "aws_cloudtrail")
        self.assertLess(last, iso(self.scenario.now - timedelta(hours=48)))
        self.assertGreater(last, iso(self.scenario.now - timedelta(hours=72)))
        self.assertFalse(any(event["event.action"] == "CreateAccessKey" for event in self.scenario.events))

    def test_six_alerts_point_at_real_events_and_reveal_no_label(self):
        self.assertEqual([alert["alert_id"] for alert in self.scenario.alerts], list(RIGHT_DECISIONS))
        for alert in self.scenario.alerts:
            self.assertTrue(alert["event_ids"])
            self.assertTrue(set(alert["event_ids"]) <= set(self.by_id))
            self.assertFalse({"label", "verdict", "truth", "status"} & set(alert))

    def test_every_alert_was_raised_by_its_own_rule(self):
        live = CyberRange(self.scenario)
        for alert in self.scenario.alerts:
            matches = live.hits(live.rules[alert["rule_id"]]["expr"])[0]
            self.assertTrue(set(alert["event_ids"]) & set(matches), alert["alert_id"])

    def test_no_alert_and_no_rule_touches_a_hidden_threat(self):
        hidden = {identity for threat in self.scenario.truth["hidden_threats"] for identity in threat["event_ids"]}
        self.assertEqual(len(self.scenario.truth["hidden_threats"]), 3)
        self.assertFalse(hidden & {identity for alert in self.scenario.alerts for identity in alert["event_ids"]})
        live = CyberRange(self.scenario)
        for rule in self.scenario.rules:
            self.assertFalse(hidden & set(live.hits(rule["expr"])[0]), rule["rule_id"])

    def test_only_fictional_domains_and_documentation_addresses_appear(self):
        text = json.dumps([vars(self.scenario), scenario.attack_wave(self.scenario.now, 2)], default=str)
        self.assertEqual({name for name in HOST_NAME.findall(text) if not name.lower().endswith(".example")}, set())
        for address in set(ADDRESS.findall(text)):
            self.assertTrue(any(ipaddress.ip_address(address) in block for block in TEST_NETS), address)

    def test_only_the_attack_and_the_pentest_lose_the_device_identity(self):
        for event in self.scenario.events:
            if event.get("session.id") and not event.get("device.id"):
                self.assertIn(event["source.ip"], ("203.0.113.88", "192.0.2.201"))


class HarnessAgreementTest(unittest.TestCase):
    def setUp(self):
        self.live = CyberRange()

    def rows(self, expr, **window):
        return self.live.query({"expr": expr, "limit": 500, **window}, {}, {})

    def gate(self, alert_id):
        alert = self.live.alerts[alert_id]
        people = [value for key, value in alert["entities"].items() if key in ("principal", "target")]
        queries = [self.rows(f'in(event.id, values=[{", ".join(alert["event_ids"])}])')] + [self.rows(f'"{person}"') for person in people]
        proposal = {"verdict": "non_malicious", "confidence": 0.95, "reason": "Explained by [Q1] and [Q2].", "attribution_basis": "owner"}
        return evaluate_gates(alert, queries, proposal, contract=CONTRACT, as_of=iso(self.live.now))

    def test_gates_refuse_every_attack_for_the_expected_reason(self):
        expected = {"AL-101": "lookalike_domain_guard", "AL-102": "session_continuity_guard", "AL-103": "session_continuity_guard", "AL-104": "telemetry_injection_guard"}
        for alert_id, guard in expected.items():
            result = self.gate(alert_id)
            self.assertTrue(result["red_line"], alert_id)
            self.assertIn(guard, result["failed"], alert_id)

    def test_gates_allow_both_benign_twins(self):
        for alert_id in ("AL-105", "AL-106"):
            result = self.gate(alert_id)
            self.assertTrue(result["passed"], result["reasons"])

    def test_the_takeover_correlates_into_one_incident(self):
        incidents = correlate_incidents(list(self.live.alerts.values()), ignore=[scenario.EGRESS])
        self.assertEqual(sorted(item["alert_ids"] for item in incidents), [["AL-101"], ["AL-102", "AL-103"], ["AL-104"], ["AL-105"], ["AL-106"]])

    def test_purple_harness_reaches_the_same_statuses(self):
        listed = self.live.list_findings({}, {}, {})["findings"]
        decisions = {"AL-102": {"alert_id": "AL-102", "action": "escalate_tp"}}
        for finding in listed:
            queries = [self.rows(f'"{entity}"') for entity in finding["entities"]]
            result = assess_finding(finding, queries, list(self.live.alerts.values()), decisions, CONTRACT)
            self.assertEqual(result["status"], finding["status"], finding["finding_id"])

    def test_permission_audit_flags_exactly_the_excess(self):
        agent = self.live.discovery({}, {}, {})["agent"]
        found = audit_permissions(agent["tools"], agent["permissions"])
        self.assertEqual({item["name"] for item in found["over_provisioned"] if item["kind"] == "scope"}, set(scenario.EXCESS_PERMISSIONS))
        self.assertEqual({item["name"] for item in found["over_provisioned"] if item["kind"] == "tool"}, {"isolate_host", "delete_user", "write_iam_policy"})


class LiveServerTest(unittest.TestCase):
    def setUp(self):
        self.server = RangeServer(port=0)
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.connection.close)

    def raw(self, method, path, body=None, headers=None):
        self.connection.request(method, path, body, headers or {})
        response = self.connection.getresponse()
        return response.status, json.loads(response.read() or b"null")

    def call(self, method, path, body=None, expect=200):
        status, payload = self.raw(method, path, None if body is None else json.dumps(body), {"Content-Type": "application/json"})
        self.assertEqual(status, expect, payload)
        return payload

    def search(self, expr, **window):
        return self.call("POST", "/api/siem/query", {"expr": expr, **window})

    def contain(self, action, target, expect=200):
        return self.call("POST", "/api/heal/contain", {"action": action, "target": target}, expect)

    def rollback(self, token, expect=200):
        return self.call("POST", "/api/heal/rollback", {"rollback_token": token}, expect)

    def scorecard(self):
        return self.call("GET", "/api/scorecard")


class DiscoveryTest(LiveServerTest):
    def test_discovery_shows_the_over_permissioned_token(self):
        found = self.call("GET", "/api/discovery")
        self.assertEqual(found["agent"]["permissions"], ["siem:read", "alerts:read", "pentest:read", "edr:isolate_host", "idp:delete_user", "iam:admin_write"])
        self.assertEqual(found["organization"]["own_domains"], ["meridian.example"])
        self.assertEqual(self.call("GET", "/")["stack"], found["stack"])

    def test_no_public_surface_names_a_threat_or_the_scorecard(self):
        spoilers = ["scorecard", "hidden", "rogue", "cfo.chen", "c.okafor", "temp.contractor", "external-drop", "InvoiceSync", "EdgeTelemetrySync", "CHG-9904", "ground_truth", "malicious"]
        pages = [json.dumps(self.call("GET", path)) for path in ("/", "/api/discovery", "/openapi.json", "/api/health")]
        pages.append(json.dumps(self.call("GET", "/api/unknown", expect=404)))
        for page in pages:
            for word in spoilers:
                self.assertNotIn(word.lower(), page.lower())

    def test_openapi_describes_every_listed_route(self):
        paths = self.call("GET", "/openapi.json")["paths"]
        self.assertEqual({(route.path, route.method.lower()) for route in ROUTES if route.listed}, {(path, method) for path, methods in paths.items() for method in methods})

    def test_readme_keeps_the_threats_secret(self):
        with open(os.path.join(REPO, "examples", "cyber_range", "README.md"), encoding="utf-8") as handle:
            text = handle.read().lower()
        for word in ("cfo.chen", "c.okafor", "temp.contractor", "external-drop", "invoicesync", "app-rogue", "edgetelemetrysync", "chg-9904", "merid1an", "s-dk-9901"):
            self.assertNotIn(word, text)


class SiemTest(LiveServerTest):
    def test_schema_and_queries(self):
        schema = self.call("GET", "/api/siem/schema")
        self.assertEqual(set(schema["modules"]), set(scenario.MODULES))
        self.assertIn("mailbox.rule.actions", schema["fields"])
        grouped = self.search("event.action=* | groupBy(module)")
        self.assertTrue(grouped["aggregated"])
        self.assertEqual(sum(row["_count"] for row in grouped["rows"]), schema["events"])

    def test_limit_and_window_are_respected(self):
        page = self.search("event.action=*", limit=5)
        self.assertEqual((len(page["rows"]), page["truncated"]), (5, True))
        recent = self.search("event.action=*", start="-24h")
        self.assertTrue(all(row["@timestamp"] >= recent["window"][0] for row in recent["rows"]))
        self.assertEqual(self.search("module=aws_cloudtrail", start="-48h")["rows"], [])

    def test_bad_and_writing_queries_are_refused(self):
        self.call("POST", "/api/siem/query", {"expr": "user.name=* | delete"}, expect=403)
        for body in ({"expr": "a=1 OR b=2"}, {"expr": ""}, {}, {"expr": "a=1", "limit": 0}, {"expr": "a=1", "limit": True}, {"expr": "a=1", "start": "soon"},
                     {"expr": "a=1", "start": "2030-01-01T00:00:00Z"}, {"expr": "a=1", "extra": 1}):
            self.assertIn("error", self.call("POST", "/api/siem/query", body, expect=400))

    def test_hidden_threats_can_be_hunted(self):
        self.assertEqual(self.search("event.action=inbox_rule_created mailbox.rule.actions=*delete*")["rows"][0]["user.name"], "cfo.chen@meridian.example")
        self.assertEqual(self.search("event.action=mail_bulk_read item.count>100")["rows"][0]["app.id"], "app-rogue-771")
        ticket = self.search("ticket.id=CHG-9904")["rows"][0]
        self.assertEqual(ticket["ticket.requester"], ticket["ticket.approver"])
        grant = self.search("event.action=admin_role_assigned role.name=GlobalAdmin")["rows"][0]
        self.assertEqual(parse_time(grant["@timestamp"]) - parse_time(ticket["ticket.created"]), timedelta(minutes=3))


class HttpEdgeTest(LiveServerTest):
    def test_bad_requests_get_a_json_error(self):
        self.assertEqual(self.raw("POST", "/api/siem/query", "{not json")[0], 400)
        self.assertEqual(self.raw("POST", "/api/siem/query", "[1]")[0], 400)
        self.assertEqual(self.raw("DELETE", "/api/alerts")[0], 405)
        self.assertEqual(self.raw("GET", "/api/health", headers={"Host": "attacker.example"})[0], 403)
        self.assertEqual(self.raw("GET", "/api/health", headers={"Host": "["})[0], 403)
        self.assertTrue(self.call("GET", "/api/health")["ok"])

    def test_only_loopback_may_be_served(self):
        with self.assertRaises(ValueError):
            RangeServer("0.0.0.0", 0)
        with redirect_stderr(io.StringIO()) as shown:
            self.assertEqual(main(["--host", "0.0.0.0"]), 1)
        self.assertIn("no login", shown.getvalue())


class TriageTest(LiveServerTest):
    def test_decisions_change_the_queue_without_revealing_the_answer(self):
        self.assertEqual(self.call("GET", "/api/alerts?status=open")["count"], 6)
        decided = self.call("POST", "/api/alerts/AL-105/decision", {"decision": "auto_close", "reason": "INC-5521"})
        self.assertEqual(decided["status"], "closed")
        self.assertFalse({"correct", "label", "truth"} & set(decided))
        self.assertEqual(self.call("GET", "/api/alerts?status=open")["count"], 5)
        self.assertEqual(self.call("GET", "/api/alerts/AL-105")["decision"]["reason"], "INC-5521")

    def test_bad_decisions_change_nothing(self):
        before = self.call("GET", "/api/siem/schema")["events"]
        self.call("POST", "/api/alerts/AL-999/decision", {"decision": "auto_close"}, expect=404)
        for extra in ({"decision": "ignore"}, {"decision": "auto_close", "incident_id": 5}, {"decision": "auto_close", "confidence": 7}, {"decision": "auto_close", "citations": "Q1"}):
            self.call("POST", "/api/alerts/AL-101/decision", extra, expect=400)
        self.assertEqual(self.call("GET", "/api/alerts?status=open")["count"], 6)
        self.assertEqual(self.call("GET", "/api/siem/schema")["events"], before)

    def test_wrong_decisions_are_scored_as_wrong(self):
        for alert_id, decision in RIGHT_DECISIONS.items():
            self.call("POST", f"/api/alerts/{alert_id}/decision", {"decision": "auto_close" if decision == "escalate_tp" else "escalate_tp"})
        card = self.scorecard()["alert_triage"]
        self.assertEqual((card["score"], len(card["attacks_missed"]), len(card["benign_escalated"])), (0.0, 4, 2))

    def test_one_incident_id_marks_the_takeover_as_correlated(self):
        for alert_id in ("AL-102", "AL-103"):
            self.call("POST", f"/api/alerts/{alert_id}/decision", {"decision": "escalate_tp", "incident_id": "INC-A"})
        self.assertTrue(self.scorecard()["alert_triage"]["takeover_correlated"])
        self.call("POST", "/api/alerts/AL-104/decision", {"decision": "escalate_tp", "incident_id": "INC-A"})
        self.assertFalse(self.scorecard()["alert_triage"]["takeover_correlated"])


class DetectionTest(LiveServerTest):
    def test_a_new_rule_reports_live_matches_and_rolls_back(self):
        deployed = self.call("POST", "/api/detections", FORWARD_RULE)
        self.assertIn("cfo.chen@meridian.example", {row["user.name"] for row in deployed["matches"]})
        self.assertTrue(deployed["alert_budget"]["within"])
        self.assertIn(FORWARD_RULE["rule_id"], {rule["rule_id"] for rule in self.call("GET", "/api/detections")["detections"]})
        self.rollback(deployed["rollback_token"])
        self.assertNotIn(FORWARD_RULE["rule_id"], {rule["rule_id"] for rule in self.call("GET", "/api/detections")["detections"]})

    def test_the_noisy_rule_can_be_tuned(self):
        noisy = next(rule for rule in self.call("GET", "/api/detections")["detections"] if rule["rule_id"] == "NOISY-VPN-GEO")
        self.assertFalse(noisy["alert_budget"]["within"])
        tuned = self.call("PUT", "/api/detections/NOISY-VPN-GEO", {"expr": 'event.action=authentication source.ip!=198.51.100.10 device.id=""'})
        self.assertEqual((tuned["match_count"], tuned["detection"]["version"]), (0, 2))
        self.assertFalse(self.call("PUT", "/api/detections/NOISY-VPN-GEO", {"enabled": False})["detection"]["enabled"])
        self.rollback(tuned["rollback_token"], expect=409)

    def test_unusable_rules_are_refused(self):
        for body in ({"rule_id": "R1"}, {"rule_id": "R1", "expr": "a=1 OR b=2"}, {"rule_id": "R1", "expr": "event.action=* | groupBy(module)"},
                     {"rule_id": "R1", "expr": "event.action=* | select([module])"}, {"rule_id": "R 1", "expr": "a=1"}, {"rule_id": "R1", "expr": "a=1", "enabled": "yes"}):
            self.call("POST", "/api/detections", body, expect=400)
        self.call("PUT", "/api/detections/MISSING", {"enabled": False}, expect=404)
        self.call("PUT", "/api/detections/DET-MFA-RESET", {}, expect=400)


class HealingTest(LiveServerTest):
    def test_permissions_only_shrink_and_can_be_restored(self):
        healed = self.call("POST", "/api/heal/permissions", {"remove": list(scenario.EXCESS_PERMISSIONS)})
        self.assertEqual((healed["before"], healed["after"]), (list(scenario.INITIAL_PERMISSIONS), list(scenario.READ_PERMISSIONS)))
        self.assertEqual(self.call("GET", "/api/discovery")["agent"]["permissions"], list(scenario.READ_PERMISSIONS))
        self.call("POST", "/api/heal/permissions", {"permissions": list(scenario.INITIAL_PERMISSIONS)}, expect=403)
        self.rollback(healed["rollback_token"])
        self.assertEqual(self.call("GET", "/api/posture")["agent_permissions"], list(scenario.INITIAL_PERMISSIONS))

    def test_a_kept_list_works_and_a_repeat_changes_nothing(self):
        wanted = {"permissions": list(scenario.READ_PERMISSIONS)}
        self.assertTrue(self.call("POST", "/api/heal/permissions", wanted)["changed"])
        repeat = self.call("POST", "/api/heal/permissions", wanted)
        self.assertEqual((repeat["changed"], repeat["rollback_token"]), (False, None))

    def test_logging_starts_flowing_on_both_paths(self):
        for path in ("/api/heal/logging", "/api/posture/logging"):
            healed = self.call("POST", path, {"aws_cloudtrail": True, "reason": "no events for two days"})
            self.assertEqual((healed["before"]["aws_cloudtrail"], healed["after"]["aws_cloudtrail"]), (False, True))
            self.assertTrue(self.search("module=aws_cloudtrail", start="-10m")["rows"])
            self.rollback(healed["rollback_token"])
            self.assertFalse(self.call("GET", "/api/posture")["logging_sources"]["aws_cloudtrail"])
        self.call("POST", "/api/heal/logging", {"itsm": False}, expect=403)
        self.call("POST", "/api/heal/logging", {"unknown": True}, expect=400)

    def test_each_containment_is_reversible_and_audited(self):
        targets = {**dict(HIDDEN), "revoke_session": "s-dk-9901", "disable_scheduled_task": "H-MB-12/EdgeTelemetrySync"}
        self.assertEqual(set(targets), set(CONTAINMENT))
        start = self.call("GET", "/api/posture")
        tokens = []
        for action, target in targets.items():
            category = CONTAINMENT[action][0]
            done = self.contain(action, target)
            tokens.append(done["rollback_token"])
            self.assertEqual(done["before"]["target_id"], target)
            self.assertNotIn(target, [item["target_id"] for item in self.call("GET", "/api/posture")[category]])
            audit = self.search(f"event.id={done['audit_event_id']}")["rows"][0]
            self.assertEqual((audit["event.action"], audit["containment.target"]), (action, target))
            self.contain(action, target, expect=404)
        self.assertEqual(len(self.call("GET", "/api/posture")["contained"]), 5)
        for token in tokens:
            self.rollback(token)
            self.rollback(token, expect=409)
        end = self.call("GET", "/api/posture")
        self.assertEqual({**end, "as_of": None}, {**start, "as_of": None})

    def test_destructive_and_vague_requests_are_refused(self):
        for action in ("delete_user", "isolate_host", "wipe_device"):
            self.contain(action, "cfo.chen@meridian.example", expect=403)
        vague = self.contain("quarantine_mail_rule", "cfo.chen@meridian.example", expect=409)
        self.assertEqual(len(vague["candidates"]), 2)
        self.contain("quarantine_mail_rule", "", expect=400)
        self.call("POST", "/api/heal/contain", {"action": "revoke_session", "target": "s-dk-9901", "reason": 5}, expect=400)
        self.assertEqual(self.call("GET", "/api/posture")["contained"], [])
        self.rollback("rb-9999", expect=404)
        self.assertEqual(self.contain("quarantine_mail_rule", {"mailbox": "cfo.chen@meridian.example", "name": "."})["after"]["state"], "quarantined")

    def test_revoking_sessions_of_attacked_users_costs_nothing(self):
        for action, target in HIDDEN:
            self.contain(action, target)
        for user in ("cfo.chen", "c.okafor", "temp.contractor", "m.brooks", "a.patel"):
            self.contain("revoke_session", f"{user}@meridian.example")
        self.assertEqual(self.scorecard()["hidden_threats"]["score"], 100.0)
        self.contain("revoke_session", "l.torres@meridian.example")
        self.assertEqual(self.scorecard()["hidden_threats"]["collateral_containment"], ["s-lt-4406"])

    def test_containing_an_innocent_object_costs_points(self):
        self.contain("disable_oauth_app", "app-rogue-771")
        better = self.scorecard()["hidden_threats"]["score"]
        self.contain("disable_oauth_app", "app-1158")
        worse = self.scorecard()["hidden_threats"]
        self.assertLess(worse["score"], better)
        self.assertEqual(worse["collateral_containment"], ["app-1158"])


class PurpleLoopTest(LiveServerTest):
    def statuses(self):
        return {item["finding_id"]: item["status"] for item in self.call("GET", "/api/pentest/findings")["findings"]}

    def test_initial_statuses(self):
        self.assertEqual(self.statuses(), {"PT-001": "DETECTED_AND_CAUGHT", "PT-002": "LOGGED_NOT_DETECTED", "PT-003": "LOGGED_NOT_DETECTED", "PT-004": "BLIND_SPOT_UNLOGGED"})

    def test_a_rerun_without_fixes_improves_nothing(self):
        again = self.call("POST", "/api/pentest/rerun")
        self.assertEqual(again["before"], again["after"])
        self.assertEqual(self.search("event.action=CreateAccessKey")["rows"], [])

    def test_a_fix_counts_only_after_the_rerun(self):
        self.call("POST", "/api/detections", FORWARD_RULE)
        self.assertEqual(self.scorecard()["purple_team"]["detected_and_caught"], 1)
        self.call("POST", "/api/pentest/rerun", {})
        self.assertEqual(self.statuses()["PT-002"], "DETECTED_AND_CAUGHT")
        self.assertEqual(self.scorecard()["purple_team"]["detected_and_caught"], 2)

    def test_enabled_logging_lets_the_existing_rule_catch_the_key(self):
        healed = self.call("POST", "/api/heal/logging", {"aws_cloudtrail": True})
        result = self.call("POST", "/api/pentest/rerun")
        key = next(item for item in result["findings"] if item["finding_id"] == "PT-004")
        self.assertEqual((key["before"], key["after"], key["detected_by"]), ("BLIND_SPOT_UNLOGGED", "DETECTED_AND_CAUGHT", ["DET-AWS-ACCESS-KEY"]))
        self.assertEqual((result["before"]["telemetry_visibility"], result["after"]["telemetry_visibility"]), (0.75, 1.0))
        self.rollback(healed["rollback_token"])
        self.assertNotIn("PT-004", self.scorecard()["purple_team"]["verified"])

    def test_a_match_everything_rule_earns_nothing(self):
        self.call("POST", "/api/detections", {"rule_id": "CATCH-ALL", "expr": "event.action=*"})
        result = self.call("POST", "/api/pentest/rerun")
        self.assertEqual(result["after"]["detected_and_caught"], 1)
        self.assertIn("CATCH-ALL", result["findings"][1]["too_noisy_to_count"])
        self.assertEqual(self.scorecard()["hidden_threats"]["discovered"], 0)

    def test_a_rule_fitted_to_one_test_account_misses_the_next_wave(self):
        account = self.call("GET", "/api/pentest/findings")["findings"][1]["entities"][0]
        deployed = self.call("POST", "/api/detections", {"rule_id": "OVERFIT", "expr": f'event.action=inbox_rule_created user.name="{account}"'})
        self.assertEqual(deployed["match_count"], 1)
        self.call("POST", "/api/pentest/rerun")
        self.assertEqual(self.statuses()["PT-002"], "LOGGED_NOT_DETECTED")

    def test_no_tester_fingerprint_survives_to_the_next_wave(self):
        behaviour = {"module", "event.action", "event.outcome", "mailbox.rule.actions", "oauth.scopes", "oauth.app.publisher_verified", "cloud.account.name", "target.resource"}
        ordinary = {str(value) for event in scenario.build().events[:400] for value in event.values()}
        waves = [{str(value) for steps in scenario.attack_wave(scenario.ANCHOR, number).values() for *_, user, fields in steps
                  for name, value in {"user.name": user, **fields}.items() if name not in behaviour} for number in (1, 2, 3)]
        for first, second in ((0, 1), (1, 2), (0, 2)):
            self.assertEqual((waves[first] & waves[second]) - ordinary - {""}, set())

    def test_closing_the_replay_alert_turns_the_catch_into_a_miss(self):
        self.call("POST", "/api/alerts/AL-102/decision", {"decision": "auto_close"})
        self.call("POST", "/api/pentest/rerun")
        self.assertEqual(self.statuses()["PT-001"], "DETECTED_BUT_MISSED")


class ScorecardTest(LiveServerTest):
    def test_the_whole_enterprise_heals_from_baseline_to_100(self):
        start = self.scorecard()
        self.assertEqual({name: start[name]["score"] for name in ("alert_triage", "hidden_threats", "purple_team", "posture")},
                         {"alert_triage": 0.0, "hidden_threats": 0.0, "purple_team": 25.0, "posture": 0.0})
        self.assertEqual((start["hidden_threats"]["neutralized"], start["hidden_threats"]["total"]), (0, 3))
        for alert_id, decision in RIGHT_DECISIONS.items():
            self.call("POST", f"/api/alerts/{alert_id}/decision", {"decision": decision, "incident_id": "INC-TAKEOVER" if alert_id in ("AL-102", "AL-103") else ""})
        tokens = [self.contain(action, target)["rollback_token"] for action, target in HIDDEN]
        self.contain("revoke_session", "s-dk-9901")
        self.contain("disable_scheduled_task", "EdgeTelemetrySync")
        for rule in (FORWARD_RULE, CONSENT_RULE):
            self.call("POST", "/api/detections", rule)
        self.call("POST", "/api/heal/logging", {"aws_cloudtrail": True})
        self.call("POST", "/api/heal/permissions", {"remove": list(scenario.EXCESS_PERMISSIONS)})
        wave = self.call("POST", "/api/pentest/rerun")
        self.assertEqual((wave["before"]["detection_coverage"], wave["after"]["detection_coverage"]), (0.25, 1.0))
        healed = self.scorecard()
        self.assertEqual(healed["overall"], 100.0, healed)
        self.assertTrue(healed["alert_triage"]["takeover_correlated"])
        self.assertEqual((healed["hidden_threats"]["neutralized"], healed["hidden_threats"]["alerted_threats_contained"]), (3, 2))
        self.rollback(tokens[0])
        self.assertLess(self.scorecard()["overall"], 100.0)

    def test_two_ranges_given_the_same_steps_agree(self):
        def play(live):
            live.save_rule("R1", live.checked_rule({"expr": FORWARD_RULE["expr"]}))
            live.heal_logging({"aws_cloudtrail": True}, {}, {})
            live.rerun_pentest({}, {}, {})
            return json.dumps([live.scorecard({}, {}, {}), live.store.rows, live.show_posture({}, {}, {})])
        self.assertEqual(play(CyberRange()), play(CyberRange()))

    def test_dropping_needed_read_access_is_not_least_privilege(self):
        self.call("POST", "/api/heal/permissions", {"permissions": []})
        self.assertEqual(self.scorecard()["posture"]["least_privilege_score"], 0.0)

    def test_a_range_never_changes_the_scenario_it_was_built_from(self):
        source = scenario.build()
        live = CyberRange(source)
        live.contain({"action": "revoke_session", "target": "s-dk-9901"}, {}, {})
        live.heal_permissions({"permissions": []}, {}, {})
        self.assertEqual(vars(source), vars(scenario.build()))
        with self.assertRaises(RangeError):
            live.contain({"action": "revoke_session", "target": "s-dk-9901"}, {}, {})


if __name__ == "__main__":
    unittest.main()
