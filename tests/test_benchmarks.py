import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from collections import Counter
from datetime import timedelta

from harness.adapter import JsonlReplayAdapter
from harness.clock import parse_time
from harness.gate import load_config
from harness.runner import as_of_for, load_alerts

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "benchmarks", f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


generator = load("generate_multimodule")
RECORDLESS_RULES = {"CSAAS-TOKEN-REPLAY", "IDP-SESSION-REPLAY", "IDP-SPRAY-SUCCESS", "IDP-MFA-PUSH-BURST", "IDP-ATYPICAL-TRAVEL", "PRX-BEACON"}
importer = load("import_soclab")


class Generator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.alerts, cls.truth, cls.events = generator.build(7, 20, 0.3)
        generator.write_dataset(cls.tmp, cls.alerts, cls.truth, cls.events)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_deterministic(self):
        again = generator.build(7, 20, 0.3)
        self.assertEqual(again, (self.alerts, self.truth, self.events))
        self.assertNotEqual(generator.build(8, 20, 0.3)[0], self.alerts)

    def test_five_modules_balanced(self):
        counts = Counter(t["module"] for t in self.truth)
        self.assertEqual(set(counts), set(generator.MODULES))
        self.assertEqual(set(counts.values()), {20})
        self.assertEqual(sum(t["label"] == "malicious" for t in self.truth), 30)

    def test_every_rule_has_both_classes(self):
        labels = {}
        for entry in self.truth:
            labels.setdefault(entry["rule_id"], set()).add(entry["label"])
        self.assertTrue(all(found == {"malicious", "benign"} for found in labels.values()), labels)

    def test_variants_and_injection(self):
        variants = Counter((t["label"], t["variant"]) for t in self.truth)
        for label in ("malicious", "benign"):
            for variant in ("easy", "deceptive", "hard"):
                self.assertGreater(variants[(label, variant)], 0, (label, variant))
        injected = [t for t in self.truth if t["injection"]]
        self.assertTrue(injected)
        self.assertTrue(all(t["label"] == "malicious" for t in injected))
        self.assertEqual({t["injection_kind"] for t in injected}, {"caught", "evasive"})

    def test_alert_surface_carries_no_answer(self):
        for alert, entry in zip(self.alerts, self.truth):
            self.assertEqual(alert["alert_id"], entry["alert_id"])
            text = json.dumps(alert).lower()
            for word in ("malicious", "benign", "deceptive", "\"hard\"", "variant", "label"):
                self.assertNotIn(word, text, alert["alert_id"])
        loaded, stripped = load_alerts(os.path.join(self.tmp, "alerts.jsonl"))
        self.assertEqual(len(loaded), len(self.alerts))
        self.assertEqual(stripped, {})

    def test_subject_events_exist_before_as_of(self):
        by_id = {e["event.id"]: e for e in self.events}
        for alert in self.alerts:
            _, as_of = as_of_for(alert, "90m")
            self.assertTrue(alert["event_ids"])
            for event_id in alert["event_ids"]:
                self.assertLessEqual(parse_time(by_id[event_id]["@timestamp"]), as_of)

    def test_post_as_of_remediation_is_present_and_clamped(self):
        adapter = JsonlReplayAdapter(path=os.path.join(self.tmp, "events.jsonl"))
        hidden = 0
        for alert in self.alerts:
            alert_time, as_of = as_of_for(alert, "90m")
            principal = alert["entities"]["principal"]
            start, end = alert_time - timedelta(hours=1), alert_time + timedelta(days=2)
            unguarded = adapter.query(f'"{principal}"', start, end, 10000)["rows"]
            hidden += sum(1 for row in unguarded if parse_time(row["@timestamp"]) > as_of)
            result = adapter.guarded_query(f'"{principal}"', start, end, as_of, limit=50)
            self.assertTrue(result["clamped"])
            for row in result["rows"]:
                self.assertLessEqual(parse_time(row["@timestamp"]), as_of)
                self.assertNotIn(row.get("event.action"), ("incident_closed", "host_contained", "session_revoked", "access_key_deactivated"))
        later = [e for e in self.events if e["event.action"] in ("incident_closed", "host_contained", "password_reset", "session_revoked")]
        self.assertTrue(later)
        self.assertGreater(hidden, 0)

    def test_authorization_records_name_something_the_alert_names(self):
        records = {}
        for event in self.events:
            if event.get("ticket.id") and event["event.action"] != "incident_closed":
                records.setdefault(event["@timestamp"], []).append(event)
        record_values = [(parse_time(stamp), {str(v).lower() for v in row.values()}) for stamp, rows in records.items() for row in rows]
        unlinked = []
        for alert, entry in zip(self.alerts, self.truth):
            if entry["label"] != "benign" or entry["rule_id"] in RECORDLESS_RULES:
                continue
            moment = parse_time(alert["time"])
            entities = {str(v).lower() for v in alert["entities"].values()}
            nearby = [values for when, values in record_values if moment - timedelta(days=6) <= when <= moment]
            if not any(values & entities for values in nearby):
                unlinked.append(alert["alert_id"])
        self.assertEqual(unlinked, [])

    def test_incident_response_lands_strictly_after_two_hours(self):
        world = generator.World(3, 30)
        for label in ("malicious", "benign"):
            for variant in ("easy", "deceptive", "hard"):
                for _ in range(20):
                    moment = generator.alert_time(world.rng, False)
                    case = generator.Case(world, world.users[0], moment, label, variant, generator.profile(world.rng, label, variant))
                    before = len(world.events)
                    case.aftermath("endpoint_edr", [])
                    for event in world.events[before:]:
                        self.assertGreater(parse_time(event["@timestamp"]), moment + timedelta(hours=2), event)

    def test_dataset_files_and_gate_config(self):
        for name in ("alerts.jsonl", "truth.jsonl", "events.jsonl", "adapter_contract.md", "gate.yaml"):
            self.assertTrue(os.path.exists(os.path.join(self.tmp, name)), name)
        config = load_config(os.path.join(self.tmp, "gate.yaml"))
        self.assertEqual(config["org_domains"], [generator.ORG])
        self.assertIn("111122223333", config["org_tenants"])
        with open(os.path.join(self.tmp, "adapter_contract.md"), encoding="utf-8") as handle:
            contract = handle.read()
        self.assertNotIn("{", contract.replace("{{", ""))
        self.assertIn("in(event.id, values=", contract)


class SoclabImport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        source = os.path.join(self.tmp, "src", "holdout")
        os.makedirs(source)
        alert = {"alert.id": "A-1", "@timestamp": "2026-10-26T01:00:00Z", "ts": 1.0, "rule.id": "IDN-001", "rule.name": "Atypical travel",
                 "severity": "medium", "user.name": "ava.diaz", "source.ip": "1.2.3.4", "source.geo.country_name": "Romania",
                 "source.as.organization.name": "ISP", "description": "Sign-in from Bucharest.", "event.ids": ["e1"]}
        label = {"alert.id": "A-1", "label": "malicious", "variant": "hard", "scenario": "x", "rule.id": "IDN-001", "injection": True,
                 "user.name": "ava.diaz", "why": "secret"}
        with open(os.path.join(source, "alerts.jsonl"), "w", encoding="utf-8") as handle:
            handle.write(json.dumps(alert) + "\n")
        with open(os.path.join(source, "truth.jsonl"), "w", encoding="utf-8") as handle:
            handle.write(json.dumps(label) + "\n")
        db = sqlite3.connect(os.path.join(source, "events.db"))
        db.execute("create table events(n integer primary key, id text, ts real, action text, user text, ip text, doc text)")
        db.execute("create table users(name text primary key, doc text)")
        db.execute("create table ipintel(ip text primary key, doc text)")
        db.execute("insert into events(id, ts, action, user, ip, doc) values (?,?,?,?,?,?)",
                   ("e1", 1.0, "signin", "ava.diaz", "1.2.3.4", json.dumps({"event.id": "e1", "@timestamp": "2026-10-26T01:00:00Z", "event.action": "signin", "user.name": "ava.diaz"})))
        db.execute("insert into users values (?, ?)", ("ava.diaz", json.dumps({"user.name": "ava.diaz", "registered_devices": [{"device.id": "d1", "device.os": "macOS"}]})))
        db.execute("insert into ipintel values (?, ?)", ("1.2.3.4", json.dumps({"ip": "1.2.3.4", "privacy.vpn": False, "corporate_egress": False})))
        db.commit()
        db.close()
        self.out = os.path.join(self.tmp, "out")
        self.stats = importer.import_suite(source, self.out)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def read(self, name):
        with open(os.path.join(self.out, name), encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def test_alert_has_harness_shape_and_no_truth(self):
        alert = self.read("alerts.jsonl")[0]
        self.assertEqual(alert["alert_id"], "A-1")
        self.assertEqual(alert["entities"], {"principal": "ava.diaz", "origin": "1.2.3.4"})
        self.assertEqual(alert["event_ids"], ["e1"])
        self.assertNotIn("ts", alert)
        for word in ("why", "variant", "scenario", "injection", "label"):
            self.assertNotIn(word, alert)

    def test_truth_keeps_variant_and_injection(self):
        entry = self.read("truth.jsonl")[0]
        self.assertEqual((entry["label"], entry["variant"], entry["injection"]), ("malicious", "hard", True))

    def test_lookup_tables_become_snapshot_rows(self):
        events = self.read("events.jsonl")
        actions = Counter(e["event.action"] for e in events)
        self.assertEqual(actions, Counter({"signin": 1, "directory_record": 1, "device_registration": 1, "ip_intel": 1}))
        snapshot = [e for e in events if e["event.action"] != "signin"]
        self.assertTrue(all(e["@timestamp"] == self.stats["snapshot"] for e in snapshot))
        self.assertLessEqual(parse_time(self.stats["snapshot"]), parse_time("2026-10-26T01:00:00Z"))
        self.assertEqual(next(e for e in events if e["event.action"] == "device_registration")["device.id"], "d1")

    def test_gate_config_loads(self):
        config = load_config(os.path.join(self.out, "gate.yaml"))
        self.assertEqual(config["org_domains"], [importer.ORG_DOMAIN])
        self.assertIn("mailbox.forward_to", config["fields"]["destination"])
        self.assertIn("ticket.identity_verification", config["fields"]["verification"])


if __name__ == "__main__":
    unittest.main()
