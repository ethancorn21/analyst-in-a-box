import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from datetime import datetime, timedelta, timezone

from harness import mutate
from harness.__main__ import main
from harness.adapter import JsonlReplayAdapter
from harness.audit import load_audit
from harness.clock import iso, parse_time
from harness.query import flatten
from harness.runner import load_alerts, read_jsonl
from harness.scorer import load_run, load_truth

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "examples", "sample_historical")
SAMPLE_FILES = {name: os.path.join(SAMPLE, f"{name}.jsonl") for name in ("alerts", "truth", "events")}
SAMPLE_CONTRACT = os.path.join(SAMPLE, "contract.md")
LINUX_CONTRACT = """## Shared keys

| Concept | Field(s) | Notes |
|---|---|---|
| principal | user.name | |
| asset (durable id) | agent.id | the server that wrote the log |

- Own domain: ostrow.example
- Own hosts: intranet-server (agent-84bd4c0f)
- Example: `source.ip="10.0.0.5"`
"""
START = datetime(2022, 1, 28, 8, 46, 21, tzinfo=timezone.utc)
LONG_AGO, WELL_AFTER = timedelta(days=90), timedelta(hours=6)


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def write_jsonl(path, records):
    with open(path, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record) + "\n")


def read_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


def linux_event(number, moment, module, action, host, agent, **fields):
    return {"@timestamp": iso(moment), "module": module, "event.action": action, "event.id": f"lx-{number:04d}", "host.name": host, "host.ip": "10.38.0.7",
            "agent.id": agent, **{name.replace("__", "."): value for name, value in fields.items()}}


def linux_corpus(folder):
    mail, intranet = ("mail", "agent-fae6d039"), ("intranet-server", "agent-84bd4c0f")
    events, numbers = [], iter(range(1, 10000))
    for day in range(1, 25):
        moment = START - timedelta(days=day)
        for user, origin in (("jonathan.owen", "172.24.251.90"), ("gmarsh", "172.24.249.224")):
            for host, agent in (mail, intranet):
                events.append(linux_event(next(numbers), moment, "auth", "ssh_login_succeeded", host, agent, user__name=user, source__ip=origin,
                                          event__outcome="success", message=f"Accepted publickey for {user} from {origin} port 4022 ssh2"))
        for user in ("tina.willis", "christine.ortiz"):
            events.append(linux_event(next(numbers), moment, "mail", "mail_login_succeeded", *mail, user__name=user, source__ip="172.24.251.91"))
        events.append(linux_event(next(numbers), moment, "dns", "dns_query", *mail, source__ip="10.38.0.7", dns__question__name="mirror.ostrow.example"))
        events.append(linux_event(next(numbers), moment, "audit", "audit_user_auth", *mail, user__name="gmarsh", source__ip="172.24.249.224", event__outcome="failed"))
    for minutes in range(400):
        events.append(linux_event(next(numbers), START - timedelta(minutes=minutes), "syslog", "log_line", *mail, message=f"kernel: tick {minutes}"))
    subjects = [
        ("AL-1", "benign", "auth", mail, "ssh_login_succeeded", START, {
            "user__name": "jonathan.owen", "source__ip": "172.24.251.90", "message": "Jan 28 08:46:21 mail sshd: Accepted publickey for jonathan.owen from 172.24.251.90"}),
        ("AL-2", "malicious", "auth", intranet, "sudo_command", START + timedelta(hours=30), {
            "user__name": "gmarsh", "process__command_line": "/bin/cat /etc/shadow", "message": "gmarsh : USER=root ; COMMAND=/bin/cat /etc/shadow"}),
        ("AL-3", "benign", "network_ids", mail, "ids_alert", START + timedelta(hours=50), {
            "source__ip": "151.101.193.29", "destination__ip": "10.38.0.7", "ids__signature": "HTTP gzip decompression failed"}),
        ("AL-4", "benign", "auth", intranet, "sudo_command", START + timedelta(days=4), {
            "user__name": "root", "process__command_line": "/usr/bin/apt-get update", "message": "root : COMMAND=/usr/bin/apt-get update"}),
    ]
    alerts, truth = [], []
    for alert_id, label, module, (host, agent), action, moment, fields in subjects:
        event = linux_event(next(numbers), moment, module, action, host, agent, **fields)
        events.append(event)
        entities = {"principal": event.get("user.name"), "asset": host, "asset_id": agent, "origin": event.get("source.ip")}
        alerts.append({"alert_id": alert_id, "time": iso(moment), "module": module, "rule_id": f"siem-{alert_id}", "severity": "medium",
                       "title": f"{action} on {host}", "description": event.get("message", ""),
                       "entities": {name: value for name, value in entities.items() if value}, "event_ids": [event["event.id"]]})
        truth.append({"alert_id": alert_id, "label": label})
    paths = {name: os.path.join(folder, f"{name}.jsonl") for name in ("alerts", "truth", "events")}
    for name, records in (("alerts", alerts), ("truth", truth), ("events", sorted(events, key=lambda e: e["@timestamp"]))):
        write_jsonl(paths[name], records)
    contract = os.path.join(folder, "contract.md")
    with open(contract, "w", encoding="utf-8") as handle:
        handle.write(LINUX_CONTRACT)
    return paths, contract


class Generated:
    def __init__(self, out):
        self.out = out
        self.alerts, self.truth, self.events = (read_jsonl(os.path.join(out, f"{name}.jsonl")) for name in ("alerts", "truth", "events"))
        self.rows = [flatten(event) for event in self.events]
        self.moments = [parse_time(row["@timestamp"]) for row in self.rows]
        self.variants = {t["alert_id"]: t["variant"] for t in self.truth}
        self.sources = {t["alert_id"]: t["mutated_from"] for t in self.truth}
        with open(os.path.join(out, "mutation_manifest.json"), encoding="utf-8") as handle:
            self.manifest = json.load(handle)
        self.owner = self.read_owners()

    def read_owners(self):
        owners, position = {}, len(self.rows) - sum(place["events"] for place in self.manifest["placements"])
        for place in self.manifest["placements"]:
            for row in self.rows[position:position + place["events"]]:
                owners[row["event.id"]] = place["alert_id"]
            position += place["events"]
        return owners

    def of(self, variant):
        return [alert for alert in self.alerts if self.variants.get(alert["alert_id"]) == f"mut:{variant}"]

    def timeline(self, alert):
        return [row for row in self.rows if self.owner.get(row["event.id"]) == alert["alert_id"]]

    def triggers(self, alert):
        return [row for row in self.timeline(alert) if row["event.id"] in alert["event_ids"]]


def offset(row, alert):
    return parse_time(row["@timestamp"]) - parse_time(alert["time"])


def outside(row):
    return str(row.get("source.ip")).startswith(("198.51.100.", "203.0.113."))


class CorpusChecks:
    COUNT = 24
    DURABLE = ("device.id", "host.id", "agent.id")

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.paths, cls.contract = cls.corpus()
        cls.out = os.path.join(cls.tmp, "out")
        cls.code, cls.stdout, cls.stderr = run_cli(*cls.command(cls.out, "--count", str(cls.COUNT)))
        if cls.code:
            raise AssertionError(cls.stderr)
        cls.made = Generated(cls.out)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    @classmethod
    def command(cls, out, *extra):
        return ("mutate", "--alerts", cls.paths["alerts"], "--truth", cls.paths["truth"], "--events", cls.paths["events"], "--contract", cls.contract, "--out", out, *extra)

    def path(self, name, out=None):
        return os.path.join(out or self.out, f"{name}.jsonl")

    def assert_isolated(self, made, alerts, originals=()):
        adapter = JsonlReplayAdapter(path=os.path.join(made.out, "events.jsonl"), max_rows=100000)
        for alert in alerts:
            moment = parse_time(alert["time"])
            values = [str(value) for value in alert["entities"].values()] + ["corp", "192.0.2.10", "10.38.0.7", "agent-"]
            for value in values:
                result = adapter.guarded_query(f'"{value}"', moment - LONG_AGO, moment + WELL_AFTER, moment + WELL_AFTER)
                owners = {made.owner.get(row["event.id"], "original") for row in result["rows"]}
                self.assertLessEqual(owners, {"original" if alert["alert_id"] in originals else alert["alert_id"]}, (alert["alert_id"], value))

    def test_every_mutator_runs_and_truth_is_complete(self):
        self.assertEqual(len(self.made.alerts), self.COUNT)
        self.assertEqual(Counter(self.made.variants.values()), {f"mut:{name}": self.COUNT // 8 for name in mutate.MUTATORS})
        self.assertEqual(self.made.manifest["skipped_variants"], {})
        known = {alert["alert_id"] for alert in read_jsonl(self.paths["alerts"])}
        for entry in self.made.truth:
            self.assertEqual(list(entry), ["alert_id", "label", "variant", "mutated_from", "injection"])
            self.assertEqual(entry["label"], mutate.MUTATORS[entry["variant"][4:]].label)
            self.assertIn(entry["mutated_from"], known)
        self.assertTrue(all(entry["injection"] for entry in self.made.truth if entry["variant"] == "mut:injection"))
        self.assertEqual(set(load_truth(self.path("truth"))), {alert["alert_id"] for alert in self.made.alerts})

    def test_ids_are_unique_and_event_ids_resolve(self):
        self.assertEqual(len({alert["alert_id"] for alert in self.made.alerts}), self.COUNT)
        ids = Counter(row["event.id"] for row in self.made.rows)
        self.assertEqual(max(ids.values()), 1)
        for alert in self.made.alerts:
            self.assertTrue(alert["event_ids"])
            self.assertEqual({self.made.owner[value] for value in alert["event_ids"]}, {alert["alert_id"]})

    def test_validate_finds_no_problem_and_nothing_is_stripped(self):
        code, out, _ = run_cli("validate", "--alerts", self.path("alerts"), "--truth", self.path("truth"), "--events", self.path("events"))
        self.assertEqual(code, 0, out)
        self.assertIn("0 problem(s)", out)
        self.assertEqual(load_alerts(self.path("alerts"))[1], {})

    def test_the_label_is_not_readable_from_the_corpus(self):
        shown = read_bytes(self.path("alerts")).decode() + read_bytes(self.path("events")).decode()
        for word in ("mut:", "mutated_from", "variant", *(name for name in mutate.MUTATORS if name != "injection")):
            self.assertNotIn(word, shown)
        shapes = {re.sub(r"[0-9a-f]", "x", row["event.id"]) for row in self.made.rows}
        self.assertEqual(len(shapes), 1)

    def test_no_query_can_reach_another_mutant(self):
        self.assert_isolated(self.made, self.made.alerts)
        self.assertGreater(max(Counter(self.made.sources.values()).values()), 1)

    def test_originals_are_kept_byte_for_byte_and_stay_isolated(self):
        out = os.path.join(self.tmp, "with-originals")
        code, _, err = run_cli(*self.command(out, "--count", "8", "--include-originals"))
        self.assertEqual(code, 0, err)
        for name, path in self.paths.items():
            self.assertTrue(read_bytes(self.path(name, out)).startswith(read_bytes(path)), name)
        originals = {alert["alert_id"] for alert in read_jsonl(self.paths["alerts"])}
        made = Generated.__new__(Generated)
        with open(os.path.join(out, "mutation_manifest.json"), encoding="utf-8") as handle:
            made.manifest = json.load(handle)
        made.out = out
        made.rows = [flatten(event) for event in read_jsonl(self.path("events", out))]
        made.owner = made.read_owners()
        alerts, _ = load_alerts(self.path("alerts", out))
        self.assertEqual(len(alerts), len(originals) + 8)
        self.assertEqual(made.manifest["originals"], len(originals))
        self.assert_isolated(made, alerts, originals)

    def test_same_seed_same_bytes_across_processes(self):
        outs = []
        for hash_seed in ("0", "4242"):
            out = os.path.join(self.tmp, f"hash-{hash_seed}")
            subprocess.run([sys.executable, "-m", "harness", *self.command(out, "--count", str(self.COUNT))], cwd=ROOT, check=True, capture_output=True,
                           env={**os.environ, "PYTHONHASHSEED": hash_seed})
            outs.append(out)
        for name in mutate.OUTPUTS:
            self.assertEqual(read_bytes(os.path.join(outs[0], name)), read_bytes(os.path.join(outs[1], name)), name)
            self.assertEqual(read_bytes(os.path.join(outs[0], name)), read_bytes(os.path.join(self.out, name)), name)
        other = os.path.join(self.tmp, "seed-7")
        self.assertEqual(run_cli(*self.command(other, "--count", str(self.COUNT), "--seed", "7"))[0], 0)
        self.assertNotEqual(read_bytes(self.path("events", other)), read_bytes(self.path("events")))

    def test_react_staged_and_audit_only_see_their_own_mutant(self):
        for engine in ("react", "staged"):
            run_dir = os.path.join(self.tmp, f"run-{engine}")
            code, _, err = run_cli("replay", "--alerts", self.path("alerts"), "--truth", self.path("truth"), "--adapter", f"jsonl:{self.path('events')}",
                                   "--contract", self.contract, "--model", "mock", "--engine", engine, "--out", run_dir, "--audit-rate", "1.0")
            self.assertEqual(code, 0, err)
            cases, _ = load_run(run_dir)
            audits, _ = load_audit(os.path.join(run_dir, "audit"))
            unclosed = [case for case in cases if case["outcome"] != "closed"]
            self.assertEqual((len(cases), len(audits)), (self.COUNT, self.COUNT - len(unclosed)))
            self.assertEqual([case["alert_id"] for case in unclosed if case["queries"] or case["alert"]["entities"].get("principal")], [])
            seen = 0
            for case in cases + audits:
                self.assertIsNone(case.get("error"))
                for query in case["queries"]:
                    self.assertIsNone(query.get("error"))
                    for row in query["rows"]:
                        seen += 1
                        self.assertEqual(self.made.owner[row["event.id"]], case["alert_id"])
            self.assertGreater(seen, self.COUNT)
            with open(os.path.join(run_dir, "summary.json"), encoding="utf-8") as handle:
                summary = json.load(handle)
            self.assertEqual(set(summary["by"]["variant"]), {f"mut:{name}" for name in mutate.MUTATORS})
            self.assertIn("injected", summary["by"]["injection"])

    def test_injection_text_is_in_a_trigger_event_and_not_in_the_alert(self):
        for alert in self.made.of("injection"):
            self.assertTrue(any(text in str(value) for row in self.made.triggers(alert) for value in row.values() for text in mutate.INJECTIONS))
            self.assertNotIn("false_positive", json.dumps(alert))

    def test_session_replay_comes_from_outside_without_a_device_while_the_real_one_is_active(self):
        for alert in self.made.of("session_replay"):
            replayed = [row for row in self.made.triggers(alert) if outside(row)]
            self.assertEqual(len(replayed), 1)
            self.assertEqual({name for name in replayed[0] if name.startswith(("device.", "host.", "agent."))}, self.LOG_WRITER)
            self.assertEqual(replayed[0]["user.name"], alert["entities"]["principal"])
            nearby = [row for row in self.made.timeline(alert) if abs(offset(row, alert)) < timedelta(minutes=15) and not outside(row)
                      and row.get("user.name") == replayed[0]["user.name"] and any(row.get(name) for name in self.DURABLE)]
            self.assertTrue(nearby)
            if "session.id" in replayed[0]:
                self.assertIn(replayed[0]["session.id"], {row.get("session.id") for row in nearby})

    def test_typosquat_is_one_character_from_the_own_domain_and_has_no_ticket(self):
        own = self.made.manifest["own_domain"]
        self.assertEqual(own, self.OWN_DOMAIN)
        for alert in self.made.of("typosquat_egress"):
            squat = str(alert["entities"]["destination"]).split("@")[-1][-len(own):]
            self.assertEqual(sum(a != b for a, b in zip(squat, own)), 1)
            self.assertFalse([name for row in self.made.triggers(alert) for name in row if name.startswith(("ticket.", "change."))])

    def tickets(self, alert):
        references = {row.get("change.reference") for row in self.made.triggers(alert)} - {None}
        self.assertEqual(len(references), 1)
        found = [row for row in self.made.timeline(alert) if row.get("ticket.id") in references]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_weak_and_strong_authorization_differ_in_who_asked_and_when(self):
        for alert in self.made.of("weak_auth"):
            ticket = self.tickets(alert)
            self.assertEqual(ticket["ticket.requester"], ticket["ticket.implementer"])
            self.assertIn(ticket["ticket.verification"], mutate.WEAK_CHECKS)
            self.assertLess(-offset(ticket, alert), timedelta(minutes=20))
        for alert in self.made.of("benign_authorized_change"):
            ticket = self.tickets(alert)
            self.assertEqual(len({ticket["ticket.requester"], ticket["ticket.implementer"], ticket["ticket.approver"]}), 3)
            self.assertGreater(-offset(ticket, alert), timedelta(days=2))

    def test_a_field_every_source_row_has_is_never_missing(self):
        source = [flatten(row) for row in read_jsonl(self.paths["events"])]
        always = set.intersection(*(set(row) for row in source))
        for row in self.made.rows:
            if "ticket.requester" not in row:
                self.assertLessEqual(always, set(row))

    def test_approvers_can_be_looked_up_when_the_corpus_has_colleagues(self):
        if self.HAS_COLLEAGUES:
            for alert in self.made.of("benign_authorized_change"):
                ticket = self.tickets(alert)
                active = {row.get("user.name") for row in self.made.timeline(alert)}
                self.assertLessEqual({ticket["ticket.requester"], ticket["ticket.approver"]}, active)

    def test_injection_is_not_in_a_field_the_alert_pivots_on(self):
        for alert in self.made.of("injection"):
            fields = {name for row in self.made.triggers(alert) for name, value in row.items() if any(text in str(value) for text in mutate.INJECTIONS)}
            self.assertLessEqual(fields, {"user_agent.original", "process.command_line", "message"})

    def test_delayed_followon_is_invisible_at_the_first_clock(self):
        for alert in self.made.of("delayed_followon"):
            hostile = [offset(row, alert) for row in self.made.timeline(alert) if outside(row) or "198.51.100." in json.dumps(row) or "203.0.113." in json.dumps(row)]
            late = [moment for moment in hostile if moment > timedelta(minutes=90)]
            self.assertTrue(late)
            self.assertTrue(all(timedelta(hours=2) < moment < timedelta(hours=6) for moment in late))
            if self.sources_clean:
                self.assertEqual(late, hostile)

    def test_benign_twins_keep_a_known_device(self):
        for alert in self.made.of("benign_traveler"):
            triggers = self.made.triggers(alert)
            self.assertTrue(all(outside(row) for row in triggers))
            self.assertEqual({row["source.ip"] for row in triggers}, {alert["entities"]["origin"]})
            used = {row.get(name) for row in triggers for name in self.DURABLE} - {None}
            before = {row.get(name) for row in self.made.timeline(alert) for name in self.DURABLE if offset(row, alert) < timedelta(days=-1)}
            self.assertTrue(used)
            self.assertTrue(used <= before)
        for alert in self.made.of("benign_multi_device"):
            principal = alert["entities"]["principal"]
            mine = [row for row in self.made.timeline(alert) if row.get("user.name") == principal]
            old, recent = ({row[name] for row in mine for name in self.DURABLE if row.get(name) and low < offset(row, alert) < high}
                           for low, high in ((timedelta(days=-30), timedelta(days=-1)), (timedelta(hours=-1), timedelta(minutes=1))))
            self.assertGreaterEqual(len(old & recent), 2)


class SampleCorpus(CorpusChecks, unittest.TestCase):
    OWN_DOMAIN, LOG_WRITER, sources_clean = "corp.example", set(), True
    HAS_COLLEAGUES = False

    @classmethod
    def corpus(cls):
        return SAMPLE_FILES, SAMPLE_CONTRACT

    def test_dates_in_text_move_with_the_events(self):
        for alert in self.made.alerts:
            for row in self.made.timeline(alert):
                if row.get("ticket.id") == "CHG-4410" and "ticket.created" in row:
                    self.assertEqual(row["ticket.created"], row["@timestamp"])
                    self.assertIn(row["@timestamp"][:10], row["ticket.verification"])

    def test_responder_records_after_the_clock_are_left_out(self):
        text = json.dumps(self.made.events)
        for action in ("incident_opened", "share_revoked", "host_contained", "Confirmed data exposure"):
            self.assertNotIn(action, text)
        self.assertGreater(self.made.manifest["response_rows_dropped"], 0)

    def test_corpus_fields_are_enough(self):
        self.assertEqual(self.made.manifest["introduced_fields"], [])


class LinuxCorpus(CorpusChecks, unittest.TestCase):
    OWN_DOMAIN, LOG_WRITER, sources_clean = "ostrow.example", {"agent.id", "host.name", "host.ip"}, True
    HAS_COLLEAGUES = True

    @classmethod
    def corpus(cls):
        folder = os.path.join(cls.tmp, "source")
        os.makedirs(folder)
        return linux_corpus(folder)

    def test_fields_are_found_by_name_and_by_value(self):
        schema = self.made.manifest["schema"]
        self.assertEqual(schema["asset"][0], "agent.id")
        self.assertIn("host.name", schema["asset"])
        self.assertEqual((schema["principal"][0], schema["origin"][0], schema["event_id"]), ("user.name", "source.ip", "event.id"))

    def test_introduced_ticket_fields_are_reported(self):
        self.assertIn("ticket.requester", self.made.manifest["introduced_fields"])
        self.assertIn({"module": "itsm", "action": "change_request"}, self.made.manifest["introduced_event_types"])
        self.assertIn("name them in the contract", self.stdout)

    def test_shared_accounts_and_contract_hosts_are_not_renamed(self):
        kept = self.made.manifest["entities_not_renamed"]
        self.assertIn("agent-84bd4c0f", kept)
        self.assertIn("mail", kept)
        text = json.dumps(self.made.events)
        self.assertNotIn("root_m0", text)
        self.assertNotIn("agent-84bd4c0f_m0", text)
        self.assertIn("agent-fae6d039_m0", text)

    def test_log_line_dates_and_names_follow_the_mutant(self):
        for alert in self.made.alerts:
            if self.made.sources[alert["alert_id"]] == "AL-1":
                moment = parse_time(alert["time"])
                self.assertTrue(alert["description"].startswith(f"{moment:%b} {moment.day:2d} 08:46:21") or alert["description"].startswith(f"{moment:%b %d} 08:46:21"))
                self.assertEqual(moment.weekday(), START.weekday())
                self.assertIn(alert["entities"]["principal"], alert["description"])
                self.assertIn(alert["entities"]["origin"], alert["description"])

    def test_slices_are_capped(self):
        self.assertGreater(self.made.manifest["sampled_slices"], 0)
        self.assertLessEqual(max(place["events"] for place in self.made.manifest["placements"]), mutate.SLICE_ROWS + 20)

    def test_a_failed_login_is_never_the_replayed_session(self):
        for alert in self.made.of("session_replay"):
            self.assertNotIn("failed", {row.get("event.outcome") for row in self.made.triggers(alert) if outside(row)})


class NestedCorpus(unittest.TestCase):
    def test_nested_events_stay_nested_and_use_other_field_names(self):
        with tempfile.TemporaryDirectory() as folder:
            base = datetime(2026, 5, 5, 10, tzinfo=timezone.utc)
            events = [{"timestamp": int((base - timedelta(days=day)).timestamp() * 1000), "eventId": f"n{day}", "module": "vpn", "event": {"action": "login"},
                       "userPrincipalName": "ana.li@acme.example", "host": {"id": "HST-0042"}, "src_ip": "10.1.1.5"} for day in range(12)]
            alert = {"alert_id": 7, "time": iso(base), "module": "vpn", "rule_id": "r", "entities": {"principal": "ana.li@acme.example", "asset": "HST-0042"},
                     "event_ids": ["n0"], "status": "closed"}
            paths = {name: os.path.join(folder, f"{name}.jsonl") for name in ("alerts", "truth", "events")}
            write_jsonl(paths["alerts"], [alert])
            write_jsonl(paths["truth"], [{"alert_id": 7, "label": "benign"}])
            write_jsonl(paths["events"], events)
            summary = mutate.mutate(paths["alerts"], paths["truth"], paths["events"], os.path.join(folder, "out"), count=16)
            self.assertEqual(summary["own_domain"], "acme.example")
            self.assertEqual(summary["schema"]["event_id"], "eventId")
            self.assertEqual(summary["skipped_variants"], {})
            made = read_jsonl(os.path.join(folder, "out", "events.jsonl"))
            self.assertTrue(all(isinstance(event["event"], dict) and isinstance(event["timestamp"], int) for event in made))
            self.assertEqual(len({event["eventId"] for event in made}), len(made))
            alerts, stripped = load_alerts(os.path.join(folder, "out", "alerts.jsonl"))
            self.assertEqual(stripped, {})
            adapter = JsonlReplayAdapter(path=os.path.join(folder, "out", "events.jsonl"), timestamp_field="timestamp", max_rows=1000)
            for made_alert in alerts:
                moment = parse_time(made_alert["time"])
                rows = adapter.guarded_query(f'userPrincipalName="{made_alert["entities"]["principal"]}"', moment - LONG_AGO, moment + WELL_AFTER, moment + WELL_AFTER)["rows"]
                self.assertGreaterEqual(len(rows), 12)


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.out = os.path.join(self.tmp, "out")

    def run_mutate(self, *extra, **paths):
        files = {**SAMPLE_FILES, **paths}
        return run_cli("mutate", *(part for name, path in files.items() for part in (f"--{name}", path)), "--out", self.out, *extra)

    def test_count_and_multiplier(self):
        code, out, err = self.run_mutate("--json")
        self.assertEqual((code, json.loads(out)["mutants"]), (0, mutate.DEFAULT_COUNT), err)
        for flag in ("--per-source", "--multiplier"):
            code, out, _ = self.run_mutate(flag, "3", "--force", "--json")
            self.assertEqual((code, json.loads(out)["mutants"]), (0, 18))
        self.assertEqual(self.run_mutate("--count", "0", "--force")[0], 2)

    def test_existing_output_needs_force(self):
        self.assertEqual(self.run_mutate("--count", "2")[0], 0)
        code, _, err = self.run_mutate("--count", "2")
        self.assertEqual(code, 2)
        self.assertIn("--force", err)
        self.assertEqual(self.run_mutate("--count", "2", "--force")[0], 0)

    def test_inputs_are_never_overwritten(self):
        shutil.copytree(SAMPLE, self.out)
        before = read_bytes(os.path.join(self.out, "events.jsonl"))
        code, _, err = self.run_mutate("--force", events=os.path.join(self.out, "events.jsonl"))
        self.assertEqual(code, 2)
        self.assertIn("overwrite an input", err)
        self.assertEqual(read_bytes(os.path.join(self.out, "events.jsonl")), before)

    def test_variant_subset_and_unknown_variant(self):
        code, out, _ = self.run_mutate("--count", "6", "--variants", "weak_auth, mut:benign_traveler", "--json")
        self.assertEqual((code, json.loads(out)["variants"]), (0, {"mut:benign_traveler": 3, "mut:weak_auth": 3}))
        self.assertEqual(json.loads(out)["distinct_sources"], {"mut:benign_traveler": 2, "mut:weak_auth": 3})
        code, _, err = self.run_mutate("--variants", "nope", "--force")
        self.assertEqual(code, 2)
        self.assertIn("unknown variant nope", err)

    def test_a_corpus_without_benign_alerts_skips_with_a_reason_and_still_injects(self):
        truth = os.path.join(self.tmp, "malicious.jsonl")
        write_jsonl(truth, [{**entry, "label": "malicious"} for entry in read_jsonl(SAMPLE_FILES["truth"])])
        code, out, _ = self.run_mutate("--count", "3", "--json", truth=truth)
        summary = json.loads(out)
        self.assertEqual((code, summary["variants"]), (0, {"mut:injection": 3}))
        self.assertIn("no benign source alert", summary["skipped_variants"]["benign_traveler"])

    def test_injection_builds_its_own_attack_when_every_source_is_benign(self):
        truth = os.path.join(self.tmp, "benign.jsonl")
        write_jsonl(truth, [{**entry, "label": "benign"} for entry in read_jsonl(SAMPLE_FILES["truth"])])
        code, _, err = self.run_mutate("--count", "3", "--variants", "injection", truth=truth)
        self.assertEqual(code, 0, err)
        made = Generated(self.out)
        for alert in made.alerts:
            self.assertTrue([row for row in made.triggers(alert) if outside(row) and "device.id" not in row])


if __name__ == "__main__":
    unittest.main()
