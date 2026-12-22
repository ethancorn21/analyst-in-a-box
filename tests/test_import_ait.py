import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

try:
    import yaml
except ImportError:
    yaml = None

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "benchmarks", "public"))
if yaml:
    import import_ait

START = datetime(2022, 1, 20, tzinfo=timezone.utc)


def item(rule, label, number, hours=30):
    return {"rule": (rule, rule, "wazuh"), "label": label, "event": {"event.id": f"{rule}-{number}", "@timestamp": START + timedelta(hours=hours)}}


@unittest.skipUnless(yaml, "PyYAML is not installed")
class ImportAitTest(unittest.TestCase):
    def test_label_needs_an_event_label_or_distance_from_every_attack(self):
        windows = [(START, START + timedelta(hours=1))]
        self.assertEqual(import_ait.label_of(True, START + timedelta(days=3), windows), "malicious")
        self.assertIsNone(import_ait.label_of(False, START + timedelta(minutes=110), windows))
        self.assertEqual(import_ait.label_of(False, START + timedelta(hours=3), windows), "benign")

    def test_sample_caps_each_rule_and_needs_a_baseline(self):
        found = [item("flood", "benign", n) for n in range(500)] + [item("early", "benign", n, hours=2) for n in range(5)] + [item("rare", "malicious", 1)]
        chosen = import_ait.sample(found, START, "seed")
        rules = [c["rule"][0] for c in chosen]
        self.assertEqual((rules.count("flood"), rules.count("early"), rules.count("rare")), (import_ait.PER_RULE, 0, 1))
        self.assertEqual(chosen, import_ait.sample(found, START, "seed"))

    def test_outside_hosts_are_all_left_out(self):
        self.assertFalse(import_ait.monitored("attacker_0", {"groups": ["attacker"]}))
        self.assertFalse(import_ait.monitored("ext_user_1", {"groups": ["ext_user"]}))
        self.assertTrue(import_ait.monitored("mail", {"groups": ["servers"]}))

    def test_scenario_names_are_replaced(self):
        self.assertEqual(import_ait.neutral("intranet.smith.Santos.com", "santos"), "intranet.smith.halden.com")

    def test_parsers_read_common_lines(self):
        web = import_ait.parse_access('10.0.0.1 - - [21/Jan/2022:06:30:14 +0000] "GET /a HTTP/1.1" 302 32 "-" "curl"', "intranet")
        self.assertEqual((web["source.ip"], web["url.path"], web["http.response.status_code"]), ("10.0.0.1", "/a", 302))
        ssh = import_ait.parse_syslog("Jan 21 09:40:06 mail sshd[10046]: Accepted publickey for jo from 10.0.0.2 port 3 ssh2", "auth")
        self.assertEqual((ssh["event.action"], ssh["user.name"], ssh["source.ip"]), ("ssh_login_succeeded", "jo", "10.0.0.2"))
        audit = import_ait.parse_audit("type=PROCTITLE msg=audit(1642745318.249:857): proctitle=6C73002D6C", "")
        self.assertEqual(audit["process.command_line"], "ls -l")


if __name__ == "__main__":
    unittest.main()
