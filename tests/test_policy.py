import os
import tempfile
import unittest

from harness.policy import PolicyConfigError, evaluate, ignored_keys, load_policy, normalize

ALERT = {"alert_id": "A", "module": "identity_idp", "rule_id": "IDP-NEW-MFA", "severity": "High",
         "entities": {"principal": "u@corp.example", "recipient": ["x@partner.example", "y@evil.example"]}}
CLOSE = {"verdict": "false_positive", "confidence": 0.9, "reason": "r"}


class Guardrails(unittest.TestCase):
    def test_empty_policy_passes_everything(self):
        self.assertTrue(evaluate(ALERT, CLOSE, load_policy())["passed"])

    def test_confidence_floor(self):
        config = normalize({"min_confidence": 0.95})
        self.assertIn("below min_confidence", evaluate(ALERT, CLOSE, config)["reasons"][0])
        self.assertFalse(evaluate(ALERT, {**CLOSE, "confidence": None}, config)["passed"])

    def test_severity_rule_and_module_are_case_insensitive_patterns(self):
        config = normalize({"require_human_for_severity": ["high"], "blocked_rules": ["idp-*"], "blocked_modules": ["IDENTITY_IDP"]})
        self.assertEqual(len(evaluate(ALERT, CLOSE, config)["reasons"]), 3)

    def test_org_domains_flag_outside_addresses_in_alert_entities(self):
        config = normalize({"org_domains": ["corp.example"], "allowed_external_domains": ["partner.example"]})
        reasons = evaluate(ALERT, CLOSE, config)["reasons"]
        self.assertEqual(len(reasons), 1)
        self.assertIn("y@evil.example", reasons[0])
        self.assertNotIn("x@partner.example", reasons[0])

    def test_escalations_are_untouched(self):
        config = normalize({"require_human_for_severity": ["high"]})
        self.assertTrue(evaluate(ALERT, {**CLOSE, "verdict": "suspicious"}, config)["passed"])

    def test_bad_configs_fail_loudly(self):
        for raw in ({"min_confidence": 2}, {"blocked_rules": "x"}, {"lsass_patterns": []}):
            with self.assertRaises(PolicyConfigError):
                normalize(raw)

    def test_legacy_gate_files_load_with_their_field_maps_ignored(self):
        path = os.path.join(tempfile.mkdtemp(), "gate.yaml")
        with open(path, "w") as handle:
            handle.write("version: 1\norg_domains: [corp.example]\nfields:\n  durable_id: [device.id]\nchecks:\n  x:\n    mode: block\n")
        self.assertEqual(load_policy(path)["org_domains"], ["corp.example"])
        self.assertEqual(ignored_keys(path), ["checks", "fields"])
        os.remove(path)


if __name__ == "__main__":
    unittest.main()
