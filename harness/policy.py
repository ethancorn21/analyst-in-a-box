import fnmatch
import hashlib
import json
import re

from .miniyaml import load_file

DEFAULTS = {
    "version": 1,
    "min_confidence": 0.0,
    "require_human_for_severity": [],
    "blocked_rules": [],
    "blocked_modules": [],
    "org_domains": [],
    "allowed_external_domains": [],
}
LEGACY_KEYS = {"fields", "checks", "org_tenants", "trust_managed_egress", "history_min_events"}
LIST_KEYS = ("require_human_for_severity", "blocked_rules", "blocked_modules", "org_domains", "allowed_external_domains")
EMAIL = re.compile(r"[\w.+-]+@((?:[a-z0-9-]+\.)+[a-z]{2,})", re.I)


class PolicyConfigError(ValueError):
    pass


def leaf_values(value):
    if isinstance(value, dict):
        for inner in value.values():
            yield from leaf_values(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from leaf_values(inner)
    elif value is not None:
        yield value


def normalize(raw, source="policy"):
    if not isinstance(raw, dict):
        raise PolicyConfigError(f"{source}: expected a mapping at the top level")
    unknown = set(raw) - set(DEFAULTS) - LEGACY_KEYS
    if unknown:
        raise PolicyConfigError(f"{source}: unknown key(s) {', '.join(sorted(unknown))}; allowed: {', '.join(DEFAULTS)}")
    config = {key: raw.get(key, default) for key, default in DEFAULTS.items()}
    for key in LIST_KEYS:
        value = config[key] or []
        if not isinstance(value, list):
            raise PolicyConfigError(f"{source}: {key} must be a list")
        config[key] = [str(item).strip().lower() for item in value if str(item).strip()]
    try:
        config["min_confidence"] = float(config["min_confidence"] or 0)
    except (TypeError, ValueError):
        raise PolicyConfigError(f"{source}: min_confidence must be a number")
    if not 0 <= config["min_confidence"] <= 1:
        raise PolicyConfigError(f"{source}: min_confidence must be between 0 and 1")
    return config


def load_policy(path=None):
    if not path:
        return normalize({})
    return normalize(load_file(path) or {}, path)


def ignored_keys(path):
    return sorted(set(load_file(path) or {}) & LEGACY_KEYS) if path else []


def policy_hash(config):
    return hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()[:12]


def under(domain, roots):
    return any(domain == root or domain.endswith("." + root) for root in roots)


def external_addresses(alert, config):
    known = config["org_domains"] + config["allowed_external_domains"]
    found = set()
    for value in leaf_values(alert.get("entities") or {}):
        for match in EMAIL.finditer(str(value)):
            if not under(match.group(1).lower(), known):
                found.add(match.group(0).lower())
    return sorted(found)


def confidence_of(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def evaluate(alert, proposal, config):
    reasons = []
    if proposal.get("verdict") != "false_positive":
        return {"passed": True, "reasons": reasons}
    floor = config["min_confidence"]
    confidence = confidence_of(proposal.get("confidence"))
    if floor and (confidence is None or confidence < floor):
        reasons.append(f"confidence {proposal.get('confidence')!r} is below min_confidence {floor}")
    severity = str(alert.get("severity") or "").lower()
    if severity and severity in config["require_human_for_severity"]:
        reasons.append(f"severity {severity} requires a human")
    rule = str(alert.get("rule_id") or "").lower()
    if any(fnmatch.fnmatchcase(rule, pattern) for pattern in config["blocked_rules"]):
        reasons.append(f"rule {alert.get('rule_id')} is never auto-closed")
    module = str(alert.get("module") or "").lower()
    if any(fnmatch.fnmatchcase(module, pattern) for pattern in config["blocked_modules"]):
        reasons.append(f"module {alert.get('module')} is never auto-closed")
    if config["org_domains"]:
        outside = external_addresses(alert, config)
        if outside:
            reasons.append(f"alert entities name address(es) outside the organization: {', '.join(outside[:3])}")
    return {"passed": not reasons, "reasons": reasons}
