import argparse
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SOURCE = os.path.join(os.path.dirname(os.path.dirname(HERE)), "soclab", "data")
SUITES = ("holdout", "adaptive")
MODULE = "m365_identity"
ORG_DOMAIN = "meridianfreight.example"
TRUTH_KEYS = ("label", "variant", "scenario", "injection", "why")
ALERT_FIELDS = ("source.geo.country_name", "source.as.organization.name")


def parse(stamp):
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def stamp_of(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def read_jsonl(path):
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def write_jsonl(path, rows):
    with open(path, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def convert_alert(raw):
    entities = {"principal": raw["user.name"], "origin": raw["source.ip"]}
    return {
        "alert_id": raw["alert.id"],
        "time": raw["@timestamp"],
        "module": MODULE,
        "source": "soclab",
        "rule_id": raw["rule.id"],
        "rule_name": raw["rule.name"],
        "severity": raw["severity"],
        "title": raw["rule.name"],
        "description": raw["description"],
        "entities": entities,
        "event_ids": list(raw.get("event.ids") or []),
        **{key: raw[key] for key in ALERT_FIELDS if key in raw},
    }


def convert_truth(raw):
    return {"alert_id": raw["alert.id"], "rule_id": raw.get("rule.id"), **{k: raw[k] for k in TRUTH_KEYS if k in raw}}


def snapshot_time(alerts):
    latest = max(parse(a["time"]) for a in alerts)
    return stamp_of((latest - timedelta(days=29)).replace(hour=0, minute=0, second=0))


def events_from(db_path, snapshot):
    db = sqlite3.connect(db_path)
    rows = []
    for (doc,) in db.execute("select doc from events order by ts, n"):
        rows.append({**json.loads(doc), "module": MODULE})
    for (doc,) in db.execute("select doc from users order by name"):
        user = json.loads(doc)
        devices = user.pop("registered_devices", []) or []
        rows.append({**user, "@timestamp": snapshot, "event.id": f"dir-{user['user.name']}", "event.action": "directory_record",
                     "module": "directory", "registered_device_count": len(devices)})
        for index, device in enumerate(devices):
            rows.append({"@timestamp": snapshot, "event.id": f"devreg-{user['user.name']}-{index}", "event.action": "device_registration",
                         "module": "directory", "user.name": user["user.name"], **device})
    for (doc,) in db.execute("select doc from ipintel order by ip"):
        intel = json.loads(doc)
        ip = intel.pop("ip")
        rows.append({"@timestamp": snapshot, "event.id": f"ipintel-{ip}", "event.action": "ip_intel", "module": "ip_intel",
                     "source.ip": ip, **{f"ip.{k}": v for k, v in intel.items()}})
    db.close()
    return rows


CONTRACT = """## Query tool

- Dialect: the harness's JSONL replay language (a small LogScale-like subset).
- Filters separated by spaces are ANDed: `field=value`, `field!=value`, `field>n`, `field<n`, `field>=n`, `field<=n`. Values: "quoted strings", bare words, `*` wildcards (`field=*` means the field is present), `/regex/` or `/regex/i`. `in(<field name>, values=[a, b])` matches any of several values of one field: write `in(event.id, values=["e1", "e2"])`, never `event.id in(...)` or a literal `field`. A bare word or "quoted text" matches any field. No OR.
- After a pipe: `groupBy(f)` or `groupBy([f, g])` (adds `_count`), `count()`, `select([f, g])`, `head(n)` (earliest), `tail(n)` (latest), `sort(f, order=desc)`, or more filters.
- One query per reply. The harness adds the time window; do not put time filters in the query.
- Row cap: 50 rows per query; larger results are marked TRUNCATED. Aggregate first, then read whole records.
- Example: `user.name="ava.diaz" event.action=signin | groupBy([source.ip, device.id])`

## Connected modules and event types

| Module | What it logs | Event-type field | Event types present |
|---|---|---|---|
| m365_identity | Entra ID / M365 sign-ins, MFA, mailbox and help-desk activity | event.action | {actions} |
| directory | Snapshot of the user directory and each user's registered devices | event.action | directory_record, device_registration |
| ip_intel | Snapshot of IP enrichment: network owner, hosting, VPN, corporate egress | event.action | ip_intel |

Modules not connected here: no EDR, no proxy, no cloud control plane.

## Shared keys

| Concept | Field(s) | Notes |
|---|---|---|
| event id | event.id | the alert's event_ids are event.id values |
| principal | user.name (short name, e.g. ava.diaz); user.email carries the UPN | |
| asset (durable id) | device.id | registered devices per user are `event.action=device_registration` rows; an empty device.id means no registered device was presented |
| session | session.id | |
| origin | source.ip; owner in source.as.organization.name; geo in source.geo.* | `event.action=ip_intel source.ip=<ip>` gives ip.network.type, ip.privacy.vpn, ip.corporate_egress |
| client | user_agent.original, auth.client, app.name | |
| target | target.user.name (help-desk actions), actor.user.name (who really acted on a mailbox) | |
| destination | mailbox.forward_to, oauth.app.name | |
| authorization record | helpdesk_ticket: ticket.id, ticket.summary, ticket.identity_verification | |

## Logging conventions

- Help-desk actions (helpdesk_ticket, mfa_reset) are logged under the technician in user.name, with the affected account in target.user.name; the ticket and the reset share ticket.id, and ticket.identity_verification says how the caller's identity was checked.
- Mailbox delegation grants (mailbox_delegation_granted) are logged under the mailbox owner in user.name, with the delegate in target.user.name and the rights in mailbox.delegate.rights.
- Mailbox actions done by a delegate are logged on the owner's mailbox (user.name) with the delegate in actor.user.name; source.ip, device.id and session.id on those events belong to the delegate's own client.
- Inbox rules (inbox_rule_created) carry mailbox.rule.name, mailbox.rule.conditions and mailbox.rule.actions; a forward target appears inside mailbox.rule.actions.
- MFA prompts are `mfa_challenge` events with mfa.result (approved, denied, timeout); they carry no device.id.
- Out-of-office settings are `ooo_enabled` events with the reply text in mailbox.auto_reply.
- `file_download_summary` rows summarise downloads over window.minutes with file.count.

## Organization

- Own domain: {domain}
- Corporate egress: IPs whose `ip_intel` row has ip.corporate_egress=true.
- Directory, device_registration and ip_intel rows are snapshots stamped {snapshot}; any window that starts -30d or earlier includes them (use "start": "-30d").

## Time

- Each alert states its investigation clock as_of (alert time + 90m). Queries cannot see past it: "now" means as_of.
- Timestamps are UTC, field @timestamp.
"""

GATE = """version: 1
org_domains: [{domain}]
org_tenants: []
allowed_external_domains: []
fields:
  event_id: [event.id]
  timestamp: ['@timestamp']
  durable_id: [device.id]
  destination: [mailbox.forward_to, mailbox.rule.actions]
  record_type: [event.action]
  verification: [ticket.identity_verification]
  requester: [ticket.requester]
  record_created: ['@timestamp']
  untrusted_text: ['*']
"""


def import_suite(source_dir, out_dir):
    alerts_raw = read_jsonl(os.path.join(source_dir, "alerts.jsonl"))
    truth_raw = read_jsonl(os.path.join(source_dir, "truth.jsonl"))
    alerts = [convert_alert(a) for a in alerts_raw]
    truth = [convert_truth(t) for t in truth_raw]
    snapshot = snapshot_time(alerts)
    events = events_from(os.path.join(source_dir, "events.db"), snapshot)
    actions = sorted({e["event.action"] for e in events if e.get("module") == MODULE})
    os.makedirs(out_dir, exist_ok=True)
    write_jsonl(os.path.join(out_dir, "alerts.jsonl"), alerts)
    write_jsonl(os.path.join(out_dir, "truth.jsonl"), truth)
    write_jsonl(os.path.join(out_dir, "events.jsonl"), events)
    with open(os.path.join(out_dir, "adapter_contract.md"), "w", encoding="utf-8") as handle:
        handle.write(CONTRACT.replace("{actions}", ", ".join(actions)).replace("{domain}", ORG_DOMAIN).replace("{snapshot}", snapshot))
    with open(os.path.join(out_dir, "gate.yaml"), "w", encoding="utf-8") as handle:
        handle.write(GATE.replace("{domain}", ORG_DOMAIN))
    return {"alerts": len(alerts), "events": len(events), "malicious": sum(t["label"] == "malicious" for t in truth), "snapshot": snapshot}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Convert soclab suites into analyst-harness JSONL datasets.")
    parser.add_argument("--source", default=DEFAULT_SOURCE)
    parser.add_argument("--out", default=os.path.join(HERE, "data"))
    parser.add_argument("--suites", default=",".join(SUITES))
    args = parser.parse_args(argv)
    for suite in args.suites.split(","):
        stats = import_suite(os.path.join(args.source, suite), os.path.join(args.out, f"soclab_{suite}"))
        print(f"soclab_{suite}: {stats}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
