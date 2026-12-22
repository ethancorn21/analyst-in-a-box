import argparse
import collections
import glob
import hashlib
import json
import os
import random
import re
from datetime import datetime, timedelta, timezone

import yaml

YEAR = 2022
SEED = 20261222
PER_RULE = 3
WINDOW_MARGIN = timedelta(hours=1)
BASELINE = timedelta(hours=24)
TARGET = {"malicious": 25, "benign": 35}
ALIASES = {"russellmitchell": "bryndale", "santos": "halden", "shaw": "ostrow", "wardbeck": "kellmere"}
NEUTRAL = [("organisation.cyberrange.at", "organisation.example"), ("cyberrange", "corpnet")]
OUTSIDE_GROUPS = {"attacker", "ext_user"}
OUTSIDE_HOSTS = re.compile(r"^(attacker|ext_user|inet-dns)")

SYSLOG = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) (?:(\S+) )?([\w./-]+)(?:\[(\d+)\])?: ?(.*)$", re.S)
ACCESS = re.compile(r'^(?:(\S+:\d+) )?(\d+\.\d+\.\d+\.\d+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
APACHE_ERROR = re.compile(r"^\[\w{3} (\w{3} \d+ \d\d:\d\d:\d\d\.\d+ \d{4})\] \[([^\]]+)\] (?:\[pid (\d+)[^\]]*\] )?(?:\[client ([\d.]+):(\d+)\] )?(.*)$", re.S)
AUDIT = re.compile(r"^type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):(.*)$", re.S)
OPENVPN = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (?:([\w.-]+)/)?(?:([\d.]+):(\d+) )?(.*)$", re.S)
PAIR = re.compile(r"(\w[\w-]*)=(\"[^\"]*\"|'[^']*'|\S+)")
AUTH_ACTIONS = [
    ("ssh_login_succeeded", re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.]+)")),
    ("ssh_login_failed", re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")),
    ("session_opened", re.compile(r"session opened for user (?P<user>\S+)")),
    ("session_closed", re.compile(r"session closed for user (?P<user>\S+)")),
    ("authentication_failed", re.compile(r"authentication failure;.*?(?:rhost=(?P<ip>[\d.]+))?\s+user=(?P<user>\S+)")),
    ("authentication_failed", re.compile(r"authentication failure")),
    ("sudo_command", re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<command>.*)$")),
    ("su_succeeded", re.compile(r"^(?:\+ \S+ |Successful su for )(?P<detail>.*)$")),
    ("webmail_login_failed", re.compile(r"FAILED LOGIN for (?P<user>\S+) to \w+ \((?P<ip>[\d.]+)\)")),
    ("webmail_login_succeeded", re.compile(r"Login success for (?P<user>\S+) to \w+ \((?P<ip>[\d.]+)\)")),
    ("mail_login_succeeded", re.compile(r"-login: Login: user=<(?P<user>[^>]*)>.*?rip=(?P<ip>[\d.]+)")),
    ("mail_login_failed", re.compile(r"-login: (?:Disconnected|Aborted login).*auth failed.*?user=<(?P<user>[^>]*)>.*?rip=(?P<ip>[\d.]+)")),
]
DNS_LINE = re.compile(r"^(query\[(\w+)\]|reply) (\S+) (?:from|is) (\S+)")


def syslog_time(text):
    return datetime.strptime(f"{YEAR} {re.sub(' +', ' ', text)}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)


def compact(event):
    return {k: v for k, v in event.items() if v not in (None, "", "-")}


def parse_access(line, service):
    match = ACCESS.match(line)
    if not match:
        return None
    vhost, ip, user, stamp, request, status, size, referrer, agent = match.groups()
    parts = request.split(" ")
    return {
        "@timestamp": datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z"), "module": "web_access", "event.action": "http_request",
        "service.name": service or vhost, "source.ip": ip, "user.name": user, "http.request.method": parts[0] if len(parts) > 1 else None,
        "url.path": parts[1] if len(parts) > 1 else request, "http.response.status_code": int(status),
        "http.response.bytes": int(size) if size.isdigit() else None, "http.request.referrer": referrer, "user_agent.original": agent,
    }


def parse_web_error(line, service):
    match = APACHE_ERROR.match(line)
    if not match:
        return None
    stamp, level, pid, ip, port, text = match.groups()
    return {
        "@timestamp": datetime.strptime(stamp, "%b %d %H:%M:%S.%f %Y").replace(tzinfo=timezone.utc), "module": "web_error",
        "event.action": "web_server_error", "service.name": service, "log.level": level, "process.pid": pid,
        "source.ip": ip, "source.port": port, "message": text,
    }


def unhex(value):
    text = value.strip("\"'")
    if value.startswith('"') or not re.fullmatch(r"(?:[0-9A-F]{2})+", text):
        return text
    return bytes.fromhex(text).replace(b"\0", b" ").decode("utf-8", "replace")


def parse_audit(line, service):
    match = AUDIT.match(line)
    if not match:
        return None
    kind, stamp, serial, rest = match.groups()
    pairs = dict(PAIR.findall(rest.replace("msg='", "")))
    clean = {k: v.strip("\"'") for k, v in pairs.items()}
    return {
        "@timestamp": datetime.fromtimestamp(float(stamp), timezone.utc), "module": "audit", "event.action": f"audit_{kind.lower()}",
        "audit.serial": serial, "user.name": clean.get("acct"), "user.id": clean.get("uid"), "user.audit_id": clean.get("auid"),
        "process.pid": clean.get("pid"), "process.name": clean.get("comm"), "process.executable": clean.get("exe"),
        "process.command_line": unhex(pairs["proctitle"]) if "proctitle" in pairs else unhex(pairs["cmd"]) if "cmd" in pairs else None,
        "event.outcome": clean.get("res"), "source.ip": clean.get("addr") if clean.get("addr") != "?" else None, "message": rest.strip(),
    }


def parse_vpn(line, service):
    match = OPENVPN.match(line)
    if not match:
        return None
    stamp, user, ip, port, text = match.groups()
    return {
        "@timestamp": datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc), "module": "vpn", "event.action": "vpn_log",
        "user.name": user, "source.ip": ip, "source.port": port, "message": text,
    }


def parse_dns(line, service):
    match = SYSLOG.match(line)
    detail = DNS_LINE.match(match.group(5)) if match else None
    if not detail:
        return None
    query = detail.group(1) != "reply"
    return {
        "@timestamp": syslog_time(match.group(1)), "module": "dns", "event.action": "dns_query" if query else "dns_reply",
        "dns.question.type": detail.group(2), "dns.question.name": detail.group(3),
        "source.ip": detail.group(4) if query else None, "dns.answer": None if query else detail.group(4),
    }


def parse_syslog(line, service):
    match = SYSLOG.match(line)
    if not match:
        return None
    stamp, _, program, pid, text = match.groups()
    mail = program in ("dovecot", "exim4") or program.startswith("postfix")
    module = "webmail" if program == "HORDE" else "mail" if mail else service
    event = {"@timestamp": syslog_time(stamp), "module": module, "event.action": "log_line", "process.name": program, "process.pid": pid, "message": text}
    for action, pattern in AUTH_ACTIONS:
        found = pattern.search(text)
        if found:
            fields = found.groupdict()
            event.update({"event.action": action, "user.name": fields.get("user"), "source.ip": fields.get("ip"), "process.command_line": fields.get("command")})
            break
    return event


def source_of(path):
    name = re.sub(r"\.\d+$", "", os.path.basename(path))
    folder = os.path.basename(os.path.dirname(path))
    if name.endswith("access.log"):
        return parse_access, "webmail" if folder == "horde" else re.sub(r"-?access\.log$", "", name)
    if name.endswith("error.log"):
        return parse_web_error, "webmail" if folder == "horde" else re.sub(r"-?error\.log$", "", name)
    if folder == "audit":
        return parse_audit, ""
    return {"dnsmasq.log": (parse_dns, ""), "openvpn.log": (parse_vpn, ""), "auth.log": (parse_syslog, "auth"), "mail.log": (parse_syslog, "mail")}.get(name, (parse_syslog, "syslog"))


def monitored(name, host):
    return not OUTSIDE_HOSTS.match(name) and not OUTSIDE_GROUPS & set(host.get("groups") or [])


def read_labels(root):
    labels = {}
    for path in glob.glob(f"{root}/labels/**/*", recursive=True):
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as handle:
                rows = [json.loads(line) for line in handle if line.strip()]
            labels[os.path.relpath(path, f"{root}/labels")] = {row["line"]: row["labels"] for row in rows}
    return labels


def digest(*parts):
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()


def collect_events(root, hosts, agents):
    labels = read_labels(root)
    events, by_line, attack_lines, attack_names, skipped = [], {}, set(), set(), collections.Counter()
    paths = sorted(p for p in glob.glob(f"{root}/gather/*/logs/**/*", recursive=True) if os.path.isfile(p))
    paths.sort(key=lambda p: "syslog" in os.path.basename(p))
    for path in paths:
        relative = os.path.relpath(path, f"{root}/gather")
        host = relative.split("/")[0]
        if host not in hosts:
            continue
        parse, service = source_of(path)
        marked = labels.get(relative, {})
        with open(path, encoding="utf-8", errors="replace") as handle:
            for number, raw in enumerate(handle, 1):
                line = raw.strip("\n\r ")
                key = (host, line)
                if number in marked:
                    attack_lines.add(key)
                if not line or key in by_line and "syslog" in os.path.basename(path):
                    continue
                event = parse(line, service)
                if event is None:
                    skipped[relative] += 1
                    continue
                if number in marked and event["module"] == "dns":
                    attack_names.add(event["dns.question.name"])
                identity = "ev-" + digest(host, line, len(events))[:14]
                event.update({"event.id": identity, "host.name": hosts[host]["hostname"], "host.ip": hosts[host]["default_ipv4_address"], "agent.id": agents.get(hosts[host]["default_ipv4_address"])})
                events.append(event)
                by_line.setdefault(key, event)
    return events, by_line, attack_lines, attack_names, skipped


def ids_event(record, hosts_by_ip):
    data = record["data"]
    http, dns, flow = data.get("http") or {}, data.get("dns") or {}, data.get("flow") or {}
    queries = dns.get("query") or []
    names = [q.get("rrname") for q in queries if isinstance(q, dict)] if isinstance(queries, list) else []
    host = hosts_by_ip[record["agent"]["ip"]]
    return {
        "@timestamp": datetime.strptime(data["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z"), "module": "network_ids", "event.action": "ids_alert",
        "event.id": "ev-" + digest(record["id"], record["agent"]["ip"])[:14], "host.name": host["hostname"], "host.ip": record["agent"]["ip"], "agent.id": agent_code(record["agent"]["ip"]),
        "source.ip": data.get("src_ip"), "source.port": data.get("src_port"), "destination.ip": data.get("dest_ip"), "destination.port": data.get("dest_port"),
        "network.transport": data.get("proto"), "network.protocol": data.get("app_proto"), "ids.signature": data["alert"]["signature"],
        "ids.signature_id": data["alert"]["signature_id"], "ids.category": data["alert"].get("category"), "ids.severity": data["alert"].get("severity"), "ids.action": data["alert"].get("action"),
        "http.request.method": http.get("http_method"), "url.domain": http.get("hostname"), "url.path": http.get("url"), "http.response.status_code": http.get("status"),
        "user_agent.original": http.get("http_user_agent"), "dns.question.name": names[0] if names else None,
        "network.bytes_out": flow.get("bytes_toserver"), "network.bytes_in": flow.get("bytes_toclient"),
    }


def agent_code(ip):
    return "agent-" + digest("agent", ip)[:8]


def read_windows(path, scenario):
    windows = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            parts = line.strip().split(",")
            if parts[0] == scenario:
                windows.append(tuple(datetime.fromtimestamp(float(p), timezone.utc) for p in parts[2:4]))
    return windows


def near_attack(moment, windows):
    return any(first - WINDOW_MARGIN <= moment <= last + WINDOW_MARGIN for first, last in windows)


def label_of(attacked, moment, windows):
    if attacked:
        return "malicious"
    return None if near_attack(moment, windows) else "benign"


def raw_lines(record):
    text = record.get("full_log", "").strip("\n\r ")
    if "audit" in record["location"]:
        return ["type=" + part.strip() for part in text.split("type=") if part.strip()]
    return [text]


def severity(level):
    return "high" if level >= 10 else "medium" if level >= 5 else "low"


def candidates(path, hosts_by_ip, by_line, attack_lines, attack_names, outside_ips, windows, names_by_ip):
    ids, found, dropped = [], [], collections.Counter()
    with open(path, encoding="utf-8") as handle:
        for text in handle:
            record = json.loads(text)
            ip, location = record["agent"]["ip"], record["location"]
            if ip not in hosts_by_ip:
                dropped["host outside the organization"] += 1
                continue
            if location.endswith("fast.log"):
                dropped["duplicate of eve.json"] += 1
                continue
            if location.endswith("eve.json"):
                event = ids_event(record, hosts_by_ip)
                ids.append(event)
                attacked = bool({event["source.ip"], event["destination.ip"]} & outside_ips) or event["dns.question.name"] in attack_names
                rule = (f"ids-{event['ids.signature_id']}", event["ids.signature"], "suricata")
            else:
                keys = [(names_by_ip[ip], line) for line in raw_lines(record)]
                event = next((by_line[key] for key in keys if key in by_line), None)
                attacked = any(key in attack_lines for key in keys)
                rule = (f"siem-{record['rule']['id']}", record["rule"]["description"], "wazuh")
            if event is None:
                dropped["source line not collected"] += 1
                continue
            label = label_of(attacked, event["@timestamp"], windows)
            if label is None:
                dropped["unlabelled but close to an attack"] += 1
                continue
            found.append({"rule": rule, "level": record["rule"]["level"], "event": event, "label": label, "line": record.get("full_log", "")})
    return ids, found, dropped


def sample(found, first, seed):
    chosen, seen = [], set()
    for label, target in TARGET.items():
        groups = collections.defaultdict(list)
        for item in found:
            if item["label"] == label and item["event"]["@timestamp"] >= first + BASELINE:
                groups[item["rule"][0]].append(item)
        picker = random.Random(f"{seed}:{label}")
        order = sorted(groups)
        picker.shuffle(order)
        for name in order:
            groups[name].sort(key=lambda i: i["event"]["event.id"])
            picker.shuffle(groups[name])
        taken = 0
        for depth in range(PER_RULE):
            for name in order:
                while groups[name] and taken < target:
                    item = groups[name].pop()
                    if item["event"]["event.id"] not in seen:
                        seen.add(item["event"]["event.id"])
                        chosen.append(item)
                        taken += 1
                        break
    return chosen


def alert_from(item, seed):
    event = item["event"]
    rule_id, rule_name, source = item["rule"]
    entities = compact({
        "principal": event.get("user.name"), "asset": event["host.name"], "asset_id": event["agent.id"], "origin": event.get("source.ip"),
        "target": event.get("destination.ip"), "resource": event.get("url.path") or event.get("dns.question.name") or event.get("process.command_line"),
    })
    return {
        "alert_id": "AL-" + digest(seed, event["event.id"], rule_id)[:10], "time": stamp(event["@timestamp"]), "module": event["module"], "source": source,
        "rule_id": rule_id, "rule_name": rule_name, "severity": severity(item["level"]), "title": rule_name,
        "description": f"{rule_name} on {event['host.name']}." + (f" Log line: {item['line'][:600]}" if item["line"] else ""),
        "entities": entities, "event_ids": [event["event.id"]],
    }


def stamp(moment):
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def neutral(text, scenario):
    for old, new in [(scenario, ALIASES[scenario]), *NEUTRAL]:
        text = re.sub(re.escape(old), new, text, flags=re.I)
    return text


def write_jsonl(path, rows, scenario):
    with open(path, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(neutral(json.dumps(row, ensure_ascii=False, separators=(",", ":")), scenario) + "\n")


def listing(hosts):
    return "\n".join(
        f"  - {host['hostname']}: {', '.join(host['ipv4_addresses'])}" + (f", assigned user {host['username']}" if host.get("username") else "")
        for _, host in sorted(hosts.items())
    )


def own_domain(root):
    names = [os.path.basename(p) for p in glob.glob(f"{root}/gather/intranet_server/logs/apache2/intranet.*-access.log*")]
    return next(m.group(1) for m in (re.match(r"intranet\.(.+)-access\.log", n) for n in names) if m)


def contract(events, hosts, scenario, domain):
    actions = collections.defaultdict(collections.Counter)
    fields = collections.defaultdict(collections.Counter)
    for event in events:
        actions[event["module"]][event["event.action"]] += 1
        fields[event["module"]].update(k for k, v in event.items() if v is not None)
    common = {"@timestamp", "module", "event.id", "event.action", "host.name", "host.ip", "agent.id"}
    table = "\n".join(
        f"| {module} | {DESCRIPTIONS[module]} | {', '.join(a for a, _ in actions[module].most_common(24))} | {', '.join(sorted(set(fields[module]) - common))} |"
        for module in sorted(actions)
    )
    own = {name: host for name, host in hosts.items() if "ext_mail" not in host["groups"]}
    foreign = {name: host for name, host in hosts.items() if name not in own}
    first, last = min(e["@timestamp"] for e in events), max(e["@timestamp"] for e in events)
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "linux_contract.template.md"), encoding="utf-8") as handle:
        template = handle.read()
    text = template.replace("{{TABLE}}", table).replace("{{INVENTORY}}", listing(own)).replace("{{FOREIGN}}", listing(foreign)).replace("{{DOMAIN}}", domain).replace("{{FIRST}}", stamp(first)[:10]).replace("{{LAST}}", stamp(last)[:10])
    return neutral(text, scenario)


DESCRIPTIONS = {
    "web_access": "Apache access logs of the intranet, cloud share, webmail and reverse proxy", "web_error": "Apache error logs", "auth": "auth.log: sshd, su, sudo, PAM, cron sessions",
    "audit": "Linux auditd records", "mail": "Dovecot and Exim", "webmail": "Horde application log", "dns": "Resolver queries and replies on the firewall",
    "vpn": "OpenVPN server log", "syslog": "Other syslog lines", "network_ids": "Suricata alerts",
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("scenario", choices=sorted(ALIASES))
    parser.add_argument("--public", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    scenario, public = args.scenario, args.public
    with open(f"{public}/ait_ads/server_configs/{scenario}.yaml", encoding="utf-8") as handle:
        inventory = yaml.safe_load(handle)
    hosts = {name: host for name, host in inventory.items() if monitored(name, host)}
    attackers = {ip for name, host in inventory.items() if "attacker" in (host.get("groups") or []) for ip in host["ipv4_addresses"]}
    names_by_ip = {host["default_ipv4_address"]: name for name, host in hosts.items()}
    hosts_by_ip = {host["default_ipv4_address"]: host for host in hosts.values()}
    agents = {ip: agent_code(ip) for ip in hosts_by_ip}
    events, by_line, attack_lines, attack_names, skipped = collect_events(f"{public}/ait_lds/{scenario}", hosts, agents)
    domain = own_domain(f"{public}/ait_lds/{scenario}")
    windows = read_windows(f"{public}/ait_ads/raw/labels.csv", scenario)
    ids, found, dropped = candidates(f"{public}/ait_ads/x/{scenario}_wazuh.json", hosts_by_ip, by_line, attack_lines, attack_names, attackers, windows, names_by_ip)
    events += ids
    events.sort(key=lambda e: (e["@timestamp"], e["event.id"]))
    chosen = sample(found, events[0]["@timestamp"], f"{SEED}:{scenario}")
    pairs = sorted(((alert_from(i, SEED), i["label"]) for i in chosen), key=lambda p: p[0]["alert_id"])
    os.makedirs(args.out, exist_ok=True)
    with open(f"{args.out}/adapter_contract.md", "w", encoding="utf-8") as handle:
        handle.write(contract(events, hosts, scenario, domain))
    with open(f"{args.out}/gate.yaml", "w", encoding="utf-8") as handle:
        handle.write(neutral(GATE.format(domain=domain), scenario))
    write_jsonl(f"{args.out}/events.jsonl", (compact({**e, "@timestamp": stamp(e["@timestamp"])}) for e in events), scenario)
    write_jsonl(f"{args.out}/alerts.jsonl", (a for a, _ in pairs), scenario)
    write_jsonl(f"{args.out}/truth.jsonl", ({"alert_id": a["alert_id"], "label": label, "variant": a["rule_id"]} for a, label in pairs), scenario)
    print(json.dumps({"events": len(events), "unparsed_lines": sum(skipped.values()), "candidates": collections.Counter(i["label"] for i in found), "dropped": dropped, "sampled": collections.Counter(label for _, label in pairs)}))


GATE = """version: 1
org_domains: [{domain}]
org_tenants: []
allowed_external_domains: []
fields:
  event_id: [event.id]
  timestamp: ['@timestamp']
  durable_id: [agent.id]
  client_device: [device.id]
  record_type: [event.action]
  principal: [user.name]
  origin: [source.ip]
  command: [process.command_line]
  outcome: [event.outcome]
  untrusted_text: ['*']
"""


if __name__ == "__main__":
    main()
