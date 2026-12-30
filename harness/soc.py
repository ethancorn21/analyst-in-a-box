import hashlib
import ipaddress
import re
import uuid
from datetime import datetime, timedelta, timezone

from .adapter import SIEMAdapter
from .clock import TimeSpecError, iso, parse_duration, parse_time
from .dossier import FOUR_WAY_ALIASES, one_line
from .gates import PLACEHOLDER, is_real, lowered, named_in_contract, scalars
from .runner import strip_leaks
from .schema import GENERIC_ENTITIES, ORIGIN_DETAIL, SHARED_KEYS, strip_comments
from .world import CONNECTOR_CATALOG, words_in

ENTITY_KEYS = ("principal", "asset", "session", "origin", "resource", "target")
SEVERITIES = ("informational", "low", "medium", "high", "critical")
SEVERITY_ALIASES = {"info": "informational", "moderate": "medium", "med": "medium", "severe": "critical", "crit": "critical"}
MIN_ENTITY_CHARS = 2
SHOWN = 300


class SocError(ValueError):
    pass


def digest(*parts):
    return hashlib.sha256("\x1f".join(map(str, parts)).encode()).hexdigest()[:10]


def severity_of(alert):
    text = lowered(alert.get("severity") or "")
    text = SEVERITY_ALIASES.get(text, text)
    return text if text in SEVERITIES else "unknown"


def severity_rank(name):
    return SEVERITIES.index(name) if name in SEVERITIES else -1


def network_of(value):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


class Ignored:
    def __init__(self, values):
        self.values = GENERIC_ENTITIES | {lowered(value) for value in values}
        self.networks = [network for network in map(network_of, self.values) if network]

    def __contains__(self, value):
        if not is_real(value) or len(value) < MIN_ENTITY_CHARS or value in self.values:
            return True
        address = network_of(value)
        return address is not None and any(address.version == network.version and address.subnet_of(network) for network in self.networks)


def entities_of(alert):
    entities = alert.get("entities")
    entities = entities if isinstance(entities, dict) else {}
    return {key: list(dict.fromkeys(value for value in scalars(entities.get(key)) if is_real(value))) for key in ENTITY_KEYS if entities.get(key) not in (None, "", [])}


def time_of(alert):
    try:
        return parse_time(alert.get("time"))
    except (TimeSpecError, ValueError, OverflowError, OSError):
        return None


class Sighting:
    def __init__(self, alert, position):
        if not isinstance(alert, dict):
            raise SocError(f"alerts[{position}] must be a JSON object")
        self.alert = strip_leaks(alert)[0]
        self.key = str(self.alert.get("alert_id") or f"unnamed-{position + 1}")
        self.moment, self.entities, self.position = time_of(self.alert), entities_of(self.alert), position

    def order(self):
        return (self.moment is None, self.moment or datetime.min.replace(tzinfo=timezone.utc), self.position)


def linked_groups(sightings, span, ignored):
    parent = list(range(len(sightings)))

    def root(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index
    last_seen = {}
    for index, sighting in enumerate(sightings):
        if sighting.moment is None:
            continue
        for value in {lowered(value) for values in sighting.entities.values() for value in values}:
            if value in ignored:
                continue
            before = last_seen.get(value)
            if before is not None and sighting.moment - sightings[before].moment <= span:
                parent[root(index)] = root(before)
            last_seen[value] = index
    groups = {}
    for index, sighting in enumerate(sightings):
        groups.setdefault(root(index), []).append(sighting)
    return list(groups.values())


def shared_between(group, ignored):
    seen = {}
    for sighting in group:
        for role, values in sighting.entities.items():
            for value in values:
                if lowered(value) not in ignored:
                    entry = seen.setdefault(lowered(value), {"value": value, "roles": [], "alert_ids": []})
                    entry["roles"] += [role] if role not in entry["roles"] else []
                    entry["alert_ids"] += [sighting.key] if sighting.key not in entry["alert_ids"] else []
    return sorted((entry for entry in seen.values() if len(entry["alert_ids"]) > 1), key=lambda entry: -len(entry["alert_ids"]))


def focus_of(group, shared, modules):
    first = group[0].key
    if not shared:
        return f"Single alert: triage {first} on the five axes."
    lead = shared[0]
    across = f" across {', '.join(modules)}" if len(modules) > 1 else ""
    return (f"Start with {lead['roles'][0]} {one_line(lead['value'], 80)}, which links {len(lead['alert_ids'])} alerts{across}. "
            f"Read {first} first: it is the earliest. Give each alert its own evidence and its own verdict.")


def incident(group, ignored):
    severity = max((severity_of(sighting.alert) for sighting in group), key=severity_rank)
    timed = [sighting.moment for sighting in group if sighting.moment is not None]
    modules = sorted({str(sighting.alert.get("module") or "unknown") for sighting in group})
    shared, entities = shared_between(group, ignored), {}
    for sighting in group:
        for role, values in sighting.entities.items():
            entities[role] = list(dict.fromkeys(entities.get(role, []) + values))
    return {"incident_id": f"INC-{digest(*sorted(sighting.key for sighting in group))}", "severity": severity, "alert_ids": [sighting.key for sighting in group],
            "alert_count": len(group), "modules": modules, "shared_entities": shared, "entities": entities,
            "first_seen": iso(min(timed)) if timed else None, "last_seen": iso(max(timed)) if timed else None,
            "timeline": [{"time": iso(sighting.moment) if sighting.moment else None, "alert_id": sighting.key, "module": sighting.alert.get("module"),
                          "severity": severity_of(sighting.alert), "title": one_line(sighting.alert.get("title") or sighting.alert.get("rule_id") or "", SHOWN)} for sighting in group],
            "recommended_focus": focus_of(group, shared, modules)}


def correlate_incidents(alerts, window="4h", ignore=()):
    if not isinstance(alerts, list):
        raise SocError("alerts must be a list of alert objects")
    span = parse_duration(window)
    if span <= timedelta(0):
        raise SocError(f"window {window!r} must be a positive duration such as 4h")
    sightings, ignored = {}, Ignored(ignore)
    for position, alert in enumerate(alerts):
        sighting = Sighting(alert, position)
        sightings.setdefault(sighting.key, sighting)
    groups = linked_groups(sorted(sightings.values(), key=Sighting.order), span, ignored)
    return sorted((incident(group, ignored) for group in groups), key=lambda item: (-severity_rank(item["severity"]), -item["alert_count"], item["first_seen"] or "~"))


TELEMETRY_KINDS = {
    "email": {"email", "mail", "exchange", "mailbox", "inbox", "m365", "o365", "office365", "gmail", "workspace"},
    "identity": {"idp", "identity", "okta", "entra", "entraid", "signin", "sign", "sso", "mfa", "azuread"},
    "saas": {"saas", "sharepoint", "onedrive", "m365", "o365", "office365", "workspace", "oauth", "consent", "sharing", "drive"},
    "endpoint": {"edr", "endpoint", "falcon", "sentinelone", "defender", "sysmon"},
    "cloud": {"cloudtrail", "guardduty", "aws", "azure", "gcp", "cloud"},
    "itsm": {"itsm", "ticket", "tickets", "servicenow", "jira"},
    "code": {"github", "gitlab", "bitbucket", "git", "repo", "repos", "repository", "repositories", "cicd", "pipeline", "pipelines", "jenkins"},
    "host": {"linux", "journald", "journalctl", "systemd", "auditd", "sshd", "ufw", "fail2ban"},
}
CATEGORY_KINDS = {"idp": {"identity"}, "edr": {"endpoint"}, "cloud": {"cloud"}, "itsm": {"itsm"}, "host": {"host"}}


def playbook(identity, title, hypothesis, telemetry, keys, events, steps, benign, escalate, mitre):
    return {"id": identity, "title": title, "hypothesis": hypothesis, "needs_telemetry": telemetry, "needs_keys": keys, "event_words": events, "steps": steps,
            "benign_explanations": benign, "escalate_when": escalate, "mitre": mitre}


HUNT_PLAYBOOKS = {entry["id"]: entry for entry in (
    playbook("hidden_mail_rules", "Mail rules that hide or forward", "Someone inside a mailbox made a rule that hides replies or copies mail outside.",
             ("email", "saas"), ("principal", "origin", "destination"), {"rule", "forward", "forwarding", "inbox", "mailbox", "delegate"},
             ["Count rule and forwarding changes by {principal} and {origin} over 30 days.", "Fetch each rule whole that deletes, moves to an unusual folder, marks as read or forwards to {destination}.",
              "For each hit, compare {origin} with the owner's own baseline and read what the session did next."],
             "The owner sorts newsletters from their usual device.", "The rule hides security, payment or reply mail, or forwards outside the organization, with no authorization.", ["T1564.008", "T1114.003"]),
    playbook("unverified_oauth_consents", "App consents from unknown publishers", "A user or admin approved an app that reads mail or files for an attacker.",
             ("identity", "saas"), ("principal", "target", "origin"), {"consent", "oauth", "grant", "application", "app"},
             ["List app consents and grants by {target} and {principal} over 90 days, rarest first.", "Fetch each rare one whole: publisher, tenant, permissions, who approved it.",
              "Look for the app's own sign-ins and data access after the consent, by {origin}."],
             "A reviewed app that a change ticket names, approved by an administrator.", "The publisher is unverified, the app has high privileges or offline access, or no ticket names it.", ["T1528", "T1550.001"]),
    playbook("session_without_durable_id", "Sessions that lost their device", "A stolen session token is used from somewhere the device never was.",
             ("identity", "saas"), ("session", "asset", "origin", "principal"), {"session", "token", "authentication", "signin", "login"},
             ["Group events by {session} and list the distinct {asset} and {origin} values over 14 days.", "Keep sessions that have a durable {asset} on some rows and none on later rows from a new {origin}.",
              "Fetch those sessions whole, and what {principal} did after the switch."],
             "One module never logs the device, so the gap is in the logs and not in the session.", "The same session appears from a new origin without the device it began on.", ["T1539", "T1550.004"]),
    playbook("lookalike_external_egress", "Shares and mail to look-alike domains", "Data leaves to a domain that imitates ours or a partner's.",
             ("saas", "email"), ("destination", "principal"), {"share", "shared", "email", "mail", "forward", "upload", "download", "invite"},
             ["List every outside {destination} domain over 30 days, rarest first.", "Compare each one, character by character, with our own domains and approved partners.",
              "For each near match, fetch whole records of what {principal} sent."],
             "A new customer or supplier that a ticket or contract names.", "The domain imitates one of ours or a partner's, whatever the reason given.", ["T1583.001", "T1567"]),
    playbook("weak_auth_changes", "Admin changes with weak approval", "Someone talked the help desk into a reset, or approved their own change.",
             ("itsm", "identity"), ("principal", "target", "authorization record"), {"reset", "mfa", "enrolled", "password", "ticket", "change", "request", "helpdesk", "policy"},
             ["List password resets, MFA changes and policy changes by {principal} and {target} over 30 days.", "Join each to its record in {authorization record}.",
              "Keep those with no record, a record made afterwards, the same requester and approver, or identity checked only by facts a caller can state."],
             "A record made before the change, approved by someone else, with a callback to a number on file.", "The change came first, or nobody independent checked it.", ["T1556", "T1098"]),
    playbook("encoded_lotl_execution", "Encoded and living-off-the-land commands", "Built-in tools run hidden or downloaded code.",
             ("endpoint",), ("asset", "principal"), {"process", "script", "command", "execution", "powershell"},
             ["Count script hosts and system tools by parent process and {asset} over 14 days, rarest first.", "Keep command lines that are encoded, download code or start from an office or mail program.",
              "Fetch the process tree and network activity for each on {asset} by {principal}."],
             "A management agent runs the same command on many hosts at a scheduled time.", "The command is rare, hides its content and was started by a document, a browser or a new account.", ["T1059", "T1218", "T1027"]),
    playbook("privilege_or_persistence_burst", "Dormant accounts that wake up with new power", "An attacker revives a quiet account, then adds privileges and ways back in.",
             ("identity", "cloud", "endpoint"), ("principal", "target", "origin"), {"role", "privilege", "group", "key", "credential", "admin", "service", "task", "persistence", "created", "installed", "added"},
             ["List role grants, new keys, new MFA methods, services and scheduled tasks by {principal} and {target} over 30 days.", "Keep accounts with no activity in the 30 days before, or with several such changes inside one hour.",
              "Fetch each change whole and check {origin} against the baseline."],
             "A planned onboarding or deployment that a ticket names.", "The account was quiet, the changes come in a burst and no authorization names them.", ["T1078", "T1098", "T1136"]),
    playbook("oauth_scope_creep", "Approved apps that gain access", "An app that was reviewed once now holds more permissions, or its token is used by someone else.",
             ("identity", "saas"), ("principal", "target", "origin"), {"oauth", "scope", "permission", "permissions", "grant", "application", "app", "token"},
             ["List every permission change on an existing app by {target} and {principal} over 90 days, and compare the scopes before and after with the ones that were approved.",
              "Count each app's data access by {origin} over 30 days, and keep addresses that its vendor or owner never used before.",
              "Fetch whole records of what the app read after the change or from the new {origin}: mail, files, code, customer data."],
             "A ticket made before the change names the app and each new scope, and the app runs from its usual addresses.",
             "New scopes reach mail, files or administration with no review, or the app reads sensitive data from an unapproved address.", ["T1098", "T1528", "T1550.001"]),
    playbook("insider_departure_exfil", "Leavers who take data with them", "Someone who is leaving copies code or files out slowly enough to stay under every volume alert.",
             ("saas", "code"), ("principal", "resource", "destination"), {"clone", "cloned", "download", "downloaded", "upload", "uploaded", "share", "shared", "link", "export", "exported", "archive"},
             ["Get the leavers and their last days from HR or ticket records. For each {principal}, count the different {resource} values cloned or downloaded per day over 60 days, against their own earlier months and their team.",
              "List uploads to personal cloud storage and new anonymous or public links by {principal} and {destination}.",
              "Fetch those records whole, and check for any use of the account, its keys or its tokens after the last day."],
             "A handover that the manager confirms in a ticket, to an internal destination.",
             "The number of different repositories or folders grows as the last day comes closer, data goes to a personal or public place, or the account is used after the last day.", ["T1213.003", "T1567.002", "T1078"]),
    playbook("ci_role_trust_and_cloud_pivot", "Pipelines that can reach production", "A role trusts more than the main branch, so any branch, fork or stolen token becomes production access.",
             ("cloud", "code"), ("principal", "target", "origin"), {"assume", "assumed", "role", "trust", "policy", "federated", "oidc", "workflow", "pipeline", "token", "deploy"},
             ["Read the trust policy of every role that a pipeline or an outside identity can assume. Flag wildcards, and any that do not name the exact repository and the main branch or a protected environment.",
              "Count role assumptions by {principal}, {target} and {origin} over 30 days, and keep those from another branch, a fork, or an address that is not a build runner.",
              "Fetch whole records of what each kept session did next: secrets read, new keys, new roles, data copied."],
             "A reviewed release from the main branch, on a known runner, that a deployment record names.",
             "A production role was assumed from a branch or an address outside the release process, whatever the session did next.", ["T1078.004", "T1098.003", "T1550.001"]),
    playbook("linux_ssh_burst_and_keys", "SSH bursts and keys that login history never shows", "Someone runs commands over SSH without a terminal, or added a key so that they can come back.",
             ("host",), (), {"ssh", "sshd", "accepted", "publickey", "login", "authentication", "key"},
             ["Read accepted SSH logins for 30 days from the journal (identifiers sshd and sshd-session) or /var/log/auth.log. Count them by account, source address, method, key fingerprint and hour, rarest first.",
              "Compare that count with last. A command run over SSH, scp, sftp and port forwarding open no terminal, so last and wtmp do not show them. Keep bursts of short connections, and any key, address or hour that is new for the account.",
              "For each account, read the mode, owner and change time of authorized_keys, then list its key fingerprints and options. Flag new keys, keys nobody can name, and the options command=, environment= and cert-authority.",
              "Read PasswordAuthentication, KbdInteractiveAuthentication, PermitRootLogin and AuthorizedKeysCommand in sshd_config and every file under sshd_config.d. The first value read wins, so a drop-in can turn passwords back on."],
             "A deployment or backup job that its owner names, with its own key, from its usual address, on a schedule.",
             "A key that nobody can name was added or used, a burst comes from a new address after failed logins, or password login came back without a change record.", ["T1021.004", "T1098.004", "T1078"]),
    playbook("linux_priv_esc_and_sudo", "Paths from an ordinary account to root", "An account became root, or can do so at any time, by a path that nobody approved.",
             ("host",), (), {"sudo", "su", "uid", "privilege", "group", "usermod", "pkexec"},
             ["Read sudo, su and pkexec records for 30 days. Count them by account, target user and command. Keep those with no terminal (TTY=unknown), and commands that open a shell or an editor.",
              "Read the mode, owner and change time of /etc/sudoers and each file in /etc/sudoers.d. Contents need root: ask the operator to list NOPASSWD, wildcard and ALL rules.",
              "List the members of docker, lxd, incus-admin, sudo, wheel, disk, libvirt and shadow with getent group. Treat docker and lxd as root, because a container can mount the host's file system.",
              "List SUID and SGID files on local file systems, and compare them with the package manager's list. Look first in home, /tmp, /var/tmp, /dev/shm, /opt and /usr/local, and at interpreters and editors."],
             "An administrator or a configuration tool runs known commands, and each group member has a stated reason.",
             "A service account uses sudo or a container group, a sudo rule changed without a record, or a SUID file belongs to no package.", ["T1548.001", "T1548.003", "T1611"]),
    playbook("linux_persistence_and_deleted_procs", "Ways back in, and programs that hide their file", "An attacker left something that starts by itself, or runs a program whose file was removed.",
             ("host",), (), {"systemd", "unit", "service", "timer", "cron", "crontab", "started", "installed", "process"},
             ["List system and user units and timers, newest file first, in /etc/systemd/system, ~/.config/systemd/user and /run/systemd. Read ExecStart and any drop-in, and flag commands that run from a temporary or home folder. Check which accounts have linger on.",
              "Read /etc/crontab, /etc/cron.d, the cron.daily family, your own crontab and the at queue. Other users' crontabs need root: ask the operator.",
              "Check the change time of /etc/profile.d, /etc/bash.bashrc, /etc/rc.local and each readable ~/.bashrc and ~/.profile. /etc/ld.so.preload is normally absent: any entry needs an owner.",
              "List running programs whose /proc/<pid>/exe link ends in (deleted) or points to a memfd. Without root you see only your own processes, so say how many you could not read."],
             "A package upgrade replaced the program and the service has not restarted yet: the package log shows it at the same time, and the path is a system path.",
             "A unit, job or profile line that no package or person owns, any unexplained ld.so.preload entry, or a deleted program that ran from /tmp, /dev/shm or a memfd.",
             ["T1543.002", "T1053.003", "T1053.006", "T1546.004", "T1574.006", "T1070.004"]),
    playbook("linux_exposed_listeners_and_proxies", "Services that the firewall does not really cover", "A service is reachable from outside although everyone believes that the firewall blocks it.",
             ("host",), (), {"listen", "listening", "port", "firewall", "block", "allow", "proxy", "tunnel"},
             ["List listening sockets. Sort them into loopback, private or overlay, and every address (0.0.0.0, [::] or *). For each one on every address, name the owner and what besides the host firewall protects it.",
              "Check container port mappings. Docker writes its own forwarding rules, so a published port is reachable even when UFW denies it, unless it is bound to 127.0.0.1 or filtered in the DOCKER-USER chain. A published port can lack a line in ss.",
              "Compare IPv4 with IPv6: listeners, a global IPv6 address, IPV6= in /etc/default/ufw, and the rules in both families. A service closed on IPv4 can be open on IPv6.",
              "List what overlay networks, reverse proxies and tunnels forward (Tailscale serve, WireGuard peers, proxy upstreams, ssh -R), and check that each target port has a listener. Any local user can claim a free port above 1023 and receive its traffic."],
             "A public service that its owner names, or a listener that only a private or overlay address can reach.",
             "An administration page, database or container API answers on every address, IPv6 is open where IPv4 is closed, or a proxy points to a port that nothing holds.", ["T1190", "T1133", "T1572"]),
    playbook("linux_log_health_and_audit_gaps", "What this host would never tell you", "An attack here would leave no record, or a record that root can erase.",
             ("host",), (), {"log", "journal", "audit", "auditd", "rotate", "retention", "suppressed", "disk"},
             ["Read the journal's size, its oldest entry and its limits. Count lines per unit for one day: one noisy unit can push out weeks of security events. Look for suppressed messages.",
              "Check whether auditd runs and has rules for command execution and for changes to accounts, sudoers and SSH keys. Without them, most commands that an attacker runs leave no record.",
              "Check whether logs leave the host (rsyslog forwarding, journal upload or an agent) and when the last one arrived. Without that, root can change every record here.",
              "Check for file-integrity monitoring (AIDE, OSSEC or Wazuh) with a baseline kept elsewhere, and for DNS and outbound connection logs. Record each missing one as a blind spot."],
             "A small host whose owner knows the gap and accepted it in writing.",
             "Records are missing for a time when the host was up, logging was reduced or stopped without a change record, or forwarding stopped.", ["T1562.001", "T1562.012", "T1070.002"]),
    playbook("linux_container_and_credential_hygiene", "Container control and loosely guarded secrets", "A local account or a container can take the host, or read a credential that opens another system.",
             ("host",), (), {"container", "docker", "lxd", "incus", "socket", "privileged", "credential", "token"},
             ["Read the mode and owner of the control sockets (/var/run/docker.sock, containerd, LXD and incus), and check that no container API listens on the network. Anyone who can write to one is root.",
              "If you already have read access, list containers that are privileged, share the host's network or process space, add capabilities, or mount /, /etc, /root or a control socket. Do not ask for docker or lxd membership to do this: ask the operator for the list.",
              "Read only the mode and owner, never the contents, of private SSH keys, ~/.aws, ~/.kube, ~/.docker/config.json, .env, .netrc and token files. Flag any mode that lets a group or everyone read or write.",
              "Check the folders above them as well. A 644 file inside a 700 folder is not exposed to other users today, but a copy or backup will be."],
             "A public key or a certificate that is meant to be read, or a monitoring container with a read-only mount that its owner names.",
             "A private key or token is open to other users, a socket is writable by everyone, or a container that takes outside traffic holds the control socket.", ["T1610", "T1611", "T1552.001", "T1552.004"]),
    playbook("tampered_or_silent_logging", "Logs that were turned off or went quiet", "An attacker blinds the defenders first, so the missing events are the evidence.",
             ("cloud", "endpoint", "identity"), ("principal", "resource"), {"logging", "log", "logs", "audit", "trail", "sensor", "agent", "retention", "policy", "stop", "stopped", "disabled"},
             ["List every change to audit or security logging by {principal} and {resource} over 90 days: trails stopped, storage access logs off, shorter retention, new exclusions, sensors removed.",
              "Count events per source and per host for each day over 30 days: cloud audit, storage, VPN, identity, endpoint. Flag any that dropped to zero or far below normal.",
              "For each gap, fetch the last events before it and search every other source for what the same accounts and hosts did during it."],
             "A maintenance window that a ticket names, after which the events came back.",
             "Logging was changed with no authorization, or a source went quiet while its host or account stayed active elsewhere.", ["T1562.008", "T1562.001"]),
)}
FIELD_LIKE = re.compile(r"[._@]|[a-z][A-Z]")
DIALECT_LINE = re.compile(r"(?im)^\s*[-*]?\s*dialect:\s*(.+)$")


def section(contract, title):
    inside = []
    for line in strip_comments(contract).splitlines():
        if line.startswith("#"):
            if inside:
                break
            inside = [line] if title in line.lower() else []
        elif inside:
            inside.append(line)
    return inside[1:]


def contract_modules(contract):
    modules = {}
    for line in section(contract, "connected modules"):
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if not line.lstrip().startswith("|") or len(cells) < 2 or cells[0].lower() == "module" or not cells[0].strip("-: ") or PLACEHOLDER.search(cells[0]):
            continue
        events = [event.strip() for event in PLACEHOLDER.sub("", cells[3]).split(",") if event.strip()] if len(cells) > 3 else []
        modules[cells[0]] = {"kinds": kinds_in(" ".join(cells[:2])), "events": events}
    return modules


def kinds_in(text):
    words = set(words_in(text)) | set(re.findall(r"[a-z0-9]+", text.lower()))
    kinds = {kind for kind, hints in TELEMETRY_KINDS.items() if words & hints}
    return kinds - {"cloud"} if "saas" in kinds else kinds


def key_fields(contract, concept, modules=()):
    named = [name for name in named_in_contract(contract, concept) if name not in modules]
    named = [name for name in named if FIELD_LIKE.search(name) and not ORIGIN_DETAIL.search(name)] or named
    if named:
        return {"fields": list(dict.fromkeys(named)), "source": "contract"}
    if contract.strip():
        return {"fields": [], "source": "missing from the contract"}
    return {"fields": list(SHARED_KEYS[concept][:3]), "source": "assumed: check against real rows"}


def wanted_playbooks(focus):
    names = [focus] if isinstance(focus, str) else list(focus or [])
    if not names:
        return list(HUNT_PLAYBOOKS.values())
    found = [entry for entry in HUNT_PLAYBOOKS.values() if any(str(name).strip().lower() in f"{entry['id']} {entry['title'].lower()}" for name in names if str(name).strip())]
    if not found:
        raise SocError(f"no hunt matches {', '.join(map(str, names))[:80]!r}; choose from {', '.join(HUNT_PLAYBOOKS)}")
    return found


def world_values(world_model):
    return world_model if isinstance(world_model, dict) else world_model.to_dict() if world_model is not None else {}


def plan_hunt(entry, contract, modules, seen_kinds):
    fields = {concept: key_fields(contract, concept, modules) for concept in entry["needs_keys"]}
    useful = {name: module for name, module in modules.items() if module["kinds"] & set(entry["needs_telemetry"])}
    missing = [concept for concept, found in fields.items() if not found["fields"]]
    blind = not useful and not seen_kinds & set(entry["needs_telemetry"])
    reasons = [f"no connected source logs {' or '.join(entry['needs_telemetry'])} activity"] if blind else []
    reasons += [f"the contract names no field for {', '.join(missing)}"] if missing else []
    names = {concept: "/".join(found["fields"]) or f"<{concept}: no field>" for concept, found in fields.items()}
    steps = [re.sub(r"\{([\w ]+)\}", lambda match: names.get(match.group(1), match.group(0)), step) for step in entry["steps"]]
    events = [event for module in useful.values() for event in module["events"] if set(words_in(event)) & entry["event_words"]]
    unseen = any(module["events"] for module in useful.values()) and not events
    notes = ["The contract lists no event type that looks like this. Check that it is logged before you trust an empty result."] if unseen else []
    return {"hunt_id": entry["id"], "title": entry["title"], "status": "blind_spot" if reasons else "ready", "blind_spot_reasons": reasons, "hypothesis": entry["hypothesis"],
            "modules": sorted(useful), "event_types": list(dict.fromkeys(events)), "notes": notes, "fields": fields, "steps": steps, "benign_explanations": entry["benign_explanations"],
            "escalate_when": entry["escalate_when"], "mitre": entry["mitre"]}


def plan_hunts(contract="", world_model=None, focus=None):
    contract, world = contract or "", world_values(world_model)
    modules = contract_modules(contract)
    seen_kinds = {kind for identity in world.get("connected_stack") or [] for kind in CATEGORY_KINDS.get(CONNECTOR_CATALOG[identity]["category"], ())}
    hunts = sorted((plan_hunt(entry, contract, modules, seen_kinds) for entry in wanted_playbooks(focus)), key=lambda hunt: hunt["status"] != "ready")
    dialect = DIALECT_LINE.search(strip_comments(contract))
    return {"dialect": one_line(dialect.group(1), SHOWN) if dialect else "not stated: set the adapter contract first", "hunts": hunts,
            "ready": [hunt["hunt_id"] for hunt in hunts if hunt["status"] == "ready"], "blind_spots": [hunt["hunt_id"] for hunt in hunts if hunt["status"] == "blind_spot"],
            "context": {name: world.get(name) or [] for name in ("org_domains", "approved_partners", "crown_jewels", "known_automation")},
            "rules": ["Read-only, with a time range and a row cap on every search.", "Count first, then read whole records.",
                      "Zero rows prove absence only when a broader search on the same source returns rows.", "Known automation is context, never a reason to skip a hit.",
                      "Record every hunt with record_hunt, including the clean ones."]}


HUNT_OUTCOMES = ("hit", "clean", "blind_spot", "inconclusive")


def record_hunt(hunt_id, outcome, summary, queries_run=0, control_rows=0, entities=None, event_ids=None, severity="medium", time=None, module=None):
    if hunt_id not in HUNT_PLAYBOOKS and not re.fullmatch(r"[a-z0-9_-]{3,60}", str(hunt_id)):
        raise SocError(f"hunt_id must be one of {', '.join(HUNT_PLAYBOOKS)}, or a short name of your own")
    if outcome not in HUNT_OUTCOMES:
        raise SocError(f"outcome must be one of {', '.join(HUNT_OUTCOMES)}")
    if not str(summary or "").strip():
        raise SocError("summary must say what was searched and what the rows showed")
    if outcome == "hit" and not (isinstance(entities, dict) and entities):
        raise SocError("a hit needs entities, so that it can be investigated as an alert")
    level = severity_of({"severity": severity})
    if level == "unknown":
        raise SocError(f"severity must be one of {', '.join(SEVERITIES)}")
    moment, notes = iso(parse_time(time) if time else datetime.now(timezone.utc)), []
    if outcome == "clean" and not (queries_run > 0 and control_rows > 0):
        outcome = "inconclusive"
        notes.append("Recorded as inconclusive: a clean result needs at least one search that ran and a broader control search that returned rows.")
    title = HUNT_PLAYBOOKS[hunt_id]["title"] if hunt_id in HUNT_PLAYBOOKS else hunt_id
    identity = f"HUNT-{digest(hunt_id, moment, summary)}"
    alert = {"alert_id": identity, "time": moment, "module": module or "threat_hunt", "rule_id": f"HUNT-{hunt_id}", "severity": level, "title": title,
             "description": one_line(summary, 1000), "entities": entities, "event_ids": event_ids or []} if outcome == "hit" else None
    return {"record_id": identity, "hunt_id": hunt_id, "title": title, "outcome": outcome, "summary": one_line(summary, 1000), "queries_run": queries_run,
            "control_rows": control_rows, "recorded_at": iso(datetime.now(timezone.utc)), "alert": alert, "notes": notes,
            "next": "Open it with start_case and investigate it like any alert." if alert else "Nothing to escalate." if outcome == "clean" else "List it as a gap in the coverage map."}


DIALECTS = {"sigma": "sigma", "spl": "spl", "splunk": "spl", "kql": "kql", "sentinel": "kql", "defender": "kql", "cql": "cql", "logscale": "cql", "crowdstrike": "cql",
            "esql": "esql", "es|ql": "esql", "elastic": "esql", "s1ql": "s1ql", "sentinelone": "s1ql", "yaral": "yaral", "yara-l": "yaral", "datadog": "datadog", "okta": "okta"}
TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")
SIGMA_PARTS = re.compile(r"(?m)^(logsource|detection):")
RULE_CHARS = 20_000


def quoted(text):
    return '"' + str(text).replace("\\", "\\\\").replace('"', '\\"') + '"'


def techniques_in(mitre):
    given = [mitre] if isinstance(mitre, str) else list(mitre or [])
    found = [str(value).strip().upper() for value in given if str(value).strip()]
    wrong = next((value for value in found if not TECHNIQUE.fullmatch(value)), None)
    if wrong:
        raise SocError(f"mitre: {wrong[:40]!r} is not a technique id such as T1114.003")
    return found


def check_rule_text(query):
    for text in (query, query.lower()):
        SIEMAdapter().check_read_only(text)


def sigma_yaml(identity, title, description, level, techniques, false_positives, kind, query):
    lines = [f"title: {quoted(title)}", f"id: {uuid.uuid5(uuid.NAMESPACE_URL, identity)}", "status: experimental", f"description: {quoted(description)}"]
    lines += ["tags:"] + [f"  - attack.{technique.lower()}" for technique in techniques] if techniques else []
    lines += ["falsepositives:", f"  - {quoted(false_positives)}", f"level: {level}"]
    if kind == "sigma":
        return "\n".join(lines + [query.rstrip()])
    return "\n".join(lines + ["x_native_query:", f"  dialect: {kind}", "  query: |", *(f"    {line}" for line in query.splitlines())])


def draft_detection(title, dialect, query, description, severity="medium", mitre=None, fp_notes="", source_finding_id=None):
    for name, value in (("title", title), ("query", query), ("description", description)):
        if not isinstance(value, str) or not value.strip():
            raise SocError(f"{name} must be non-empty text")
    kind, level, query = DIALECTS.get(lowered(dialect)), severity_of({"severity": severity}), query.strip()
    if kind is None:
        raise SocError(f"unknown dialect {str(dialect)[:40]!r}: use one of {', '.join(sorted(set(DIALECTS.values())))}")
    if level == "unknown":
        raise SocError(f"severity must be one of {', '.join(SEVERITIES)}")
    if len(query) > RULE_CHARS:
        raise SocError(f"query is longer than {RULE_CHARS} characters")
    if kind == "sigma" and set(SIGMA_PARTS.findall(query)) != {"logsource", "detection"}:
        raise SocError("a sigma query must hold the rule's own logsource: and detection: blocks")
    check_rule_text(query)
    techniques, title, description = techniques_in(mitre), one_line(title, 200), one_line(description, 1000)
    identity = f"DET-{digest(title, kind, query)}"
    rule = sigma_yaml(identity, title, description, level, techniques, one_line(fp_notes, 1000) or "not measured yet", kind, query)
    fence = "`" * max(3, 1 + max((len(run) for run in re.findall(r"`+", rule)), default=0))
    warnings = [] if kind == "sigma" else ["This is a native rule with Sigma metadata. Write its logsource and detection blocks before you convert it to other platforms."]
    warnings += [] if str(fp_notes or "").strip() else ["No false-positive notes: replay the query over 30 days and write down how often it fires and on what."]
    return {"detection_id": identity, "status": "draft", "title": title, "dialect": kind, "query": query, "description": description, "severity": level, "mitre": techniques,
            "fp_notes": one_line(fp_notes, 1000), "source_finding_id": source_finding_id, "sigma_complete": kind == "sigma", "rule_yaml": rule,
            "markdown": f"### {title}\n\n{description}\n\n{fence}yaml\n{rule}\n{fence}\n", "created_at": iso(datetime.now(timezone.utc)), "warnings": warnings,
            "before_enabling": ["Run it over a window that holds the attack: it must return that event.", "Run it over 30 ordinary days and count the hits per day.",
                                "Exclude noise by an exact, documented entity, never by a broad pattern.", "A person reviews and enables the rule. This box cannot."]}


def action(phase, roles, scope, blast, rollback, checks):
    return {"phase": phase, "roles": roles, "minimal_scope_required": scope, "blast_radius": blast, "rollback": rollback, "pre_checks": checks}


RESPONSE_ACTIONS = {
    "revoke_session": action("containment", ("session", "principal"), "End sessions for this one user only", "The user is signed out and must sign in again. Unsaved web work may be lost.",
                             "Nothing to undo: the user signs in again.", ["Confirm that the session is in the evidence rows.", "Reset stolen credentials too, or the attacker signs in again."]),
    "isolate_host": action("containment", ("asset",), "Isolate this one device in the EDR", "The device loses its network. Anything it serves goes down.",
                           "Lift the isolation in the EDR after a person confirms the device is clean.", ["Confirm the device ID, not only its name.", "Check whether others depend on it.", "Collect memory and volatile evidence first if you need it."]),
    "disable_access_key": action("containment", ("target", "resource", "principal"), "Set this one key to inactive", "Every job that uses the key stops.",
                                 "Set the key active again. Do not delete it until the case is closed.", ["List what used the key in the last 30 days.", "Disable, do not delete: the key is evidence."]),
    "disable_account": action("containment", ("principal", "target"), "Suspend this one account", "The person or service cannot sign in anywhere.",
                              "Reactivate the account and check that its groups are unchanged.", ["Check whether it is a service or break-glass account.", "Tell the owner by a known-good channel."]),
    "disable_oauth_app": action("containment", ("target", "resource"), "Disable this one app and its grants", "Everyone who uses the app loses it, not only the victim.",
                                "Enable the app again and restore the recorded grants.", ["Record the app's ID, publisher, permissions and grants.", "Count its other users."]),
    "reset_credentials": action("eradication", ("principal", "target"), "Reset the password of this one account", "The person needs a new password, checked in person or by callback.",
                                "Not reversible: issue another credential.", ["Verify the person's identity by a number on file.", "Do it from a clean device."]),
    "remove_mfa_method": action("eradication", ("principal", "target"), "Remove this one MFA method", "The account may be locked out if it was the only method.",
                                "Enrol the method again after an identity check.", ["Confirm which method the attacker added.", "Make sure that a genuine method remains."]),
    "remove_mail_rule": action("eradication", ("resource", "target", "principal"), "Remove this one rule from this one mailbox", "Mail stops being hidden or forwarded. Nothing else changes.",
                               "Create the rule again from its exported definition.", ["Export the rule's full definition: it is evidence.", "Search for the same rule in other mailboxes."]),
}
AUTOMATIC = {"auto_execute": True, "auto_executable": True, "execute": True, "approval_required": False, "dry_run": False}


def confirmed_attack(verdict):
    text = re.sub(r"[\s-]+", "_", lowered(verdict or ""))
    return text == "escalate_tp" or FOUR_WAY_ALIASES.get(text, text) == "malicious"


def requested_action(given, entities):
    wanted = {"action": given} if isinstance(given, str) else given
    if not isinstance(wanted, dict) or wanted.get("action") not in RESPONSE_ACTIONS:
        raise SocError(f"unknown action {str(wanted.get('action') if isinstance(wanted, dict) else wanted)[:60]!r}: use one of {', '.join(RESPONSE_ACTIONS)}")
    if any(name in wanted and wanted[name] is value for name, value in AUTOMATIC.items()):
        raise SocError("a response plan is never executed automatically: a person approves and runs every step")
    name, target = wanted["action"], str(wanted.get("target") or "").strip()
    if not target:
        role = next((role for role in RESPONSE_ACTIONS[name]["roles"] if entities.get(role)), None)
        choices = entities.get(role) or []
        if len(choices) != 1:
            raise SocError(f"{name}: name the target" + (f", one of {', '.join(choices[:5])}" if choices else f"; the alert has no {' or '.join(RESPONSE_ACTIONS[name]['roles'])}"))
        target = choices[0]
    return name, one_line(target, SHOWN)


def response_step(number, name, target, known, world):
    details, warnings = RESPONSE_ACTIONS[name], []
    if lowered(target) not in known:
        warnings.append("This target is not among the alert's entities. Find it in an evidence row before you approve.")
    for field, label in (("crown_jewels", "a crown jewel"), ("known_automation", "known automation")):
        if any(lowered(target) in lowered(value) for value in world.get(field) or []):
            warnings.append(f"This target is listed as {label}. Its owner must agree first.")
    return {"step": number, "phase": details["phase"], "action": name, "target": target, "minimal_scope_required": details["minimal_scope_required"],
            "blast_radius": details["blast_radius"], "rollback": details["rollback"], "pre_checks": details["pre_checks"], "warnings": warnings}


def draft_response_plan(alert_or_incident, verdict, actions, world_model=None):
    subject = alert_or_incident
    if not isinstance(subject, dict):
        raise SocError("pass the alert or incident as a JSON object")
    if not confirmed_attack(verdict):
        raise SocError("a response plan needs a confirmed attack (escalate_tp). Settle the verdict first")
    if not isinstance(actions, list) or not actions:
        raise SocError(f"actions must list at least one of {', '.join(RESPONSE_ACTIONS)}")
    entities, world = entities_of(subject), world_values(world_model)
    known = {lowered(value) for values in entities.values() for value in values}
    wanted = list(dict.fromkeys(requested_action(given, entities) for given in actions))
    wanted.sort(key=lambda pair: RESPONSE_ACTIONS[pair[0]]["phase"] != "containment")
    about = str(subject.get("incident_id") or subject.get("alert_id") or "unnamed")
    return {"plan_id": f"PLAN-{digest(about, *wanted)}", "about": about, "status": "awaiting_approval", "approval_required": True, "dry_run": True, "auto_executable": False,
            "approval": {"approved_by": None, "approved_at": None, "how": "A named person reads each step, approves it and runs it with their own access."},
            "steps": [response_step(number, name, target, known, world) for number, (name, target) in enumerate(wanted, 1)],
            "before_any_step": ["Save the evidence rows and note the time.", "Look for a second way in: another session, key, app or device."],
            "after_the_last_step": ["Search again for the same entities.", "Remove any permission that was granted for these steps."], "created_at": iso(datetime.now(timezone.utc))}
