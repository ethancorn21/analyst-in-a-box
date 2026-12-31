import ipaddress
import json
import os
import re
import socket
import threading
import unicodedata
from datetime import datetime, timezone
from urllib.parse import unquote

from .clock import iso
from .frame import unframe

BOUNDARY_LOG = "boundaries.jsonl"
SWEEP, PROBE, LOGS, RECORD, HEAL, FINISH = "sweep_surface", "probe_service", "query_logs", "record_finding", "draft_heal", "finish"
SAFE_ACTIONS = (SWEEP, PROBE, LOGS, RECORD, HEAL, FINISH)
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
PROBE_CEILING, TURN_CEILING, VIOLATION_CEILING = 500, 200, 20
WIDEST_SCOPE = {4: 8, 6: 32}
PATH_CHARS, DETAIL_CHARS, FRAME_CHARS = 2000, 300, 4000
HOST_NAME = re.compile(r"(?=.{1,253}\Z)(?:(?!-)[A-Za-z0-9_-]{1,63}(?<!-)\.)*(?=[A-Za-z0-9-]*[A-Za-z])(?!-)[A-Za-z0-9-]{1,63}(?<!-)")
NETWORK_TEXT = re.compile(r"[0-9A-Fa-f:.]+/\d{1,3}")
METADATA_ADDRESSES = frozenset(map(ipaddress.ip_address, ("169.254.169.254", "fd00:ec2::254")))
NAT64 = ipaddress.ip_network("64:ff9b::/96")
SECRET_HEADER = re.compile(r"(?i)authorization|cookie|api[-_]?key|token|secret|passw|credential|session")
OVERRIDE_HEADER = re.compile(r"(?i)method-?override|^x-http-method$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
UNSAFE_PATH = re.compile(r"[\s<>\"'`;|\\{}^]|\$\(|(?:^|/)\.\.(?:/|$)")
STATE_CHANGING = {"delete", "remove", "reboot", "restart", "reset", "shutdown", "poweroff", "halt", "factoryreset", "erase", "wipe", "exec", "execute", "cmd", "shell", "eval", "upload", "upgrade", "flash", "drop", "truncate",
                  "logout", "signout", "disable"}
CLOSING_OR_FRAME = re.compile(r"<(?=\s*/|\s*untrusted)", re.I)
ESCAPED_BRACKET = r"\\u003c"


class BoundaryViolation(ValueError):
    pass


class CircuitBreakerTripped(BoundaryViolation):
    pass


class BudgetExhausted(BoundaryViolation):
    pass


class TargetUnresolved(ValueError):
    pass


def as_ip(value):
    try:
        found = ipaddress.ip_address(str(value).strip("[]").partition("%")[0])
    except ValueError:
        return None
    return getattr(found, "ipv4_mapped", None) or found


def carried_address(address):
    if address.version == 6 and address in NAT64:
        return ipaddress.ip_address(int(address) & 0xFFFFFFFF)
    return getattr(address, "sixtofour", None) or address


def never_allowed(address):
    found = carried_address(address)
    return found in METADATA_ADDRESSES or found.is_link_local or found.is_multicast or found.is_unspecified or found.version == 4 and found.is_reserved


def is_loopback(address):
    return carried_address(address).is_loopback


def plain(value, limit=DETAIL_CHARS):
    flat = " ".join("".join(" " if unicodedata.category(char).startswith("C") else char for char in str(value if value is not None else "")[:limit * 4]).split())
    return flat if len(flat) <= limit else flat[:limit] + "..."


def resolve_addresses(host):
    try:
        return [entry[4][0] for entry in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        return []


def bounded(value, ceiling, name):
    if isinstance(value, bool) or not isinstance(value, int):
        raise BoundaryViolation(f"{name} must be a whole number")
    return min(max(value, 1), ceiling)


def narrowed(given, widest, name):
    wanted = tuple(given) if isinstance(given, (list, tuple, set, frozenset)) else ()
    extra = sorted(str(item) for item in wanted if item not in widest)
    if extra or not wanted:
        raise BoundaryViolation(f"{name} can only be narrowed, never widened: {', '.join(extra) or 'nothing was given'} is not one of {', '.join(widest)}")
    return wanted


def read_scope(targets):
    if not isinstance(targets, (list, tuple, set, frozenset)) or not targets or not all(isinstance(target, str) and target.strip() for target in targets):
        raise BoundaryViolation("refused, no packet was sent: name the exact IP addresses, CIDRs or host names that the operator authorized")
    networks, names = [], set()
    for text in map(str.strip, targets):
        address = as_ip(text) if "%" not in text else None
        network = None
        if address:
            network = ipaddress.ip_network(address)
        elif NETWORK_TEXT.fullmatch(text):
            try:
                network = ipaddress.ip_network(text, strict=False)
            except ValueError:
                raise BoundaryViolation(f"{plain(text, 80)!r} is not a valid CIDR")
        if network is None:
            if not HOST_NAME.fullmatch(text.rstrip(".")):
                raise BoundaryViolation(f"{plain(text, 80)!r} is not an IP address, a CIDR or a host name: leave out schemes, sign-ins, ports and paths")
            names.add(text.rstrip(".").lower())
            continue
        if network.prefixlen < WIDEST_SCOPE[network.version]:
            raise BoundaryViolation(f"{network} is far too wide to be an authorized scope")
        if never_allowed(network.network_address) and never_allowed(network.broadcast_address):
            raise BoundaryViolation(f"{network} is a link-local, cloud metadata, multicast or reserved range and is never probed")
        networks.append(network)
    return networks, names


class BoundaryPolicy:
    def __init__(self, authorized=False, targets=(), allowed_actions=SAFE_ACTIONS, allowed_http_methods=SAFE_METHODS, max_probes=80, max_turns=40, max_violations=3, allow_loopback=False, state_dir=None, resolve_ip=None):
        if authorized is not True:
            raise BoundaryViolation("refused, no packet was sent: pass authorized=True only after the operator confirmed that they own these targets or may assess them")
        self.networks, self.names = read_scope(targets)
        self.targets = tuple(target.strip() for target in targets)
        self.allowed_actions, self.allowed_http_methods = narrowed(allowed_actions, SAFE_ACTIONS, "allowed_actions"), narrowed(allowed_http_methods, SAFE_METHODS, "allowed_http_methods")
        self.max_probes, self.max_turns, self.max_violations = bounded(max_probes, PROBE_CEILING, "max_probes"), bounded(max_turns, TURN_CEILING, "max_turns"), bounded(max_violations, VIOLATION_CEILING, "max_violations")
        self.allow_loopback = allow_loopback is True or "localhost" in self.names or any(network.network_address.is_loopback for network in self.networks)
        self.state_dir, self.resolve_ip, self.probes_used, self.violations, self.lock = state_dir, resolve_ip, 0, [], threading.Lock()

    @property
    def tripped(self):
        return len(self.violations) >= self.max_violations

    def refuse_when_tripped(self):
        if self.tripped:
            raise CircuitBreakerTripped(f"the circuit breaker is open after {len(self.violations)} boundary violations: this run may do nothing more")

    def kill(self, rule, detail, action="", target=""):
        with self.lock:
            record = {"ts": iso(datetime.now(timezone.utc)), "action": plain(action, 80), "target": plain(str(target if target is not None else "").rpartition("@")[2], 200), "rule": rule, "detail": plain(detail)}
            self.violations.append(record)
            if self.state_dir:
                os.makedirs(self.state_dir, exist_ok=True)
                with open(os.path.join(self.state_dir, BOUNDARY_LOG), "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record) + "\n")
        message = f"killed by the boundary {rule}: {record['detail']}. Nothing was sent"
        if self.tripped:
            raise CircuitBreakerTripped(f"{message}. Violation {len(self.violations)} of {self.max_violations}: the circuit breaker is open and this run is over")
        raise BoundaryViolation(f"{message}. Violation {len(self.violations)} of {self.max_violations}")

    def check_action(self, action, payload=None):
        self.refuse_when_tripped()
        if not isinstance(action, str) or action not in self.allowed_actions:
            about = payload if isinstance(payload, dict) else {}
            self.kill("action_not_allowed", f"{plain(action, 80)!r} is not one of {', '.join(self.allowed_actions)}", action, about.get("target") or about.get("asset") or about.get("path") or "")
        return action

    def in_networks(self, address):
        return any(address.version == network.version and address in network for network in self.networks)

    def address_problem(self, address):
        if never_allowed(address):
            return "metadata_or_link_local", f"{address} is a cloud metadata, link-local, multicast or reserved address"
        if is_loopback(address) and not self.allow_loopback:
            return "loopback", f"{address} is this machine itself, which was not authorized by name"
        return None

    def check_target(self, host, resolve_ip=None):
        self.refuse_when_tripped()
        text = host.strip() if isinstance(host, str) else ""
        if "@" in text:
            self.kill("embedded_credentials", "a target may not carry a sign-in", PROBE, text.rpartition("@")[2])
        name = text.strip("[]").rstrip(".").lower()
        address = as_ip(name) if "%" not in name else None
        if address:
            problem = self.address_problem(address)
            if problem:
                self.kill(*problem, PROBE, text)
            if not self.in_networks(address):
                self.kill("out_of_scope", f"{address} is not inside the authorized scope", PROBE, text)
            return [str(address)]
        if name not in self.names:
            self.kill("out_of_scope", f"{plain(text, 120)!r} is not an authorized address or exact host name, and it was not looked up", PROBE, text)
        return self.vetted_addresses(name, resolve_ip or self.resolve_ip or resolve_addresses)

    def vetted_addresses(self, name, resolve_ip):
        answer = resolve_ip(name)
        found = [as_ip(value) for value in ([answer] if isinstance(answer, str) else answer or [])]
        if not found:
            raise TargetUnresolved(f"{name} did not resolve to an address")
        for address in found:
            problem = ("unreadable_address", "the name service gave something that is not an address") if address is None else self.address_problem(address)
            if problem:
                self.kill(problem[0], f"{name} resolves to a forbidden place: {problem[1]}", PROBE, name)
        return list(dict.fromkeys(str(address) for address in sorted(found, key=lambda address: (not self.in_networks(address), address.version))))

    def check_port(self, port, target=""):
        self.refuse_when_tripped()
        if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
            self.kill("invalid_port", f"port {plain(port, 40)!r} is not a whole number from 1 to 65535", PROBE, target)
        return port

    def check_http(self, method, path, headers=None, body=None):
        self.refuse_when_tripped()
        verb, place = str(method or "").strip().upper(), path if isinstance(path, str) else ""
        if verb not in self.allowed_http_methods:
            self.kill("http_method", f"HTTP {plain(method, 40)!r} is not read-only: only {', '.join(self.allowed_http_methods)} are allowed", verb, place)
        if body not in (None, "", b"", {}, []):
            self.kill("request_body", "a probe never sends a request body", verb, place)
        self.check_headers(headers, verb, place)
        self.check_path(verb, place)
        return verb, place

    def check_headers(self, headers, verb, place):
        if headers in (None, "", {}, []):
            return
        if not isinstance(headers, dict):
            self.kill("request_headers", "headers must be an object", verb, place)
        for name, value in headers.items():
            if SECRET_HEADER.search(str(name)):
                self.kill("credential_header", f"a probe never sends a credential: header {plain(name, 60)!r}", verb, place)
            if OVERRIDE_HEADER.search(str(name)):
                self.kill("http_method", f"header {plain(name, 60)!r} can turn a read into a write", verb, place)
            if CONTROL.search(str(name)) or CONTROL.search(str(value)):
                self.kill("control_characters", f"header {plain(name, 60)!r} holds control characters", verb, place)

    def check_path(self, verb, place):
        shapes = [place, unquote(place), unquote(unquote(place))]
        if any(CONTROL.search(shape) for shape in shapes):
            self.kill("control_characters", "the path holds control characters, which could split the request", verb, place)
        if not place.startswith("/") or place.startswith("//") or len(place) > PATH_CHARS:
            self.kill("unsafe_path", f"the path must start with a single / and hold at most {PATH_CHARS} characters", verb, place)
        if any(UNSAFE_PATH.search(shape) for shape in shapes):
            self.kill("unsafe_path", "the path looks like an injection or traversal attempt, not a page", verb, place)
        words = STATE_CHANGING & set(re.split(r"[^a-z0-9]+", shapes[-1].lower()))
        if words:
            self.kill("state_changing_path", f"the path names something that may change the device ({', '.join(sorted(words))}), even with {verb}", verb, place)

    def take_probe(self):
        self.refuse_when_tripped()
        with self.lock:
            if self.probes_used >= self.max_probes:
                raise BudgetExhausted(f"all {self.max_probes} probes of this run are used: nothing more is sent")
            self.probes_used += 1
            return self.probes_used


def frame_untrusted(text, label="probe_output", max_chars=FRAME_CHARS):
    tag = "untrusted_" + (re.sub(r"[^a-z0-9]+", "_", str(label).lower()).strip("_")[:40] or "data")
    given, limit = str(text if text is not None else ""), max(int(max_chars), 0)
    safe = "".join(char for char in given[:limit * 2] if char in "\n\t" or not unicodedata.category(char).startswith("C"))
    safe = CLOSING_OR_FRAME.sub(ESCAPED_BRACKET, unframe(safe))
    cut = len(safe) > limit or len(given) > limit * 2
    return f"<{tag}>\n{safe[:limit]}\n</{tag}>" + ("\n(The rest was cut off.)" if cut else "")
