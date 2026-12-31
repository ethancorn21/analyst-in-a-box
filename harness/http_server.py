import hmac
import json
import re
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from . import __version__, assets
from .box_session import ALERT, ENGINEER_RULES, OPERATIONS, OWN_TOOLS, PROPOSAL, PURPLE_ASSESS, UNTRUSTED, BoxError, gate_payload

MAX_BODY_BYTES = 32 * 1024 * 1024
SOCKET_TIMEOUT = 60
LOOPBACK = ("127.0.0.1", "localhost", "::1")
SAFE_HOST = re.compile(r"[A-Za-z0-9.:\[\]-]{1,255}")
MARKDOWN, JSON_TYPE = "text/markdown; charset=utf-8", "application/json"
GATE_FIELDS = {
    "alert": ALERT, "proposal": PROPOSAL,
    "queries": {"type": "array", "description": "Every search that was run, in order; the first is [Q1].", "items": {
        "type": "object", "required": ["rows"], "additionalProperties": True, "properties": {
            "query": {"type": "string", "description": "The search text."},
            "rows": {"type": "array", "description": "Every row returned, unedited.", "items": {"type": "object", "properties": {}, "additionalProperties": True}},
            "aggregated": {"type": "boolean", "description": "True when rows are counts or groups."},
            "error": {"type": "string", "description": "The error, when the search failed."}}}},
    "contract": {"type": "string", "description": "Adapter contract, Markdown. Default: the server's contract."},
    "as_of": {"type": "string", "description": "Investigation clock, ISO-8601 UTC. Default: now."},
}


class HttpError(Exception):
    def __init__(self, status, message, headers=()):
        super().__init__(message)
        self.status, self.headers = status, tuple(headers)


class Route:
    def __init__(self, method, path, name, summary, run, schema=None, media=JSON_TYPE, public=False, in_openapi=True):
        self.method, self.path, self.name, self.summary, self.run = method, path, name, summary, run
        self.schema, self.media, self.public, self.in_openapi = schema, media, public, in_openapi
        self.pattern = re.compile(re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", path))


def schema_of(name, *in_path):
    whole = OPERATIONS[name].schema
    return {**whole, "properties": {key: value for key, value in whole["properties"].items() if key not in in_path},
            "required": [key for key in whole["required"] if key not in in_path]}


def operation(name):
    return lambda server, body, path: OPERATIONS[name].call(server.box, {**body, **path})


def stateless_gate(server, body, path):
    unknown = sorted(set(body) - set(GATE_FIELDS) - {"staged", "dossier", "decision"})
    if unknown:
        raise BoxError(f"unknown field(s) {', '.join(unknown)}; allowed: {', '.join(GATE_FIELDS)}")
    verifier = server.box.verifier
    return gate_payload(body, server.box.contract, verifier.policy, verifier.gates, server.box.window)


CONTRACT_BODY = {"type": "object", "properties": {"contract": {"type": "string", "description": "The whole contract, Markdown."}}, "required": ["contract"],
                 "additionalProperties": False}
DRAFT_BODY = {**OPERATIONS["configure_contract"].schema, "properties": {
    key: value for key, value in OPERATIONS["configure_contract"].schema["properties"].items() if key != "contract"}}
GATE_BODY = {"type": "object", "properties": GATE_FIELDS, "required": ["alert", "queries", "proposal"], "additionalProperties": False}
ROUTES = (
    Route("GET", "/", "getHome", "The operating procedure for an AI agent (SKILL.md).", lambda server, body, path: server.box.instructions(), media=MARKDOWN, public=True,
          in_openapi=False),
    Route("GET", "/SKILL.md", "getSkill", "The operating procedure for an AI agent.", lambda server, body, path: server.box.instructions(), media=MARKDOWN, public=True,
          in_openapi=False),
    Route("GET", "/references/connectors.md", "getConnectors", "Least-privilege scopes, read-only API recipes and Linux host commands.",
          lambda server, body, path: server.box.document(assets.CONNECTORS), media=MARKDOWN, public=True, in_openapi=False),
    Route("GET", "/references/examples.md", "getExamples", "A runnable gate case, contract, Decision JSON, brief and heal receipt.",
          lambda server, body, path: server.box.document(assets.EXAMPLES), media=MARKDOWN, public=True, in_openapi=False),
    Route("GET", "/openapi.json", "getOpenapi", "This API as an OpenAPI 3.1 document.", lambda server, body, path: openapi(server, path["base"]), public=True, in_openapi=False),
    Route("GET", "/v1/health", "getHealth", "Liveness check.", lambda server, body, path: {"ok": True, "name": "analyst-in-a-box", "version": __version__}, public=True,
          in_openapi=False),
    Route("GET", "/v1/status", "getStatus", OPERATIONS["box_status"].summary, operation("box_status")),
    Route("GET", "/v1/contract", "getContract", "Read the adapter contract.", lambda server, body, path: server.box.get_contract()),
    Route("PUT", "/v1/contract", "setContract", "Replace the adapter contract.", lambda server, body, path: server.box.set_contract(body.get("contract")), CONTRACT_BODY),
    Route("POST", "/v1/contract/draft", "draftContract", "Draft a contract from raw sample rows. Nothing is saved.",
          lambda server, body, path: server.box.draft_contract(**body), DRAFT_BODY),
    Route("GET", "/v1/alerts", "listAlerts", OPERATIONS["list_alerts"].summary, operation("list_alerts")),
    Route("POST", "/v1/cases", "startCase", OPERATIONS["start_case"].summary, operation("start_case"), schema_of("start_case")),
    Route("POST", "/v1/cases/{alert_id}/query", "querySiem", OPERATIONS["query_siem"].summary, operation("query_siem"), schema_of("query_siem", "alert_id")),
    Route("POST", "/v1/cases/{alert_id}/evidence", "recordEvidence", OPERATIONS["record_evidence"].summary, operation("record_evidence"),
          schema_of("record_evidence", "alert_id")),
    Route("GET", "/v1/cases/{alert_id}/dossier", "getDossier", OPERATIONS["get_dossier"].summary, operation("get_dossier")),
    Route("POST", "/v1/cases/{alert_id}/gates", "evaluateGates", OPERATIONS["evaluate_gates"].summary, operation("evaluate_gates"), schema_of("evaluate_gates", "alert_id")),
    Route("POST", "/v1/cases/{alert_id}/verdict", "submitVerdict", OPERATIONS["submit_verdict"].summary, operation("submit_verdict"), schema_of("submit_verdict", "alert_id")),
    Route("POST", "/v1/gate", "gateOnce", "Test one decision against the close gates in a single call. Nothing is stored. Obey the returned action.", stateless_gate, GATE_BODY),
    Route("POST", "/v1/soc/rules/engineer", "engineerRules", ENGINEER_RULES.summary, lambda server, body, path: ENGINEER_RULES.call(server.box, body), ENGINEER_RULES.schema),
    Route("POST", "/v1/soc/purple/assess", "assessPurpleFinding", PURPLE_ASSESS.summary, lambda server, body, path: PURPLE_ASSESS.call(server.box, body), PURPLE_ASSESS.schema),
    Route("GET", "/v1/soc/surface", "getSurface", "Read the asset and reachability graph: exposed entry points, attack paths and blind spots.", lambda server, body, path: server.box.map_surface(), in_openapi=False),
    Route("POST", "/v1/soc/sweep", "sweepSurface", OPERATIONS["sweep_surface"].summary, operation("sweep_surface"), schema_of("sweep_surface"), in_openapi=False),
    Route("POST", "/v1/soc/probe", "probeService", OPERATIONS["probe_service"].summary, operation("probe_service"), schema_of("probe_service"), in_openapi=False),
    Route("POST", "/v1/triage", "triageAlert", OPERATIONS["auto_triage"].summary, operation("auto_triage"), schema_of("auto_triage")),
    *(Route(method, path, route_name, OPERATIONS[name].summary, operation(name), None if method == "GET" else schema_of(name)) for method, path, route_name, name in (
        ("POST", "/v1/soc/discover", "socDiscover", "soc_discover"), ("POST", "/v1/soc/permissions/audit", "auditPermissions", "audit_permissions"),
        ("GET", "/v1/soc/world", "getWorldModel", "get_world_model"), ("PUT", "/v1/soc/world", "updateWorldModel", "update_world_model"),
        ("POST", "/v1/soc/correlate", "correlateIncidents", "correlate_incidents"), ("POST", "/v1/soc/hunts/plan", "planHunts", "plan_hunts"),
        ("POST", "/v1/soc/hunts", "recordHunt", "record_hunt"),
        ("GET", "/v1/soc/purple/summary", "getPurpleSummary", "purple_summary"), ("POST", "/v1/soc/detections", "draftDetection", "draft_detection"),
        ("POST", "/v1/soc/response-plans", "draftResponsePlan", "draft_response_plan"),
        ("POST", "/v1/soc/heal/backtest", "backtestDetection", "backtest_detection"), ("POST", "/v1/soc/heal/plan", "planHeal", "plan_heal"),
        ("POST", "/v1/soc/heal/verify", "verifyHeal", "verify_heal"), ("GET", "/v1/soc/heal/summary", "getHealSummary", "heal_summary"),
        ("POST", "/v1/soc/siem/health", "auditSiemHealth", "audit_siem_health"))),
)
OWN_TOOLS.update((route.name, route.summary) for route in ROUTES)
ERROR_SCHEMA = {"type": "object", "properties": {"error": {"type": "string"}}, "required": ["error"]}


def described(route, secured):
    content = {route.media.split(";")[0]: {"schema": {"type": "string"} if route.media == MARKDOWN else {"type": "object", "properties": {}, "additionalProperties": True}}}
    out = {"operationId": route.name, "summary": route.summary, "responses": {
        "200": {"description": "Success", "content": content},
        "default": {"description": "Error", "content": {JSON_TYPE: {"schema": {"$ref": "#/components/schemas/Error"}}}}}}
    names = re.findall(r"\{(\w+)\}", route.path)
    if names:
        out["parameters"] = [{"name": name, "in": "path", "required": True, "schema": {"type": "string"}} for name in names]
    if route.schema:
        out["requestBody"] = {"required": True, "content": {JSON_TYPE: {"schema": route.schema}}}
    if secured and not route.public:
        out["security"] = [{"bearer": []}]
    return out


def openapi(server, base):
    paths = {}
    for route in (route for route in ROUTES if route.in_openapi):
        paths.setdefault(route.path, {})[route.method.lower()] = described(route, bool(server.token))
    components = {"schemas": {"Error": ERROR_SCHEMA}}
    if server.token:
        components["securitySchemes"] = {"bearer": {"type": "http", "scheme": "bearer"}}
    return {"openapi": "3.1.0", "info": {"title": "Analyst in a Box", "version": __version__, "description": (
        "A defensive SOC for any AI agent: discovery and permission audit (socDiscover first), incident correlation, hunts, rule audits and tuning, SIEM pipeline health, purple-team checks, response drafts and gated self-healing, "
        "with software-enforced close gates. Per alert: startCase, then querySiem or recordEvidence, evaluateGates, submitVerdict. "
        "To fix a gap: backtestDetection for a rule, planHeal, apply only what is ready_to_apply, verifyHeal. "
        f"Act only on the returned action or status. {UNTRUSTED}")}, "servers": [{"url": base}], "paths": paths, "components": components}


def host_name(header):
    return urlsplit(f"//{header}").hostname or ""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"analyst-in-a-box/{__version__}"
    sys_version = ""
    timeout = SOCKET_TIMEOUT

    def log_message(self, template, *values):
        self.server.note(f"[serve] {self.address_string()} {template % values}")

    def base(self):
        host = self.headers.get("Host") or ""
        return self.server.public_url or f"http://{host if SAFE_HOST.fullmatch(host) else self.server.address()}"

    def allow(self, route):
        if not self.server.token:
            name = host_name(self.headers.get("Host") or "")
            if name not in LOOPBACK + (self.server.server_address[0],):
                raise HttpError(403, f"unexpected Host {name[:80]!r}: to serve other names, start with --token-env")
        elif not route.public:
            scheme, _, given = (self.headers.get("Authorization") or "").partition(" ")
            if scheme.lower() != "bearer" or not hmac.compare_digest(given.strip().encode(), self.server.token.encode()):
                raise HttpError(401, "a valid bearer token is required", [("WWW-Authenticate", "Bearer")])

    def find_route(self, path):
        matches = [(route, match) for route in ROUTES for match in [route.pattern.fullmatch(path)] if match]
        if not matches:
            raise HttpError(404, f"no such path; see {self.base()}/openapi.json")
        wanted = "GET" if self.command == "HEAD" else self.command
        found = next(((route, match) for route, match in matches if route.method == wanted), None)
        if found is None:
            raise HttpError(405, "method not allowed", [("Allow", ", ".join(sorted({route.method for route, _ in matches})))])
        return found[0], {name: unquote(value) for name, value in found[1].groupdict().items()}

    def read_body(self, route):
        if self.headers.get("Transfer-Encoding"):
            raise HttpError(411, "send Content-Length; chunked bodies are not supported")
        size = self.headers.get("Content-Length") or "0"
        if not size.isdigit():
            raise HttpError(400, "bad Content-Length")
        if int(size) > MAX_BODY_BYTES:
            raise HttpError(413, f"body is larger than {MAX_BODY_BYTES} bytes")
        raw = self.rfile.read(int(size))
        if route.schema is None:
            return {}
        kind = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        try:
            if route.name == "setContract" and kind == "text/markdown":
                return {"contract": raw.decode("utf-8")}
            if kind != JSON_TYPE:
                raise HttpError(415, "send Content-Type: application/json")
            body = json.loads(raw or b"{}")
        except ValueError:
            raise HttpError(400, "body is not valid UTF-8 JSON")
        if not isinstance(body, dict):
            raise HttpError(400, "body must be a JSON object")
        unknown = sorted(set(body) - set(route.schema["properties"])) if route.name in ("setContract", "draftContract") else []
        if unknown:
            raise HttpError(400, f"unknown field(s) {', '.join(unknown)}; allowed: {', '.join(route.schema['properties'])}")
        return body

    def respond(self, status, payload, media=JSON_TYPE, headers=()):
        data = payload.encode() if isinstance(payload, str) else json.dumps(payload, default=str).encode()
        self.send_response(status)
        for name, value in (("Content-Type", media), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), *headers):
            self.send_header(name, value)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def handle_request(self):
        try:
            route, path = self.find_route(urlsplit(self.path).path)
            self.allow(route)
            body = self.read_body(route)
            result = route.run(self.server, body, {"base": self.base()} if route.name == "getOpenapi" else path)
        except HttpError as error:
            self.close_connection = True
            self.respond(error.status, {"error": str(error)}, headers=error.headers)
        except BoxError as error:
            self.respond(error.status, {"error": str(error)})
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            self.close_connection = True
        except ValueError as error:
            self.respond(400, {"error": str(error)})
        except Exception as error:
            self.server.note(f"error: {self.command} {self.path} failed: {type(error).__name__}: {error}")
            self.close_connection = True
            self.respond(500, {"error": f"{type(error).__name__}: {error}"})
        else:
            self.respond(200, result, route.media)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = handle_request


class BoxServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, box, host="127.0.0.1", port=8787, token=None, public_url=None, note=None):
        if host not in LOOPBACK and not token:
            raise BoxError(f"--host {host} is reachable from other machines: also pass --token-env")
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.box, self.token, self.public_url, self.note = box, token, (public_url or "").rstrip("/") or None, note or (lambda message: None)
        super().__init__((host, port), Handler)

    def address(self):
        host, port = self.server_address[:2]
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
