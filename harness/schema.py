import re

NOT_EVENT_IDS = ("EventID", "EventId")
SHARED_KEYS = {
    "event id": ("event.id", "event_id", "eventId", "alert.id", "uuid", "id", "_id"),
    "principal": ("user.name", "user.email", "actor.user.name", "userPrincipalName", "account.name", "user.id", "user"),
    "asset": ("device.id", "host.id", "agent.id", "instance.id", "workload.id", "host.name", "hostname", "computerName"),
    "session": ("session.id", "token.id", "session"),
    "origin": ("source.ip", "client.ip", "src_ip", "ipAddress", "sourceIPAddress", "client.address"),
    "client": ("user_agent.original", "userAgent", "process.name", "application.name", "client.name"),
    "resource": ("resource.name", "resource.id", "file.path", "object.name", "setting.name"),
    "target": ("target.user.name", "target.resource", "target.name", "target.host", "target.id"),
    "destination": ("destination.domain", "destination.ip", "share.recipient", "destination.address", "dest_ip"),
    "authorization record": ("ticket.id", "change.id", "change.reference", "approval.id", "ticket.requester", "ticket.approver"),
}
AUTHORIZATION = re.compile(r"(?i)^(ticket|change|approval)[._]")
TICKET_ROLES = {
    "id": re.compile(r"(?i)[._]id$"), "created": re.compile(r"(?i)creat|opened"), "requester": re.compile(r"(?i)request"),
    "implementer": re.compile(r"(?i)implement|assign"), "approver": re.compile(r"(?i)approv"), "summary": re.compile(r"(?i)summary|title|descr"),
    "verification": re.compile(r"(?i)verif"),
}
TICKET_TEXT = re.compile(r"(?i)summary|title|descr|detail|reason|justif|note|comment|verif")
REFERENCE = re.compile(r"(?i)refer")
GENERIC_ENTITIES = {"system", "root", "admin", "administrator", "guest", "anonymous", "localhost", "127.0.0.1", "::1", "0.0.0.0", "any", "all", "*", "undefined", "local service",
                    "network service", "nt authority\\system", "multiple", "various"}
OWN_DOMAIN = re.compile(r"(?i)\bown domains?[^:|\n]*[:|]\s*([^\n]+)")
DOMAIN = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]+\b")
ORIGIN_DETAIL = re.compile(r"(?i)(^|\.)(geo|as|asn)(\.|$)")


def key_of(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def strip_comments(text):
    return re.sub(r"<!--.*?-->", "", text or "", flags=re.S).strip()
