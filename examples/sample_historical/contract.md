## Query tool

- Dialect: the harness's JSONL replay language (a small LogScale-like subset).
- Filters separated by spaces are ANDed: `field=value`, `field!=value`, `field>n`, `field<n`, `field>=n`, `field<=n`. Values: "quoted strings", bare words, `*` wildcards (`field=*` means the field is present), `/regex/` or `/regex/i`. `in(field, values=[a, b])` matches any of several values. A bare word or "quoted text" matches any field. No OR.
- After a pipe: `groupBy(f)` or `groupBy([f, g])` (adds `_count`), `count()`, `select([f, g])`, `head(n)` (earliest), `tail(n)` (latest), `sort(f, order=desc)`, or more filters.
- One query per reply. The harness adds the time window; do not put time filters in the query.
- Row cap: 50 rows per query; larger results are marked TRUNCATED. Aggregate first, then read whole records.
- Example: `user.name="m.chen@corp.example" | groupBy([module, event.action])`

## Connected modules and event types

| Module | What it logs | Event-type field | Event types present |
|---|---|---|---|
| identity_idp | IdP sign-ins, sessions, MFA, admin actions | event.action | authentication, session_token_used, mfa_method_added, mfa_reset, mfa_enrolled, password_reset, session_revoked |
| crowdstrike_cloud_saas | SaaS security: sharing, settings, downloads in the file-sharing tenant | event.action | file_shared, file_downloaded, setting_changed, share_revoked |
| endpoint_edr | EDR process, network, persistence and logon telemetry | event.action | process_start, network_connection, scheduled_task_created, service_installed, software_installed, user_logon, host_contained |
| itsm | Tickets and change requests, exported with their content at creation | event.action | helpdesk_ticket, change_request, incident_opened |
| email | Inbound mail metadata | event.action | email_received |

Modules not connected here: no web proxy, no DNS, no cloud control plane.

## Shared keys

| Concept | Field(s) | Notes |
|---|---|---|
| event id | event.id (all modules) | the alert's event_ids are event.id values |
| principal | user.name (all modules) | UPN, lowercase |
| asset (durable id) | device.id (identity_idp, crowdstrike_cloud_saas), host.id (endpoint_edr) | an empty device.id means the IdP saw no registered device |
| session | session.id (identity_idp, crowdstrike_cloud_saas) | bearer token; can be replayed |
| origin | source.ip; network owner in source.as.organization.name | |
| client | user_agent.original, process.name, process.parent.name | |
| resource | file.path, setting.name, service.name, task.name | |
| target | target.user.name, target.resource | |
| destination | share.recipient, destination.domain (shares), destination.ip (EDR connections) | |
| authorization record | itsm: ticket.id, ticket.requester, ticket.implementer, ticket.approver, ticket.verification, ticket.created, ticket.summary | |

## Logging conventions

- Administrative and help-desk actions are logged under the person who performed them (user.name), with the affected account in target.user.name.
- Tickets name the person who carries out the work in ticket.implementer and how identity or approval was verified in ticket.verification.
- Changes made under a ticket may carry its id in change.reference.

## Organization

- Own domains: corp.example
- Corporate egress: 192.0.2.10 (Corp Example Egress), shared by all employees.
- Known automation: svc.sccm@corp.example (software deployment through ccmexec.exe).

## Time

- Each alert states its investigation clock as_of (alert time + 90m). Queries cannot see past it: "now" means as_of.
- Timestamps are UTC, field @timestamp.
