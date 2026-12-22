<!--
Adapter contract template. Copy to config/adapter_contract.md and replace every {{...}}.
The harness appends this file after prompts/universal-analyst.md, so the agent sees it as its schema.
Rules for filling it in:
- Schema facts only: what exists, what it is called, how it is logged. No verdict rules, no "treat X as benign".
- Generate it from the SIEM's own schema or data dictionary (field lists, sourcetypes, tables, repositories), not from memory.
- List only modules that actually have data in the replay window. A listed module with no data reads as "nothing happened".
- One line per logging convention. If a line needs a paragraph, it is probably judgement; leave it out.
- Keep it under about 4,000 characters; it is sent with every model call.
Delete this comment block when done.
-->
## Query tool

- Dialect: {{SIEM query language, e.g. CrowdStrike LogScale (CQL), Splunk SPL, Microsoft Sentinel KQL, Elastic ES|QL}}
- One query per reply. The harness adds the time window; do not put time filters in the query.
- Row cap: {{N}} rows per query; larger results are marked TRUNCATED. Aggregate first, then read whole records.
- Supported operators: {{the filters, boolean rules (is OR allowed?), aggregations and record-selection functions the agent may use}}
- Not supported or not allowed: {{anything that errors, is slow, or writes: lookups, joins, macros, commands with side effects}}
- Example: `{{one working query that filters on a principal and groups by event type}}`

## Connected modules and event types

| Module | What it logs | Event-type field | Event types present |
|---|---|---|---|
| {{module id, e.g. endpoint_edr}} | {{one phrase}} | {{field}} | {{comma-separated values seen in the replay window}} |

Modules not connected here: {{list the common ones that are absent, e.g. "no email gateway, no proxy"}}.

## Shared keys

| Concept | Field(s) | Notes |
|---|---|---|
| event id (what the alert's event_ids refer to) | {{field}} | |
| principal (user or service account) | {{field per module}} | {{format, e.g. UPN lowercase}} |
| asset / device / workload (durable id) | {{field per module}} | {{which ids are durable: sensor id, device id, instance id}} |
| session / token | {{field per module}} | |
| origin (source address) | {{field}} | {{where geo / ASN live}} |
| client / application | {{field}} | |
| resource | {{field}} | |
| target (entity acted on) | {{field}} | |
| destination (egress: share, forward, upload, consent tenant) | {{field}} | |
| authorization record (ticket, change, approval) | {{module and fields: id, requester, implementer, approver, verification, created}} | |

## Logging conventions

- {{actor vs target: which field holds who acted and which holds the entity acted on, e.g. "Every event names the actor in user.name and the affected entity in target.user.name / target.host / target.resource."}}
- {{admin and help-desk actions, e.g. "Administrative actions are logged under the admin or technician who performed them, with the affected account in target.user.name."}}
- {{grants and delegations, e.g. "Delegation and permission grants are logged under the owner who granted them, with the delegate in target.user.name; actions a delegate later takes are logged on the owner's object with the delegate in actor.user.name and the delegate's own client address and device."}}
- {{authorization records and what they link to, e.g. "Tickets, change requests and deploy records name what they cover in target.* (hostname, not sensor id); requester, approver, implementer and verification method are separate fields; ticket systems export creation-time content only."}}
- {{automation, e.g. "CI/CD runs as <account> from <runner address or workload id> and writes one deploy record per run; RMM, patching, backup and diagnostics run as <svc accounts> on managed hosts."}}
- {{external parties, e.g. "Approved vendors and partners allow-listed to receive shares, uploads or app consents: <domains>."}}
- {{name mapping, e.g. "EDR user.name is DOMAIN\\sam; identity user.name is the UPN; map with lower(sam)@corp.example."}}
- {{fields that are empty by design, e.g. "MFA challenge events carry no device id."}}

## Organization

- Own domains: {{corp.example, corp-example.mail.onmicrosoft.com}}
- Own tenants / accounts: {{tenant ids, AWS account ids}}
- Shared egress: {{corporate NAT / proxy / VPN ranges and what they mean for attribution}}
- Known automation: {{service accounts and the systems that run them}}

## Time

- Each alert states its investigation clock as_of (alert time + {{90m}}). Queries cannot see past it: "now" means as_of.
- Timestamps are UTC, field {{@timestamp}}.
