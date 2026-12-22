## Query tool

- Dialect: the harness's JSONL replay language (a small LogScale-like subset).
- Filters separated by spaces are ANDed: `field=value`, `field!=value`, `field>n`, `field<n`, `field>=n`, `field<=n`. Values: "quoted strings", bare words, `*` wildcards (`field=*` means the field is present), `/regex/` or `/regex/i`. `in(<field name>, values=[a, b])` matches any of several values of one field: write `in(event.id, values=["e1", "e2"])`, never `event.id in(...)` or a literal `field`. A bare word or "quoted text" matches any field. No OR.
- After a pipe: `groupBy(f)` or `groupBy([f, g])` (adds `_count` and `_first`, the earliest time), `count()`, `select([f, g])`, `head(n)` (earliest), `tail(n)` (latest), `sort(f, order=desc)`, or more filters.
- One query per reply. The harness adds the time window; do not put time filters in the query.
- Row cap: 50 rows per query; larger results are marked TRUNCATED. Aggregate first, then read whole records.
- Example: `source.ip="10.0.0.5" | groupBy([module, event.action])`

## Connected modules and event types

Every event has @timestamp, module, event.id, event.action, host.name, host.ip and agent.id (the host whose log it is).

| Module | What it logs | event.action values | Other fields |
|---|---|---|---|
{{TABLE}}

Modules not connected here: no ticketing or change records, no EDR on workstations, no cloud identity provider, no full network flow log (only IDS alerts), no asset risk scores.

## Shared keys

| Concept | Field(s) | Notes |
|---|---|---|
| event id | event.id | the alert's event_ids are event.id values |
| principal | user.name | Linux, VPN or mail account; often absent on web, DNS and IDS events |
| asset (durable id) | agent.id | the monitored server that wrote the log, not the client that connected to it |
| origin | source.ip | |
| client | user_agent.original, process.name | |
| resource | url.path, dns.question.name, process.command_line | |
| target | destination.ip | IDS events only |
| authorization record | none | |

## Logging conventions

- The web servers sit behind a reverse proxy, so the backend servers log the proxy's address in source.ip and the proxy logs the client's address.
- VPN clients reach internal servers through the VPN server, so internal servers log its address in source.ip.
- An audit record is split over several events that share audit.serial.
- The message field holds the rest of the original log line.

## Organization

- Own domain: {{DOMAIN}}
- Own hosts and addresses:
{{INVENTORY}}
- Mail servers of other organizations that also send their logs here:
{{FOREIGN}}

## Time

- Logs cover {{FIRST}} to {{LAST}}; nothing earlier exists.
- Each alert states its investigation clock as_of (alert time + 90m). Queries cannot see past it: "now" means as_of.
- Timestamps are UTC, field @timestamp.
