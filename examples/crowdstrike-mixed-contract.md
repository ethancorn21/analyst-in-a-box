<!--
Illustrative filled-in contract for a CrowdStrike Falcon Next-Gen SIEM tenant that holds
Falcon Insight EDR, CrowdStrike Cloud SaaS (SaaS security posture and audit), Okta and AWS CloudTrail.
It was not run against a real tenant. Event names follow CrowdStrike's documented EDR conventions;
the third-party field names depend on the parsers installed in your tenant, so treat them as placeholders
and replace every one with what `#Vendor=... | head(1)` shows in yours.
-->
## Query tool

- Dialect: CrowdStrike Query Language (CQL, LogScale), run against the search-all view.
- One query per reply. The harness adds the time window; do not put time filters in the query.
- Row cap: 50 rows per query; larger results are marked TRUNCATED. Aggregate first with `groupBy`, then read whole records.
- Filters: `field=value`, `field!=value`, `field=/regex/i`, `field=*`, `in(field, values=[a, b])`, `or` between filters, `not`.
- Functions: `groupBy([a, b], function=count())`, `count()`, `select([a, b])`, `table([a, b])`, `head(n)`, `tail(n)`, `sort(field, order=desc)`.
- Not allowed: `match()` against lookup files, `join()`, `defineTable()`, `writeJson()`, saved-search invocations.
- Example: `UserName="j.ortiz" #event_simpleName=UserLogon | groupBy([ComputerName, aid])`

## Connected modules and event types

| Module | What it logs | Event-type field | Event types present |
|---|---|---|---|
| endpoint_edr (Falcon Insight) | process, network, logon, persistence | #event_simpleName | ProcessRollup2, NetworkConnectIP4, DnsRequest, UserLogon, ServiceStarted, ScheduledTaskRegistered, AsepValueUpdate |
| crowdstrike_cloud_saas | SaaS posture changes and SaaS audit (sharing, apps, admins) | event.action | app_authorized, permission_changed, file_shared, admin_role_assigned, setting_changed |
| identity_okta | Okta System Log | event.action | user.session.start, user.authentication.auth_via_mfa, user.mfa.factor.activate, user.mfa.factor.reset_all, user.account.reset_password, policy.lifecycle.update, app.oauth2.consent.grant |
| cloud_aws | AWS CloudTrail management events | event.action (eventName) | ConsoleLogin, AssumeRole, CreateAccessKey, CreateUser, AttachUserPolicy, PutBucketPolicy, StopLogging |
| itsm | ServiceNow incidents and change requests, exported with creation-time content | event.action | incident_created, change_request_created |

Modules not connected here: no email gateway, no web proxy, no firewall.

## Shared keys

| Concept | Field(s) | Notes |
|---|---|---|
| event id | edr: id; others: event.id | the alert's event_ids refer to these |
| principal | edr: UserName (sAMAccountName); okta, saas: user.email; aws: user.name (IAM) or user.email (SSO) | map sAMAccountName to email as lower(UserName)@corp.example |
| asset (durable id) | edr: aid (sensor id), ComputerName; okta: device.id (Okta Verify / FastPass); saas: device.id when the session came from a managed device | aid and Okta device.id are durable; ComputerName is not |
| session / token | okta: session.id (authenticationContext.externalSessionId); saas: session.id; aws: access_key_id, role_session_name | bearer credentials; can be replayed |
| origin | source.ip on all modules; RemoteAddressIP4 on edr network events; ASN in source.as.organization.name | |
| client | edr: ImageFileName, ParentBaseFileName, SHA256HashData; okta, saas: user_agent.original, app.client_id | |
| resource | edr: TargetFileName, CommandLine; saas: file.path, app.name; aws: resource.arn | |
| target | okta: target.user.email; saas: target.user, target.app; aws: target.user.name | |
| destination | saas: share.recipient, destination.domain; okta: app.oauth2 consent tenant in target.tenant; aws: target.account.id | |
| authorization record | itsm: ticket.id, ticket.requester, ticket.implementer, ticket.approver, ticket.verification, ticket.created | |

## Logging conventions

- Okta admin actions are logged under the admin (user.email) with the affected user in target.user.email.
- EDR UserName is the sAMAccountName without domain; machine accounts end in $.
- AWS SSO sessions carry the person's email in user.email and the permission set in role_session_name.
- ServiceNow rows reflect the ticket as created; later state changes are not exported.
- Corporate laptops run Falcon and Okta FastPass, so a managed session has both an aid on the host and an Okta device.id.

## Organization

- Own domains: corp.example, corp-example.okta.com
- Own AWS accounts: 111111111111, 222222222222
- Corporate egress: 198.51.100.0/24 (NAT, shared by all employees and automation)
- Known automation: svc-terraform (AWS), svc-intune and svc-sccm (endpoints), okta-workflows (identity)

## Time

- Each alert states its investigation clock as_of (alert time + 90m). Queries cannot see past it: "now" means as_of.
- Timestamps are UTC in @timestamp.
