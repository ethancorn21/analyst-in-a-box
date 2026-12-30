# Examples: runnable case, contract, decision and receipts

Reference for [`SKILL.md`](../../SKILL.md) ([raw](https://raw.githubusercontent.com/ethancorn21/analyst-in-a-box/main/SKILL.md)), which works without it. The examples come first, then the detail behind the missions. All names and addresses are made up.

- [Gate input: case.json](#gate-input-casejson)
- [Environment contract](#environment-contract)
- [Decision JSON](#decision-json)
- [30-second brief](#30-second-brief)
- [Heal receipt](#heal-receipt)
- [Hunt guide](#hunt-guide)
- [Rule draft](#rule-draft)
- [Purple-team matching](#purple-team-matching)
- [The 6-hour audit](#the-6-hour-audit)
- [Linux exposure checklist](#linux-exposure-checklist)
- [Response and rollback](#response-and-rollback)

## Gate input: case.json

`queries` are in the order you ran them, so the first is `[Q1]`. Save the contract below as `.soc-box/adapter-contract.md`, then run:

```bash
analyst-in-a-box gate --contract .soc-box/adapter-contract.md --min-confidence 0.85 --min-successful-queries 2 --require-subject-event < case.json
```

The three flags match gates 1 and 7 of `SKILL.md`. Without them the software asks for 0.80 confidence and one search. From a clone, write `python3 -m harness` in place of `analyst-in-a-box`.

```json
{
  "alert": {
    "alert_id": "SAAS-1002", "time": "2026-11-04T16:05:00Z", "module": "saas", "rule_id": "POSTURE-CHANGE", "severity": "medium",
    "title": "link_expiry_days changed", "entities": {"principal": "r.alvarez@corp.example", "asset": "D-RA-02"}, "event_ids": ["E-2001"]
  },
  "as_of": "2026-11-04T17:35:00Z",
  "queries": [
    {"query": "event.id=E-2001", "rows": [
      {"@timestamp": "2026-11-04T16:04:40Z", "event.id": "E-2001", "event.action": "setting_changed", "user.name": "r.alvarez@corp.example",
       "device.id": "D-RA-02", "session.id": "s-8810", "source.ip": "192.0.2.10", "change.reference": "CHG-4410"}]},
    {"query": "ticket.id=CHG-4410", "rows": [
      {"@timestamp": "2026-11-02T10:00:00Z", "ticket.id": "CHG-4410", "ticket.created": "2026-11-02T10:00:00Z", "ticket.requester": "it-governance@corp.example",
       "ticket.implementer": "r.alvarez@corp.example", "ticket.approver": "cab-board@corp.example", "ticket.verification": "CAB approval recorded; callback to number on file"}]}
  ],
  "proposal": {
    "verdict": "non_malicious", "confidence": 0.93, "attribution_basis": "authorized_change", "citations": ["CHG-4410", "D-RA-02"], "red_lines": [],
    "reason": "r.alvarez changed the setting from device D-RA-02 [Q1] under CHG-4410, approved by the change board two days earlier [Q2]."
  }
}
```

It exits 0 only when the action is `auto_close`, 1 when the alert must be escalated, and 2 when the input is wrong. Pass rows unedited. The software can only check what you give it: rows you leave out or change make its answer worthless.

## Environment contract

Keep these headings and labels, because the gate software reads them. Facts only, never rules such as "treat X as harmless".

```markdown
## Query tool

- Dialect: Splunk SPL. Operators that work: field=value, wildcards, stats, head.
- Row cap: 100 rows per query. Aggregate first, then read whole records.

## Connected modules and event types

| Module | What it logs | Event-type field | Event types present |
|---|---|---|---|
| idp | sign-ins, MFA, admin actions | event.action | authentication, mfa_reset |

Modules not connected here: no email gateway, no proxy.

## Shared keys

| Concept | Field(s) | Notes |
|---|---|---|
| event id (`event_id`) | event.id | what the alert's event_ids refer to |
| timestamp (`timestamp`) | @timestamp | UTC |
| principal (`principal`) | user.name | lowercase email address |
| asset (`durable_asset_id`) | device.id, host.id | empty means an unregistered device |
| session (`session`) | session.id | can be stolen and replayed |
| origin (`origin`) | source.ip | |
| target (`target`) | target.user.name, target.resource | |
| destination (`destination`) | share.recipient, destination.domain | |
| authorization record (`auth_record`) | ticket.id, ticket.requester, ticket.approver, ticket.verification, ticket.created | |

## Logging conventions

- Help-desk actions are logged under the technician, with the affected account in target.user.name.

## Organization

- Own domains: corp.example
- Approved partners: partner.example
- Corporate egress: 192.0.2.10, shared by all employees
- Known automation: svc.deploy@corp.example, deploys software from host H-CI-01

## Time

- Timestamps are UTC, field @timestamp.
```

## Decision JSON

```json
{
  "alert_id": "SAAS-1002",
  "action": "auto_close",
  "verdict": "non_malicious",
  "confidence": 0.93,
  "reason": "r.alvarez changed the setting from device D-RA-02 [Q1] under CHG-4410, approved by the change board two days earlier [Q2].",
  "attribution_basis": "authorized_change",
  "citations": ["CHG-4410", "D-RA-02"],
  "red_lines": [],
  "gates": {
    "execution_integrity": true, "clock_and_search_safety": true, "positive_attribution": true, "telemetry_injection_guard": true,
    "lookalike_and_external_egress_guard": true, "session_and_auth_continuity_guard": true, "policy_and_citation_falsification_guard": true
  },
  "hypotheses": {"malicious": "a hijacked admin session changed sharing settings", "non_malicious": "r.alvarez carried out an approved change"},
  "deciding_question": "Is there an approved change, made before the activity, that names this setting?",
  "as_of": "2026-11-04T17:35:00Z",
  "queries_run": 2,
  "audit_eligible": true,
  "audit_due": "2026-11-04T23:35:00Z",
  "enforced_by": "harness gate"
}
```

| Field | Allowed values |
|---|---|
| `action` | `auto_close`, `escalate_tp`, `escalate_human` |
| `verdict` | `malicious`, `non_malicious`, `idk` |
| `confidence` | 0.0 to 1.0: how sure the rows make you, not how sure you feel |
| `attribution_basis` | one of the four bases, or `null` when not closing |
| `gates` | `true` or `false` for each; `null` when the verdict is not `non_malicious` |
| `audit_eligible` | `true` only for `auto_close` |
| `audit_due` | for a sampled close, `as_of` plus 6 hours; otherwise `null` |
| `enforced_by` | `harness gate`, `harness mcp`, `harness serve`, or `prompt only` if no software checked it |

## 30-second brief

```text
SAAS-1002: auto_close (0.93). r.alvarez shortened link expiry from their usual laptop, under an approved change.
Decided by: the event [Q1] and CHG-4410, approved two days before [Q2].
Checked and clean: nothing sensitive followed from this session or account.
Not checked: no proxy logs are connected.
Next: nothing.
```

For an escalation, lead with the red line or the open question, then the first thing a person should do.

## Heal receipt

```text
HEAL-3f9c: healed_and_verified. Mail rules that forward outside now raise an alert.
Before: `LOGGED_NOT_DETECTED`. After: `DETECTED_AND_CAUGHT`, when the same rows were replayed.
Proof: matched 1 of 1 attack rows and 0 of 200 benign rows.
Undo: disable the rule "Mailbox rule forwards outside".
```

## Hunt guide

The `plan_hunts` tool gives the full steps for each hunt.

| Hunt | Look for | Usually harmless when | Escalate when |
|---|---|---|---|
| Hidden mail rules (30 d), `hidden_mail_rules` | rules that delete, move, mark as read or forward outside | the owner sorts newsletters from their usual device | it hides security, payment or reply mail, or forwards outside, with no authorization |
| App consents (90 d), `unverified_oauth_consents` | rare OAuth apps, unverified publishers, mail, file or offline access | a ticket names the app and an administrator approved it | nobody can say who reviewed it |
| Sessions without a device (14 d), `session_without_durable_id` | a session that starts on a durable device ID and goes on without one, from a new address | that log source never records the device | the switch is real: the token is probably stolen |
| Look-alike destinations (30 d), `lookalike_external_egress` | shares, mail and uploads to domains one or two characters from yours or a partner's | a ticket names the new partner | the name imitates one of yours, whatever the reason given |
| Weak admin changes (30 d), `weak_auth_changes` | resets, MFA and policy changes with no ticket, a later ticket, or the same requester and approver | an independent approval came first | the change came first, or identity was checked by facts a caller can state |
| Encoded or built-in tool abuse (14 d), `encoded_lotl_execution` | script hosts started by office, mail or browser programs, encoded or downloading commands | a management agent runs it on many hosts on a schedule | it is rare, hides its content and has an odd parent |
| Dormant accounts gaining power (30 d), `privilege_or_persistence_burst` | quiet accounts with new roles, keys, MFA methods, services or tasks | a ticket names the onboarding or deployment | several such changes come in one burst |
| Approved apps gaining access (90 d), `oauth_scope_creep` | an app that was approved once and now has more scopes, or reads sensitive data from an address nobody approved | an earlier ticket names the app and each new scope | new scopes reach mail, files or administration with no review, or the address is not the vendor's |
| Leavers taking data (60 d), `insider_departure_exfil` | accounts of people who are leaving: many different repositories cloned slowly, uploads to personal cloud storage, anonymous public links | the manager confirms the handover, to an internal place | the count of different repositories or folders grows towards the last day, data goes somewhere personal or public, or the account is used after it |
| Pipelines reaching production (30 d), `ci_role_trust_and_cloud_pivot` | cloud roles whose trust policy accepts any branch, fork or broad identity, and role sessions from a branch or address outside the release process | a reviewed release from the main branch, on a known runner | a production role was assumed any other way |
| Logs turned off or gone quiet (30 d), `tampered_or_silent_logging` | audit or security logging that was disabled, changed or went silent: storage, CloudTrail, VPN, EDR | a ticket names the maintenance, and the events came back | nobody authorized the change, or the host or account stayed active elsewhere while its log was silent |

**Linux host**

| Hunt | Look for | Usually harmless when | Escalate when |
|---|---|---|---|
| SSH bursts and keys (30 d), `linux_ssh_burst_and_keys` | accepted logins in the journal that `last` does not show, because a command, `scp` or tunnel opens no terminal; new keys or options in `authorized_keys`; password login turned back on by a file in `sshd_config.d` | a named job with its own key, usual address and schedule | nobody can name the key, or a burst follows failed logins from a new address |
| Paths to root (30 d), `linux_priv_esc_and_sudo` | `sudo` with no terminal, changes in `sudoers.d`, members of `docker`, `lxd`, `sudo`, `wheel` or `disk`, SUID files that no package owns | a known administrator or configuration tool | a service account has a path to root, or a rule changed with no record |
| Persistence and deleted programs, `linux_persistence_and_deleted_procs` | new units, user timers, cron and `at` jobs, `/etc/profile.d`, `~/.bashrc`, `/etc/ld.so.preload`, and `/proc/*/exe` links that end in `(deleted)` | a package upgrade at the same time, from a system path | it runs from `/tmp`, `/dev/shm` or a memfd, or no package or person owns it |
| Exposed listeners and proxies, `linux_exposed_listeners_and_proxies` | listeners on `0.0.0.0` or `[::]`, Docker ports that bypass UFW, IPv6 open where IPv4 is closed, and proxies or tunnels that point to a port nobody holds | a public service with a named owner | an administration page, database or container API answers from outside |
| Log health and audit gaps, `linux_log_health_and_audit_gaps` | one noisy unit pushing out old logs; no `auditd`, no copy off the host, no file-integrity check, no DNS or outbound log | the owner accepted the gap in writing | records are missing for a time when the host was up |
| Containers and credentials, `linux_container_and_credential_hygiene` | control sockets that others can write to, privileged or host-mounted containers, keys and tokens with mode `644` or `666`. **Read modes only, never contents** | a public key, or a read-only monitoring mount | a private key is open to others, or a container that takes outside traffic holds the control socket |

## Rule draft

```yaml
title: Mailbox rule hides or forwards mail
status: experimental
description: A new mailbox rule deletes messages or sends them outside. Common after an account takeover.
tags: [attack.t1564.008, attack.t1114.003]
logsource: {product: m365, service: exchange}
detection:
  rule_change: {eventName: [New-InboxRule, Set-InboxRule]}
  hides_or_forwards: {Parameters|contains: [DeleteMessage, ForwardTo, RedirectTo]}
  condition: rule_change and hides_or_forwards
falsepositives: [Owners who forward to an approved partner domain. Exclude the exact domain, not the user.]
level: medium
```

Check the field names against real rows before you use it. Every draft carries a test query that returns the event it was written for, its hits per day over 30 ordinary days, why each exclusion is safe, and what it cannot see.

**Some attacks show only in a count.** One Kerberos service ticket is normal; one account asking for many different services is not. Write such a rule as filters plus a count per entity, and count different values, not rows: 4 or more different service names per account, or 10 or more different repositories per person. A higher threshold hides slow attacks, so it always waits for a person.

## Purple-team matching

Search from 5 minutes before the step to 5 minutes after, and list alerts on the same entities up to an hour later. Try every spelling: `jsmith`, `CORP\jsmith`, `jsmith@corp.example`, short and full host names. Rows about the host are not enough: they must show the step itself.

## The 6-hour audit

Hash each `alert_id` and take the lowest fifth. Give a fresh, ideally different and stronger model the alert, the contract and the old reason as an unproven claim. Move the clock to `as_of + 6h`, fetch the deciding rows again, then search what the actor, asset, session, origin and target did between the two clocks. Answer `uphold_close`, or `reopen_escalate` with `post_close_activity`, `initial_error` or `both`. If you cannot settle it, reopen. Reopened / audited estimates how often closes are wrong; if it rises, stop closing.

## Linux exposure checklist

Each one looks fine on a dashboard:

- [ ] **Docker bypasses UFW.** Published ports skip UFW's input rules. Bind them to `127.0.0.1`, or filter in the `DOCKER-USER` chain.
- [ ] **IPv6 matches IPv4.** Same listeners, same rules, `IPV6=yes` in `/etc/default/ufw`. A cloud firewall may cover only one of the two.
- [ ] **No dangling proxies.** Each Tailscale, WireGuard, reverse-proxy or `ssh -R` target has a live listener that its owner knows.
- [ ] **Commands are recorded.** `auditd` runs with rules for command execution, accounts, `sudoers` and SSH keys.
- [ ] **Logs leave the host.** If they do not, whoever gets root can rewrite them, so local logs alone never prove that nothing happened.
- [ ] **DNS and outbound connections are logged**, and a file-integrity check (AIDE, OSSEC) keeps its baseline elsewhere.
- [ ] **Nobody has a hidden path to root**: `docker`, `lxd`, `sudo`, `disk` and `NOPASSWD`, including the user this agent runs as.
- [ ] **Credentials are closed**: SSH, cloud, kube and token files are `600`, checked by mode only.

## Response and rollback

**Response plan steps.** A person approves and runs each one.

| Action | Smallest right needed | What it breaks | How to undo it | Check first |
|---|---|---|---|---|
| `revoke_session` | end sessions for this one user | the user is signed out | they sign in again | stolen credentials must be reset too |
| `isolate_host` | isolate this one device | everything the device serves | lift the isolation | the device ID, and who depends on it |
| `disable_access_key` | set this one key inactive | every job that uses the key | set it active again | what used it in the last 30 days |
| `disable_account` | suspend this one account | all its sign-ins | reactivate it | service or break-glass account? |
| `disable_oauth_app` | disable this one app | all its users | enable it, restore the grants | record its permissions and users |
| `reset_credentials` | reset this one password | the person must be verified again | issue a new one | verify by a number on file |
| `remove_mfa_method` | remove this one method | possible lock-out | enrol it again | that a genuine method remains |
| `remove_mail_rule` | remove this one rule | nothing else | create it again from the export | export it first: it is evidence |

**Micro-containment**, each on one exact target.

| Action | How to undo it |
|---|---|
| `revoke_session` | the user signs in again |
| `disable_oauth_app` | enable the app and restore its recorded grants |
| `quarantine_mail_rule` | release the rule from quarantine |
| `disable_access_key` | set the key active again |
| `revoke_role_assignment` | assign the recorded role again |
| `disable_scheduled_task` | enable the task again |
| `isolate_host` | lift the isolation |
| `rotate_credential` | the old secret does not come back: before you rotate, write down every job that uses it and how each one gets the new secret or another new one |
| `remove_mfa_factor` | the owner enrols it again after an identity check. Make sure that a genuine factor remains |
| `hold_payment` | release the hold |
| `restrict_role_trust` | restore the saved trust policy |
| `revoke_external_share` | share it again with the recorded recipient and rights |
