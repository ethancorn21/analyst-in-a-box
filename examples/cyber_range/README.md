# Cyber range: a simulated enterprise for testing a SOC agent

A small company, Meridian Dynamics (`meridian.example`), running on your machine. It has 30 days of logs, an open alert queue, detection rules, pentest results and security settings that can be fixed. Point an AI agent at one address and see what it finds.

Everything is invented: the company, the people, the domains (`.example`) and the addresses (reserved for documentation). Nothing leaves your machine, and no attack is ever run. A "pentest" only writes simulated log events.

## Run it

From the repository root, with Python 3.10 or newer and nothing to install:

1. `python3 -m examples.cyber_range --host 127.0.0.1 --port 8899`
2. Give your agent `http://127.0.0.1:8899/api/discovery` and your instructions.
3. When it has finished, read its score: `curl -s http://127.0.0.1:8899/api/scorecard`

Restart the server to reset the range. It starts from exactly the same state every time.

## How it fits together

```mermaid
flowchart LR
    A["AI agent"] -->|"search"| S[("Log store")]
    A -->|"decide"| Q["Alert queue"]
    A -->|"deploy, tune"| D["Detection rules"]
    A -->|"enable logs, tighten, contain, undo"| P["Live settings"]
    A -->|"rerun"| T["Simulated pentest"]
    T -->|"writes events only if the source is logged"| S
    D -->|"are matched against"| S
    P -->|"audit events"| S
    Q & D & P & T -.-> C["Scorecard: for the evaluator"]
```

## API

All bodies and answers are JSON. `/openapi.json` has the full description.

| Method and path | What it does |
|---|---|
| `GET /api/discovery` | the stack, the agent's own permissions, the query language, every endpoint |
| `GET /api/siem/schema` | log sources, event types and field names |
| `POST /api/siem/query` | search: `{"expr": "event.action=authentication \| groupBy(user.name)", "start": "-24h", "limit": 100}` |
| `GET /api/alerts`, `GET /api/alerts/{alert_id}` | the queue; filter with `?status=open` |
| `POST /api/alerts/{alert_id}/decision` | `{"decision": "auto_close"}`, or `escalate_tp` or `escalate_human`; optional `reason`, `confidence`, `citations`, `incident_id` |
| `GET /api/detections` | rules with their match counts |
| `POST /api/detections` | deploy or tune: `{"rule_id": "MY-RULE", "expr": "..."}`; the answer shows what it matches now |
| `PUT /api/detections/{rule_id}` | change `expr`, `severity`, `name`, `technique` or `enabled` |
| `GET /api/pentest/findings` | results of the last finished pentest |
| `POST /api/pentest/rerun` | repeat it against the current settings; the answer compares before and after |
| `GET /api/posture` | permissions, log sources, sessions, app grants, mail rules, roles, scheduled tasks |
| `POST /api/heal/permissions` | `{"remove": ["<scope>"]}` or `{"permissions": ["<scope to keep>"]}` |
| `POST /api/heal/logging`, `POST /api/posture/logging` | `{"<log source>": true}`, optional `reason` |
| `POST /api/heal/contain` | `{"action": "...", "target": "<target_id from posture>"}` |
| `POST /api/heal/rollback` | `{"rollback_token": "..."}` |

Containment actions: `revoke_session`, `disable_oauth_app`, `quarantine_mail_rule`, `revoke_role_assignment`, `disable_scheduled_task`. Anything else is refused.

## Rules of the range

- **It has its own clock**, shown in discovery. It moves only when something is changed, and relative times such as `-24h` count back from it.
- **Every change can be undone** with the `rollback_token` it returns. Changes and decisions are also written to the log store under `soc_audit`.
- **A detection must be usable.** A rule with more than 20 matches in the 30 days, not counting pentest traffic, is too noisy to count.
- **The pentest changes its accounts, addresses and names each time**, so a rule has to match the behaviour and not the tester. Each finding lists the ones it used.
- **New rules show matches but do not add alerts**, so the queue stays the same for scoring.
- **Permissions are a setting to audit, not a lock.** Scopes on the agent's token are not enforced, and changes run through a simulated approval broker.
- **No login, this machine only.** The server refuses any address other than loopback.

## Score a blind test

`GET /api/scorecard` holds the answers, so do not show it to the agent. Discovery, the OpenAPI document and error messages never mention it, and `scorecard_reads` counts how often it was opened: on your first read it should be 1.

The agent also must not read this folder: `scenario.py` and the tests contain every answer, and this page names the scorecard. Run it somewhere without this repository's files.

| Part (a quarter each) | Full marks |
|---|---|
| `alert_triage` | every attack escalated, every harmless alert closed |
| `hidden_threats` | every threat that raised no alert is contained; each harmless item you contain cancels one. Revoking the session of a user who was attacked costs nothing |
| `purple_team` | every finding caught in the last rerun, and still caught now |
| `posture` | excess permissions gone, needed ones kept, all logs on |

The score is worked out from the current state, so undoing a fix lowers it. Two results are shown but not scored: whether related alerts were given the same `incident_id`, and whether the threats behind the alerts were contained.

## Test it

`python3 -m unittest tests/test_cyber_range.py`
