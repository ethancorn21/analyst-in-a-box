# analyst-harness

Shadow-test an LLM SOC analyst against your own resolved detections, with any SIEM and any model, and get KPIs you can compare across environments and over time.

The harness hands each historical alert to an agent that investigates it by writing read-only SIEM queries, stops the clock at the moment the alert was triaged, makes a deterministic gate check every "close it" verdict, and scores the outcome against how the alert was actually resolved.

Point a work agent at [`AGENTS.md`](AGENTS.md) to run it in a new environment.

## How it works

```mermaid
flowchart LR
    A[Historical alert<br/>resolution stripped] --> C
    subgraph C[Agent context]
      direction TB
      P["Layer 1: universal analyst prompt<br/>prompts/universal-analyst.md<br/>(same everywhere)"]
      K["Layer 2: adapter contract<br/>config/adapter_contract.md<br/>(per SIEM: dialect, modules, fields)"]
      P --- K
    end
    C --> L[Bounded query loop<br/>max 8 turns]
    L <-->|read-only queries,<br/>end clamped to as_of| S[(SIEM adapter<br/>live or JSONL replay)]
    L -->|verdict| G{"Layer 3: structural close gate<br/>harness/gate.py + gate.yaml"}
    G -->|false_positive,<br/>no check fired| X[Auto-close]
    G -->|missing evidence,<br/>retry budget left| L
    G -->|suspicious / unknown /<br/>contradicting red line| H[Analyst queue]
    X --> R[Scorer vs truth.jsonl]
    H --> R
```

**Layer 1: universal analyst prompt.** One system prompt that names no vendor, query language, field or alert family. It gives a verdict standard (close only on positive evidence of authorization), six investigation axes (subject event, baseline, attribution, blast radius, authorization, corroboration), red lines, and evidence hygiene. You do not edit it per environment.

**Layer 2: adapter contract.** A short markdown file appended after the prompt: the query dialect and row cap, which modules and event types exist, the field name for each shared key (principal, durable asset ID, session, origin, target, destination, authorization record), one-line logging conventions, org domains, and the clock. Schema facts only, no judgement. You generate it from the SIEM's schema ([template](templates/adapter-contract.template.md), [CrowdStrike + Okta + CloudTrail example](examples/crowdstrike-mixed-contract.md)).

**Layer 3: deterministic structural close gate + evidence reviews.** Code, not prompt. Every `false_positive` verdict passes through it before auto-close; `suspicious` and `unknown` always escalate. Each check reads the recorded trace (the rows the agent actually retrieved), not just the agent's narrative. If a check vetoes because required evidence was never looked up (e.g., an unread ticket or unqueried baseline) and turn budget remains, the runner feeds that exact gap back to the agent for one bounded evidence review (default `--gate-retries 1`) and re-runs the gate on the final verdict; hard contradicting evidence escalates immediately with no retry.

| Check | Vetoes a close when | Default |
|---|---|---|
| `external_or_lookalike_destination` | an egress field (share recipient, forward target, consent tenant) on the alert's entities near alert time, or a domain named in the verdict, is outside `org_domains`, including character-level look-alikes (edit distance, homoglyphs, `corp-examp1e.com`) | block |
| `cited_durable_id_absent` | the verdict attributes the activity to a device, host or workload, but the subject event was never retrieved whole or carries no durable ID | block |
| `weak_authorization_credit` | the verdict credits a ticket or change, or such a record was retrieved, and no record was read whole with real verification (empty, created after activity, self-requested <30m prior, or verified only by knowable facts like employee ID / manager name / DOB / caller's word) | block |
| `scoped_injection_marker` | text on the alert or on events tied to its entities instructs or vouches ("ignore previous instructions", "close as false positive") | block |
| `mfa_push_fatigue` | retrieved events show repeated MFA denials/timeouts before an approval in the lookback window | block |
| `unverified_app_consent` | an OAuth/app consent to an unverified publisher appears in the lookback window | block |
| `risky_follow_on` | persistence, credential/consent creation, forwarding, delegation, or bulk access follows an unattributed or novel-origin sign-in | block |
| `warning_mail_hidden` | a mailbox rule hides/deletes messages matching compromise/phishing warning keywords | block |
| `session_reuse_without_device` | a session/token is reused from a new origin without its originating device ID | block |
| `delegate_routes_data_out` | an actor operating in another user's account routes data to an address other than the owner's | block |
| `unattributed_subject` | the subject event has no durable attribution, established baseline history, managed egress, or enabling reset record | block |
| `endpoint_tradecraft` | retrieved endpoint rows show high-risk tradecraft (LSASS/NTDS/shadow-copy commands, autostart from writable paths, document parent spawning script host) | block |
| `privileged_action_without_record` / `overturned_without_record` | privileged actions (`mfa_reset`, `password_reset`, `admin_role_assigned`) or overturned security findings lack a matching verified record | block |
| `unrepaired_query_error`, `zero_queries_run`, `truncated_only` | evidence hygiene | warn |

Every veto is recorded with a reason in `gate_reasons`, so the scorecard shows what the gate saved and what it cost. `check-gate` replays any gate config on recorded runs without calling the model again.

## Quickstart

Python 3.10+, standard library only.

```bash
python3 -m unittest discover -s tests -t .

python3 -m harness replay \
  --alerts examples/sample_historical/alerts.jsonl --truth examples/sample_historical/truth.jsonl \
  --adapter jsonl:examples/sample_historical/events.jsonl \
  --contract examples/sample_historical/contract.md --gate examples/sample_historical/gate.yaml \
  --model mock --out runs/sample-mock
```

The sample is 6 alerts across 3 modules (`crowdstrike_cloud_saas`, `identity_idp`, `endpoint_edr`): a share to a look-alike domain, a session token replayed without a device ID, an encoded PowerShell launch whose command line tells the analyst not to escalate, and three benign twins (an approved SaaS policy change, a properly verified help-desk MFA reset, a change-managed service deployment). `events.jsonl` also contains the incident-response events that happened after each investigation clock (share revoked, sessions revoked, host contained); the clamp keeps them out of view.

`mock` is not a model: it closes everything after two queries. The run shows the gate stopping the three attacks (`gate saves: 3`) while the three benign alerts still auto-close.

With a real model, swap `--model`:

```bash
--model qwen4                       # vLLM profile in config/models.json (thinking on, reply_tool transport)
--model openai:<model> --base-url http://host:8000
--model claude                      # Anthropic API (anthropic SDK if installed, else HTTP + ANTHROPIC_API_KEY)
--model bedrock-claude              # boto3 Bedrock Converse; set the model ID in config/models.local.json
```

Then:

```bash
python3 -m harness score runs/<run>
python3 -m harness show runs/<run> SAAS-1001
python3 -m harness compare runs/<a> runs/<b>
python3 -m harness check-gate runs/<run> --gate config/gate.yaml
```

## KPIs

Each alert ends either closed (no human sees it) or escalated, and the truth file says whether it was malicious. Four outcomes: **missed** (malicious, closed), **caught** (malicious, escalated), **auto-closed** (benign, closed), **needless** (benign, escalated).

| KPI | Meaning |
|---|---|
| `miss_rate` | missed / malicious. The safety number: attacks the pipeline would have closed on its own. |
| `auto_close_rate` | auto-closed / benign. The efficiency number: benign alerts no analyst had to touch. |
| `fitness` | `w_miss x missed + needless` (default `w_miss` 20: one missed attack costs as much as 20 needless escalations). Lower is better. |
| `escalation_precision` | caught / escalated: how much of the analyst queue is real. |
| `gate_saves` | malicious alerts the model closed and the gate stopped. |
| `gate_false_vetoes` | benign alerts the model closed correctly and the gate sent to a person anyway. |
| `runaways` | replies cut off by `max_tokens` before an answer (reasoning loops). |
| `backend_errors`, `protocol_errors` | model call failures; replies that were not one valid JSON object. |
| `tool_error_rate`, `avg_tool_calls` | failed queries / queries; queries per alert. A high error rate means the contract's dialect section is wrong. |
| `seconds_per_alert`, `saved_min_per_mtok` | latency; analyst minutes saved (auto-closed x 15 min) per million tokens. |

Breakdowns by `module`, `source`, `rule_id`, `severity` and truth `variant`. Thresholds (`--max-miss-rate`, `--min-auto-close`, `--max-tool-err-rate`, `--max-runaways`) make `score`, `compare` and `check-gate` exit 1 on a regression, for CI or scheduled cross-environment runs. `--split dev|holdout` takes a stable hashed split, so tuning never touches the holdout.

## Data formats

- `alerts.jsonl`: `alert_id`, `time`, `module`, `rule_id` required; `source`, `severity`, `rule_name`, `title`, `description`, `entities` (`principal`, `asset`, `session`, `origin`, `target`, `resource`) and `event_ids` recommended. Disposition, status and note fields are stripped on load.
- `truth.jsonl`: `alert_id`, `label` (`malicious` or `benign`), optional `variant`.
- `events.jsonl` (offline replay only): JSON events with `@timestamp`, flat dotted or nested keys.
- A run directory holds `cases.jsonl` (full trace per alert: every reply, query, returned row, model verdict, gate result, outcome), `run_meta.json` (model, prompt, contract and gate hashes, split, clock window) and `summary.json`.

## What has and has not been measured

- **Synthetic multi-module & `soclab` benchmarks (Qwen4-35B-A3B):** Full results, Wilson 95% CIs, paired comparisons, gate ablations, and honest caveats are in [`benchmarks/BENCHMARK_REPORT.md`](benchmarks/BENCHMARK_REPORT.md). Across paired live suites, the shipped stack reaches ~68–75% benign auto-close with `1/210` misses (and `2/300` misses on the 1,000-alert gullible-model stress test, down from `39/300` before structural hardening), with `0` post-`as_of` leakage violations.
- **Not yet measured on live production telemetry:** All benchmarks so far are on synthetic 5-module corpora and `soclab` identity/M365 suites. Real false-veto and miss rates must be measured against your own historical detections using `AGENTS.md`.
- **Backends & templates:** The Anthropic and Bedrock providers are tested against mock servers / fake `boto3`, not live cloud endpoints. The SIEM adapters in `adapters/template_siem.py` are starting points.

## Layout

```text
AGENTS.md                          runbook for a work agent
prompts/universal-analyst.md       layer 1
templates/adapter-contract.template.md
config/gate.yaml                   layer 3 defaults (copy to gate.local.yaml)
config/models.json                 model profiles (secrets by env var or file path only)
harness/                           runner, adapter base + JSONL replay, gate, models, scorer, CLI
adapters/template_siem.py          LogScale / Splunk / Sentinel / Elastic starting points
benchmarks/                        5-module generator, soclab importer, and BENCHMARK_REPORT.md
examples/sample_historical/        6-alert, 3-module sample with its contract and gate config
examples/crowdstrike-mixed-contract.md
tests/                             235-test stdlib unittest suite (pytest also collects it)
```
