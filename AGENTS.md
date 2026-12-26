# AGENTS.md: work-agent bootstrap runbook

You are an agent inside a SOC environment. Your job: measure how a SIEM analyst agent performs on this organization's **historical, already-resolved detections**, and report the KPIs. The agent is a universal investigator prompt plus an adapter contract, trusted to close on its own. A delayed deep re-audit then has a second, ideally stronger model re-investigate a sample of those closes hours later. You work read-only. You never act on live alerts.

Read this whole file before running anything. Do the steps in order.

## Ground rules

- **Read-only.** Use a SIEM credential that cannot write, delete, or trigger response actions. The harness refuses write-looking queries, but the credential is the real control.
- **Do not edit `prompts/universal-analyst.md`.** Do not edit `prompts/delayed-audit.md` or `prompts/skeptic-verifier.md` either. Environment facts go in `config/adapter_contract.md`; optional org guardrails go in `config/policy.local.yaml`. Change a prompt only after the KPIs show a failure the contract cannot fix, and record why.
- **Data stays inside.** `data/`, `runs/`, `config/adapter_contract.md`, `config/policy.local.yaml`, `config/models.local.json` and `adapters/my_siem.py` are gitignored. Never commit or push them. Report KPIs and alert IDs, not raw log rows.
- **No answer leakage.** The agent under test must never see how an alert was resolved, or anything that happened after its investigation clock (step 2).
- Python 3.10+ standard library is enough. Install `anthropic` or `boto3` only if you use those model providers.

Self-check before you start (it runs offline in about 5 seconds):

```bash
python3 -m unittest discover -s tests -t .
python3 -m harness replay --alerts examples/sample_historical/alerts.jsonl --truth examples/sample_historical/truth.jsonl \
  --adapter jsonl:examples/sample_historical/events.jsonl --contract examples/sample_historical/contract.md \
  --model mock --out runs/selfcheck --force --audit-rate 1.0
```

Expect 345 tests passing. Then the replay closes 6/6 alerts and misses the 3 attacks. The audit then reopens those 3 (`reopen_saves 3`, `reopen_false_alarms 0`, `triage + audit: missed 0/3`). That is the plumbing, not judgement. The mock investigator closes everything, and the mock auditor reopens any close with a follow-on action on the alert's entities. There is no deterministic gate; only a real model can judge.

## Step 1: Discover the environment and write the adapter contract

1. Find out which SIEM you are in and which modules feed it: CrowdStrike Falcon (EDR, Cloud SaaS, identity), Sentinel, Splunk, Elastic, LogScale, Okta, Entra ID, CloudTrail, M365, Google Workspace, email gateway, proxy, ITSM. Use the SIEM's own inventory: repositories or `#Vendor` and `#event.module` values (LogScale / NG-SIEM), `index` and `sourcetype` (Splunk), tables (Sentinel), data streams (Elastic). Look back at least 30 days.
2. For each module that has data, list its event types (group by the event-type field) and pull one whole record per common event type to read the real field names.
3. `cp templates/adapter-contract.template.md config/adapter_contract.md` and fill in every `{{...}}`:
   - query dialect, row cap, which operators work (test OR, regex, `in()`, aggregation and record selection);
   - connected modules and their event types, plus a line naming common modules that are absent;
   - the shared-key field for each concept (event id, principal, durable asset id, session, origin, client, resource, target, destination, authorization record);
   - one-line logging conventions (who an admin action is logged under, how usernames differ between modules, whether tickets show current or creation-time state);
   - org domains and tenants, corporate egress ranges, known automation accounts;
   - the `as_of` clock line.
   If the SIEM can, have the adapter return `_first` (the earliest event time of the group, e.g. `min(@timestamp)`) with every aggregated row, and say so in the contract; it lets both agents tell a long-known device or origin from one first seen minutes earlier.
   Schema facts only. No verdict rules ("treat X as benign"). `examples/crowdstrike-mixed-contract.md` is a filled example for CrowdStrike + Okta + CloudTrail.
4. Optional, only if the organization wants fixed guardrails before auto-close: `cp config/policy.yaml config/policy.local.yaml` and set any of `min_confidence`, `require_human_for_severity` (e.g. `[critical]`), `blocked_rules` and `blocked_modules` (glob patterns that never auto-close), `org_domains` and `allowed_external_domains` (an email address in the alert's entities outside both sends the alert to a person). There is no field map: nothing here names a SIEM field, so a schema change cannot break it. `--policy <file>` alone selects `--verify policy`; `--verify skeptic --policy <file>` adds it to the inline verifier.

## Step 2: Export historical ground truth (anti-leakage protocol)

Pick resolved alerts from the last 30 to 180 days that are still within SIEM retention for their whole baseline window (30 days before each alert). Take a mix of confirmed true positives and false positives across every module that matters. At least 30 of each class before you read rates; 100+ alerts is better. Include benign alerts that look bad (admin work, deployments, travel) and attacks that look routine.

Write these files into `data/` (`mkdir -p data`):

**`data/alerts.jsonl`**: one alert per line, exactly as the agent would have received it at fire time.

```json
{"alert_id": "A-1042", "time": "2026-10-03T14:20:00Z", "module": "crowdstrike_cloud_saas", "source": "falcon_saas",
 "rule_id": "CSAAS-EXT-SHARE", "rule_name": "Sensitive folder shared externally", "severity": "high",
 "title": "...", "description": "...",
 "entities": {"principal": "m.chen@corp.example", "asset": "D-MC-01", "session": "s-7731", "origin": "203.0.113.4", "target": "...", "resource": "..."},
 "event_ids": ["<id of the triggering event, in the contract's event-id field>"]}
```

- Required: `alert_id`, `time` (UTC ISO-8601), `module`, `rule_id`. Strongly recommended: `entities` (both agents pivot on these values, so use the same spelling the events use) and `event_ids`.
- **Strip everything written after the alert fired**: disposition, status, resolution, analyst notes, comments, assignee, tags, linked incident IDs, severity changes. The loader also drops common names (`disposition`, `status`, `notes`, `verdict`, `tags`, ...) and prints what it dropped, but fix the export instead of relying on that.

**`data/truth.jsonl`**: `{"alert_id": "A-1042", "label": "malicious" | "benign", "variant": "<optional free-text kind>"}`. Only the scorer reads this file. Never pass it, or anything derived from it, to the agent.

**`data/events.jsonl`** (only for offline replay): every event the agent might need, flat or nested JSON with `@timestamp`. Skip this file if you replay against the live SIEM.

**Freeze the clock.** Each alert is investigated at `as_of = time + 90m` (`--window` changes it; an `as_of` field in the alert can only make it earlier). The adapter clamps every query's end to `as_of`, refuses windows that start after it, and drops returned rows stamped after it. That stops queries from seeing incident response: password resets, session revocations, host containment, share revocations, ticket closures. Two leaks the clamp cannot stop, so handle them in the export or the contract:

- **Stateful records**: tickets, cases, asset inventory, HR status or user status show their *current* state whatever the query window. Export them with creation-time content only, exclude ones created after `as_of`, and say so in the contract.
- **Retroactive enrichment**: threat-intel matches, rule tags or "known bad" lists added after the alert. Exclude those fields or sources.

Check the export:

```bash
python3 -m harness validate --alerts data/alerts.jsonl --truth data/truth.jsonl --events data/events.jsonl
```

Fix every `PROBLEM` line. The `note` lines show class balance per module and how many post-`as_of` events the clamp will hide.

**Split before you look.** Decide now that a hashed 30% of alerts is the holdout (`--split holdout`). Iterate only on `--split dev`. Run holdout once per finished configuration and report it as the headline number.

## Step 3: Implement the read-only SIEM adapter

Offline replay needs no code: `--adapter jsonl:data/events.jsonl`. For the live SIEM, write `adapters/my_siem.py` (about 50 lines). Start from `adapters/template_siem.py`, which has untested starting points for LogScale / Falcon NG-SIEM, Splunk, Sentinel and Elastic.

```python
from harness.adapter import SIEMAdapter

class MySIEM(SIEMAdapter):
    dialect = "CrowdStrike CQL"
    max_rows = 50

    def query(self, expr, start, end, limit):
        rows = run_search(expr, start, end, limit)
        return {"rows": rows, "truncated": len(rows) >= limit, "total_hint": None}

    def discover_schema(self):
        return None
```

- `start` and `end` are timezone-aware datetimes. The base class has already clamped `end` to `as_of`, refused write-looking queries and capped `limit`. Pass the window to the SIEM's time-range parameters, not into the query text.
- Return the rows as flat or nested dicts. Set `aggregated: True` if the SIEM tells you the result is an aggregation (otherwise it is guessed from the query text).
- Keep each row's timestamp field (`@timestamp`, `_time`, `TimeGenerated`, ...) so the base class can drop rows after `as_of`.
- Read credentials from environment variables. Never put them in files under this repo.

No Python needed if you already have a query command: `--adapter 'cmd:./query_siem.sh'` runs it for each search, with `{"expr", "start", "end", "limit"}` on stdin (also `SIEM_QUERY`, `SIEM_START`, `SIEM_END`, `SIEM_LIMIT`) and JSON rows on stdout. Treat the query as data: quote `"$SIEM_QUERY"`, never `eval` it. Exit non-zero on failure and print `[]` for no rows.

Probe it, with a query that returns raw records (not an aggregate) so the timestamps are checked too:

```bash
python3 -m harness probe --adapter adapters.my_siem:MySIEM --adapter-opt base_url=https://... --contract config/adapter_contract.md --sample-query '<a read-only query>'
```

Fix every `PROBLEM` line before you replay. `--write-contract <path>` drafts a contract from what the probe found; check every candidate field in it.

## Step 4: Run a shadow replay

```bash
python3 -m harness replay --alerts data/alerts.jsonl --truth data/truth.jsonl \
  --adapter adapters.my_siem:MySIEM \
  --model claude --split dev --limit 5 --out runs/dev-smoke
```

- `--adapter`: `adapters.my_siem:MySIEM` (live) or `jsonl:data/events.jsonl` (offline). `--adapter-opt key=value` passes options.
- `--contract` defaults to `config/adapter_contract.md`; the investigator, the auditor and any verifier read it.
- `--model`: a profile in `config/models.json` (or `config/models.local.json`, which wins if present) or `provider:model`:
  - OpenAI-compatible / vLLM / Qwen: `--model openai:<served-id> --base-url http://host:8000` (key in `$OPENAI_API_KEY`, or profile `api_key_env`). Add `"reply_tool": true` to the profile if the server runs a tool-call parser that eats JSON replies.
  - Anthropic API: `--model claude` (uses the `anthropic` SDK if installed and its normal credentials, else HTTP with `$ANTHROPIC_API_KEY`).
  - Bedrock: copy the `bedrock-claude` profile into `config/models.local.json`, set `model` to an ID or inference profile your account lists, and set `region` (and `profile` for a named AWS profile).
  - `mock`: offline, deterministic, not a model.
- `--verify autonomous` (default) trusts the investigator's close. The only checks are schema-free execution safety: read-only adapter, `end <= as_of`, turn and token caps, and integrity (a close needs at least one successful query, `--min-successful-queries`, default 1). Pair it with the delayed audit (step 4b).
- Opt-in alternatives: `--verify policy` (or just `--policy <file>`) adds org guardrails from `config/policy.local.yaml`. `--verify skeptic` sends every proposed close to an inline verifier agent with the alert, the contract, every query and the exact rows returned. It confirms, escalates, or asks one question (`--max-followups 1`) that goes back to the investigator, and `--skeptic-model <profile>` picks it. A verifier error or unparseable reply escalates and is counted as `verifier_error`. An inline verifier sees the same rows at the same moment as the investigator, so it shares its blind spots. Prefer the delayed audit unless the organization requires a second opinion before every close.
- `--max-turns 24` (default) is an anti-loop ceiling, not a query ration. `--workers` sets concurrency; respect SIEM API rate limits.
- Look at the five traces (`python3 -m harness show runs/dev-smoke <alert_id>`). If queries fail on syntax, fix the contract's dialect section, not the prompt. Then run the full dev split.

## Step 4b: Delayed deep re-audit of the closes

```bash
python3 -m harness audit runs/<run> --model <auditor> --sample-rate 0.20 --delay 6h --max-turns 32 --seed 7
python3 -m harness score runs/<run> --audit runs/<run>/audit
```

- **Auditor model:** use a different, stronger model family than the investigator (`--model claude` or `--model bedrock-claude` behind a local investigator). Running the same model with a deeper budget and a later clock still helps, but it keeps the investigator's blind spots.
- **Sample:** `--sample-rate` (default 0.20 = 20% random sample) of the run's closed alerts, chosen by a stable hash of `seed:alert_id`. The same seed gives the same sample, and a larger rate contains the smaller one. `1.0` audits every close, for benchmarks. Remember this is a **retroactive QA audit** (measuring close accuracy and surfacing drift/blind spots), not a real-time defense layer.
- **Clock:** `audit_as_of = alert time + --delay` (default 6h). The delay must land after the triage `as_of`. The clamp moves to `audit_as_of`. The auditor can see what the alert's principal, asset, session, origin and target did after the close: delayed consents, persistence, lateral movement, exfiltration.
- **Response records:** in production the auditor may see real incident-response actions, and that is fine. In a historical or synthetic benchmark those records hand it the answer. Pass every response action value the data uses, after checking the real values with `schema` (e.g. `--exclude-actions incident_closed,host_contained,session_revoked,password_reset,share_revoked,access_key_deactivated,domain_blocked`). Excluded events are hidden only after each alert's initial close clock, and before the query runs, so aggregates cannot count them. `excluded_rows_retrieved` must be 0. A name that does not exist in the data excludes nothing, silently.
- **Output:** `<run>/audit/audit_cases.jsonl`, `audit_meta.json`, `audit_summary.json`. `replay ... --audit-rate 0.20 --audit-model <auditor>` runs both in one command.
- **Production:** schedule `audit` a few hours after each triage batch. `estimated_close_error_rate` (reopens / audited, Wilson CI) needs no truth file, so it is the number to track. A person handles each reopened alert, and their decision is the truth label for the next measurement.

## Step 5: Evaluate the KPIs and iterate safely

```bash
python3 -m harness score runs/<run>
python3 -m harness show runs/<run> <alert_id>
python3 -m harness check-policy runs/<run> --policy config/policy.local.yaml
python3 -m harness compare runs/<a> runs/<b>
```

`score`, `compare` and `check-policy` take `--format text|json|markdown|csv` (CSV is long format: scope, group, metric, value). Rates carry 95% Wilson intervals; `check-policy` prints an investigator-alone row so verifier lift is visible; `--max-leakage 0` fails the command if any retrieved row is stamped after its `as_of`. Synthetic and soclab-derived benchmark corpora: `python3 benchmarks/generate_multimodule.py` and `python3 benchmarks/import_soclab.py` (results in `benchmarks/BENCHMARK_REPORT.md`).

Read in this order:

1. **Missed** (`missed_ids`): malicious alerts that were auto-closed. Open each with `show`. Was the evidence retrievable before `as_of`? Did a query fail or truncate? Did the agent misread a field the contract named poorly?
2. **Audit saves and false alarms** (`reopen_saves`, `reopen_false_alarms`, `by_cause`, `post_audit_missed`): which closes the delayed audit reopened and why. Read `audit_cases.jsonl` for the auditor's `post_close_findings` and `reason`. `post_close_activity` saves are attacks that were invisible at triage time. `initial_error` saves are investigator mistakes to fix through the contract. Upheld attacks are where a stronger auditor model pays off. With `--verify skeptic` or `policy`, read `verifier_by_layer` the same way.
3. **Needless escalations**: benign alerts sent to a person. Usually a missing logging convention or source in the contract ("help-desk resets are logged under the technician").
4. **Hygiene**: runaways (replies cut off by `max_tokens`), backend errors, protocol errors, tool error rate. A tool error rate above about 5% means the dialect section of the contract is wrong.

Where to change things:

| Symptom | Change |
|---|---|
| Wrong field names, failing syntax, agent rediscovering schema | `config/adapter_contract.md` |
| Agent does not know how a module logs something | one line in the contract's logging conventions |
| The auditor misjudges a kind of evidence | first the contract (what the field means), then a stronger audit `--model`; only then a new audit prompt via `audit --prompt` |
| The inline verifier (opt-in) misjudges evidence | first the contract, then a stronger `--skeptic-model`; only then `--skeptic-prompt` |
| The organization needs a fixed rule (never auto-close critical) | `config/policy.local.yaml`, then `check-policy` on recorded runs (free: no model calls) |
| A model-level failure neither can fix | only then the prompt, in a new file, with `--prompt` |

Every change: re-run dev, `compare` against the previous run, keep it only if `fitness` (20 x missed + needless) improves without new misses. Re-run holdout only when you stop iterating. Use thresholds to make regressions fail loudly:

```bash
python3 -m harness score runs/<run> --max-miss-rate 0.05 --min-auto-close 0.3 --max-tool-err-rate 0.05
```

## What to report back

- The KPI table from `score` for the holdout run, plus the dev run it came from, with the model and the number of alerts per module.
- Per-module breakdown, `missed_ids` and, for each miss, one sentence on why (from `show`).
- The delayed audit summary: `closed_total`, `audited_count`, `reopen_saves`, `reopen_false_alarms`, `reopen_precision`, `by_cause`, `post_audit_missed`, `estimated_close_error_rate` with its CI, and the audit's latency and tokens. Name the auditor model and whether it is a different family from the investigator.
- Contract, policy and model changes you made, and which KPI each moved.
- Leakage caveats you could not remove (stateful records, retention gaps).
- Do not paste raw log rows or user identities into anything that leaves the environment.
