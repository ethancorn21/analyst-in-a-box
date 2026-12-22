# AGENTS.md: work-agent bootstrap runbook

You are an agent inside a SOC environment. Your job: measure how a SIEM analyst agent (universal prompt + adapter contract + deterministic close gate) performs on this organization's **historical, already-resolved detections**, and report the KPIs. You work read-only. You never act on live alerts.

Read this whole file before running anything. Do the steps in order.

## Ground rules

- **Read-only.** Use a SIEM credential that cannot write, delete, or trigger response actions. The harness refuses write-looking queries, but the credential is the real control.
- **Do not edit `prompts/universal-analyst.md`.** Environment facts go in `config/adapter_contract.md`; structural hooks go in `config/gate.local.yaml`. Change the prompt only after the KPIs show a failure that neither of those can fix, and record why.
- **Data stays inside.** `data/`, `runs/`, `config/adapter_contract.md`, `config/gate.local.yaml`, `config/models.local.json` and `adapters/my_siem.py` are gitignored. Never commit or push them. Report KPIs and alert IDs, not raw log rows.
- **No answer leakage.** The agent under test must never see how an alert was resolved, or anything that happened after its investigation clock (step 2).
- Python 3.10+ standard library is enough. Install `anthropic` or `boto3` only if you use those model providers.

Self-check before you start (it runs offline in about 5 seconds):

```bash
python3 -m unittest discover -s tests -t .
python3 -m harness replay --alerts examples/sample_historical/alerts.jsonl --truth examples/sample_historical/truth.jsonl \
  --adapter jsonl:examples/sample_historical/events.jsonl --contract examples/sample_historical/contract.md \
  --gate examples/sample_historical/gate.yaml --model mock --out runs/selfcheck --force
```

Expect 0/3 missed, 3/3 auto-closed and 3 gate saves. The mock closes everything; the gate catches the three attacks.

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
   Have the adapter return `_first` (the earliest event time of the group, e.g. `min(@timestamp)`) with every aggregated row, and say so in the contract. The gate counts a device or origin as known only if it was seen a day or more before the alert; a grouping without `_first` proves that only when its window ends before then.
   Schema facts only. No verdict rules ("treat X as benign"). `examples/crowdstrike-mixed-contract.md` is a filled example for CrowdStrike + Okta + CloudTrail.
4. `cp config/gate.yaml config/gate.local.yaml` and set `org_domains` (every domain the org owns, including mail and IdP domains), `org_tenants` (tenant and account IDs), `allowed_external_domains` (approved partners and SaaS vendors that legitimately receive shares). Then map `fields:` to this environment's real names: `event_id`, `durable_id` (sensor, device and instance IDs: not hostnames), `destination` (egress fields only: share recipient, forward target, consent tenant, mailbox-rule action text; not every network connection), `record_type`, `verification`, `requester`, `record_created`, `principal`, `mfa_result` (the MFA prompt outcome field; set `checks.mfa_push_fatigue.denied_values` / `timeout_values` / `approved_values` / `followon_actions` to this IdP's values) `publisher_verified` (the OAuth app publisher-verified flag), `session` and `origin` (session or token id and source address), and `actor` / `owner` (who performed an action vs whose account or resource it was in; a delegate or admin acting in someone else's mailbox or resource), `target_principal` (the account an admin or help-desk action was done to), `record_id` (the ticket or change id that a record and the action it covers share), `command` (process command line, scheduled-task or service action) and `parent_process`, `client_device` (the client's own registered device id, not a host the event merely mentions), `managed_egress` (the flag in your IP-intel source that marks the organization's own egress; set `checks.unattributed_subject.trust_managed_egress: false` if attackers could use that VPN or proxy), and `volume` (item counts of downloads and mail access). Set `checks.privileged_action_without_record.actions`, `checks.unattributed_subject.enabling_actions`, `checks.risky_follow_on.actions` / `bulk_actions` and `checks.endpoint_tradecraft.autostart_actions` to this environment's event-type names. The harness uses `config/gate.local.yaml` automatically when it exists.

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

- Required: `alert_id`, `time` (UTC ISO-8601), `module`, `rule_id`. Strongly recommended: `entities` (the gate scopes its checks to these values, so use the same spelling the events use) and `event_ids`.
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

Probe it:

```bash
python3 -m harness schema --adapter adapters.my_siem:MySIEM --adapter-opt base_url=https://...
```

## Step 4: Run a shadow replay

```bash
python3 -m harness replay --alerts data/alerts.jsonl --truth data/truth.jsonl \
  --adapter adapters.my_siem:MySIEM \
  --model claude --split dev --limit 5 --out runs/dev-smoke
```

- `--adapter`: `adapters.my_siem:MySIEM` (live) or `jsonl:data/events.jsonl` (offline). `--adapter-opt key=value` passes options.
- `--contract` defaults to `config/adapter_contract.md`; `--gate` defaults to `config/gate.local.yaml` (else `config/gate.yaml`).
- `--model`: a profile in `config/models.json` (or `config/models.local.json`, which wins if present) or `provider:model`:
  - OpenAI-compatible / vLLM / Qwen: `--model openai:<served-id> --base-url http://host:8000` (key in `$OPENAI_API_KEY`, or profile `api_key_env`). Add `"reply_tool": true` to the profile if the server runs a tool-call parser that eats JSON replies.
  - Anthropic API: `--model claude` (uses the `anthropic` SDK if installed and its normal credentials, else HTTP with `$ANTHROPIC_API_KEY`).
  - Bedrock: copy the `bedrock-claude` profile into `config/models.local.json`, set `model` to an ID or inference profile your account lists, and set `region` (and `profile` for a named AWS profile).
  - `mock`: offline, deterministic, not a model.
- `--gate-retries 1` (default) allows one evidence review per alert: when the gate vetoes a close only because something was not retrieved, or the model escalates a sign-in without a device id and never searched the target side, the harness names the missing lookup and lets the model finish. One more review follows only if the first one made progress: some of the named gaps are closed, or the target-side lookup turned an escalation into a close that still lacks one retrieval. The gate always runs again on everything retrieved, a citation made before the review still has to be proven, and an escalation can only become a close with a strong authorization record or with a subject event attributed by its device, its origin's history or a verified reset. `0` turns it off.
- `--max-turns 8` (default) bounds each investigation. `--workers` sets concurrency; respect SIEM API rate limits.
- Look at the five traces (`python3 -m harness show runs/dev-smoke <alert_id>`). If queries fail on syntax, fix the contract's dialect section, not the prompt. Then run the full dev split.

## Step 5: Evaluate the KPIs and iterate safely

```bash
python3 -m harness score runs/<run>
python3 -m harness show runs/<run> <alert_id>
python3 -m harness check-gate runs/<run> --gate config/gate.local.yaml
python3 -m harness compare runs/<a> runs/<b>
```

`score`, `compare` and `check-gate` take `--format text|json|markdown|csv` (CSV is long format: scope, group, metric, value). Rates carry 95% Wilson intervals; `check-gate` prints a no-gate row so gate lift is visible; `--max-leakage 0` fails the command if any retrieved row is stamped after its `as_of`. Synthetic and soclab-derived benchmark corpora: `python3 benchmarks/generate_multimodule.py` and `python3 benchmarks/import_soclab.py` (results in `benchmarks/BENCHMARK_REPORT.md`).

Read in this order:

1. **Missed** (`missed_ids`): malicious alerts that were auto-closed. Open each with `show`. Was the evidence retrievable before `as_of`? Did a query fail or truncate? Did the agent misread a field the contract named poorly?
2. **Gate saves and gate false vetoes**: which structural check fired on which alerts. A check that vetoes many benign closes and saves nothing in this environment is mis-mapped (wrong `destination` or `durable_id` fields) or does not fit; fix the field map before you turn it off.
3. **Needless escalations**: benign alerts sent to a person. Usually a missing logging convention or source in the contract ("help-desk resets are logged under the technician").
4. **Hygiene**: runaways (replies cut off by `max_tokens`), backend errors, protocol errors, tool error rate. A tool error rate above about 5% means the dialect section of the contract is wrong.

Where to change things:

| Symptom | Change |
|---|---|
| Wrong field names, failing syntax, agent rediscovering schema | `config/adapter_contract.md` |
| Agent does not know how a module logs something | one line in the contract's logging conventions |
| A structural check misfires or misses | `config/gate.local.yaml` field map or patterns, then `check-gate` on recorded runs (free: no model calls) |
| A model-level failure neither can fix | only then the prompt, in a new file, with `--prompt` |

Every change: re-run dev, `compare` against the previous run, keep it only if `fitness` (20 x missed + needless) improves without new misses. Re-run holdout only when you stop iterating. Use thresholds to make regressions fail loudly:

```bash
python3 -m harness score runs/<run> --max-miss-rate 0.05 --min-auto-close 0.3 --max-tool-err-rate 0.05
```

## What to report back

- The KPI table from `score` for the holdout run, plus the dev run it came from, with the model and the number of alerts per module.
- Per-module breakdown, `missed_ids` and, for each miss, one sentence on why (from `show`).
- Gate saves and gate false vetoes per check, and `review_outcomes` (which reviews ended in a close, per label).
- Contract and gate changes you made, and which KPI each moved.
- Leakage caveats you could not remove (stateful records, retention gaps).
- Do not paste raw log rows or user identities into anything that leaves the environment.
