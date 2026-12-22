# analyst-harness: architecture

Describes the working tree of 2026-12-22, including changes not yet committed.

## What it is

analyst-harness replays **already-resolved** SIEM alerts to an LLM analyst, lets it investigate with read-only queries, and scores its decisions against what really happened. It measures how far a model can be trusted to close alerts. It does not ingest a live alert queue or take response actions.

Four roles appear throughout:

| Role | Job | Sees the truth file |
|---|---|---|
| Investigator | queries the SIEM and proposes a verdict | no |
| Verifier | decides whether a proposed close stands | no |
| Auditor | re-investigates a sample of closes on a later clock | no |
| Scorer | compares outcomes with how alerts were resolved | yes |

## 1. The harness

```mermaid
flowchart TD
    IN["<b>You supply</b><br/>alerts.jsonl, adapter contract, model profile"] --> INV
    P["prompts"] --> INV["Investigator loop"]
    INV <-->|query / rows| AD["SIEM adapter<br/>read-only, clamped"]
    AD <--> S[("<b>You supply</b><br/>SIEM or events.jsonl")]
    INV -->|proposed close| V["Verifier"]
    V --> R[["run directory"]]
    INV -->|escalation| R
    R --> AU["Auditor loop"]
    AU <-->|query / rows| AD
    AU --> AR[["audit directory"]]
    R --> SC["Scorer"]
    AR --> SC
    T["<b>You supply</b><br/>truth.jsonl"] --> SC
    SC --> K["KPIs"]
```

Boxes marked "You supply" come from your environment. The rest ships with the harness.

The model's prompt is assembled from three layers, so only the middle one changes between environments:

| Layer | File | Changes per SIEM |
|---|---|---|
| Analyst judgement | `prompts/universal-analyst.md` | no |
| Schema facts | `config/adapter_contract.md` | yes |
| Reply protocol (one JSON object per turn) | `PROTOCOL` in `harness/runner.py` | no |

## 2. Event life cycle

One alert, from export to KPI.

```mermaid
flowchart TD
    A[Alert in alerts.jsonl] --> L["load_alerts: require alert_id, time, module, rule_id<br/>strip fields that reveal the answer"]
    L --> SP["select_split: all, dev or holdout"]
    SP --> CK["as_of_for: freeze clock at alert time + 90m"]
    CK --> INV["investigate: model turns, 24 by default"]
    INV -->|action = query| Q["adapter query"]
    Q -->|rows or error| INV
    INV -->|no verdict, backend error,<br/>harness crash| ESC
    INV -->|suspicious or unknown| ESC[escalated]
    INV -->|false_positive| I{"integrity:<br/>1+ query succeeded?"}
    I -->|no| ESC
    I -->|yes| PO{"policy, if loaded:<br/>passes?"}
    PO -->|no| ESC
    PO -->|yes| SK{"skeptic, if<br/>--verify skeptic"}
    SK -->|off| CL[closed]
    SK -->|confirm_close| CL
    SK -->|escalate, error,<br/>unreadable| ESC
    SK -->|request_followup| F["question goes back<br/>3+ replies remain"]
    F --> INV
    ESC --> W[cases.jsonl]
    CL --> W
    W --> SC["score against truth.jsonl"]
    CL -.->|20% sample| AU[delayed audit]
```

A second `false_positive` after a follow-up goes through integrity, policy and skeptic again. By default there is one follow-up per alert.

### The four outcomes

| | Closed by the harness | Escalated to a person |
|---|---|---|
| **Truly malicious** | missed | caught |
| **Truly benign** | auto-closed | needless |

`fitness = 20 x missed + needless`, lower is better. A vetoed close is recorded with `final_verdict = unknown`.

### Turn by turn

```mermaid
sequenceDiagram
    participant R as runner
    participant M as model
    participant A as adapter
    participant V as verifier
    R->>M: system (prompt + contract + protocol) and alert
    loop until a verdict or the turn limit
        M->>R: {"action":"query", ...}
        R->>A: guarded_query(expr, start, end, as_of)
        A-->>R: rows
        R->>M: tool_result and replies left
    end
    M->>R: {"action":"verdict","verdict":"false_positive"}
    R->>V: judge(alert, case, proposal)
    V-->>R: close, escalate, or follow-up question
```

A reply cut off by the token cap is retried once with a request to be shorter. A reply that is not one valid JSON object counts as a protocol error and the model is asked again.

### One query

```mermaid
flowchart TD
    Q[model query] --> RS["resolve times<br/>-24h, +30m, now, ISO"]
    RS --> G{guarded_query}
    G -->|empty, write-like,<br/>starts at or after as_of| E[ERROR text to model]
    G --> CL["clamp end to as_of"]
    CL --> AQ["adapter.query"]
    AQ --> N["normalize, drop rows stamped<br/>after as_of, cap at 50 rows"]
    N --> RE["render: 8000 chars,<br/>mark TRUNCATED"]
    RE --> UF["unframe: escape fake<br/>tags inside log data"]
    UF --> OUT[tool_result to model]
```

`unframe` stops log content from closing the `<tool_result>` block and posing as harness text.

The time limit is applied three times: the query window is clamped, returned rows stamped later are dropped, and the scorer re-checks every stored row (`leakage`). A row with no readable timestamp cannot be checked by the last two, so a live adapter must pass the window to the SIEM's own time filter.

### Delayed audit

```mermaid
flowchart TD
    R[closed cases of a run] --> H["rank by sha256(seed:alert_id)<br/>take ceil(20% of closes)"]
    H --> C["audit clock = alert time + 6h"]
    C --> P["auditor sees: alert, earlier reason,<br/>earlier queries and row counts, no rows"]
    P --> L["own query loop, 32 turns"]
    L -->|uphold_close| U[upheld]
    L -->|reopen_escalate| RO[reopened]
    L -->|no verdict or error| AF["reopened, cause audit_failed"]
```

The audit is quality measurement after the fact, not a live defence. A reopen at +6h is a late catch.

## 3. Codebase map

```mermaid
flowchart TD
    main["__main__<br/>CLI"] --> runner
    main --> audit
    main --> scorer
    main --> verify
    main --> skeptic
    main --> policy
    main --> integrity
    main --> models
    main --> adapter
    main --> clock
    audit --> runner
    audit --> clock
    audit --> frame
    audit --> models
    audit --> adapter
    runner --> verify
    runner --> frame
    runner --> models
    runner --> clock
    verify --> integrity
    verify --> policy
    verify --> models
    skeptic --> frame
    skeptic --> models
    adapter --> query
    adapter --> clock
    scorer --> clock
    policy --> miniyaml
    models --> miniyaml
```

```text
analyst-harness/
├── harness/          core package, standard library only
├── prompts/          investigator, skeptic and auditor instructions
├── templates/        blank adapter contract
├── config/           model profiles, optional policy
├── adapters/         starting points for LogScale, Splunk, Sentinel, Elastic
├── examples/         6-alert sample and a filled contract
├── benchmarks/       corpus generator, importers, report
├── tests/            unittest suite
└── AGENTS.md         runbook for an agent setting it up
```

## 4. Function reference

### Entry point: `__main__.py`

Run as `python3 -m harness <command>`.

| Command | Function | Purpose |
|---|---|---|
| `replay` | `cmd_replay` | investigate every alert, record traces, score, optionally audit |
| `audit` | `cmd_audit` | re-investigate a sample of a run's closes |
| `score` | `cmd_score`, `score_audit_dir` | KPIs for a run or an audit |
| `compare` | `cmd_compare` | several runs side by side |
| `show` | `cmd_show` | one alert's full trace |
| `check-policy` | `cmd_check_policy` | apply a policy to a recorded run with no model calls |
| `validate` | `cmd_validate` | check an export for leaked answers and coverage |
| `schema` | `cmd_schema` | list what an adapter can discover about its data |

| Helper | Purpose |
|---|---|
| `build_parser`, `main` | define the CLI, dispatch, map errors to exit code 2 |
| `build_verifier` | assemble integrity, policy and skeptic from the flags |
| `run_audit`, `emit_audit`, `audit_progress` | run, print and report audit progress |
| `emit_score`, `truth_for`, `verify_label` | write `summary.json`, find the truth file, name a run's verify mode |
| `add_thresholds`, `threshold_args`, `output_format` | shared CLI flags |
| `options_from`, `split_list`, `slug`, `first_existing` | parse options and pick default paths (`*.local.*` wins) |
| `UsageError` | bad command line or missing input |

### Investigation: `runner.py`

| Function | Purpose |
|---|---|
| `replay` | run all alerts in a thread pool, write `cases.jsonl` and `run_meta.json` |
| `investigate` | the turn loop for one alert |
| `safe_investigate` | turn any crash into an escalated case |
| `propose` | record a verdict and send closes to the verifier |
| `finalize` | derive `final_verdict` and `outcome`, total time and tokens |
| `run_query` | resolve times, call the adapter, format the result or error |
| `new_case` | empty case record |
| `build_system`, `first_message` | build the system prompt and the alert message |
| `load_alerts`, `read_jsonl` | read and validate input |
| `strip_leaks`, `strip_nested`, `leaky` | remove disposition, status and note fields |
| `select_split`, `in_holdout` | stable hashed dev and holdout split |
| `as_of_for` | investigation clock for an alert |
| `norm_verdict` | map synonyms such as `benign` or `malicious` to the three verdicts |
| `sha256_file`, `sha256_text`, `git_commit` | provenance recorded with each run |

### SIEM access: `adapter.py`

| Function or class | Purpose |
|---|---|
| `SIEMAdapter` | base class; subclass and implement `query(expr, start, end, limit)` |
| `SIEMAdapter.guarded_query` | the only path the model's queries take: read-only check, clamp, cap |
| `SIEMAdapter.check_read_only`, `row_time` | refuse write-like queries, read a row's timestamp |
| `SIEMAdapter.discover_schema` | optional schema listing |
| `JsonlReplayAdapter` | offline SIEM over `events.jsonl` |
| `MockSIEMAdapter` | canned rows for tests |
| `Exclusion` | hide chosen event types from the auditor after the close |
| `load_adapter` | turn `mock`, `jsonl:<path>` or `module:Class` into an adapter |
| `normalize` | accept a list or dict result and detect aggregates |
| `AdapterError` | refused or failed query |

### Offline query language: `query.py`

| Function or class | Purpose |
|---|---|
| `execute` | run a whole expression: filters, then pipe stages |
| `run_stage` | `groupBy`, `count`, `select`, `head`, `tail`, `sort` |
| `compile_filter`, `value_matcher` | `field=value`, comparisons, wildcards, regex, `in()` |
| `reject_unsupported` | explain why `OR` and parentheses fail |
| `split_outside`, `unquote`, `field_list` | parsing |
| `flatten`, `IndexedRow`, `haystack` | dotted keys and fast free-text search |
| `values_of`, `as_text`, `as_number` | type coercion |
| `QueryError` | unreadable query |

### Close verification

| File | Function or class | Purpose |
|---|---|---|
| `verify.py` | `Verifier.judge` | run integrity, policy, skeptic in order |
| `verify.py` | `Verifier.veto`, `Verifier.describe` | record an escalation, record the setup |
| `verify.py` | `fresh_state` | empty verification record |
| `integrity.py` | `check`, `succeeded`, `why_refused` | a close needs a successful query |
| `integrity.py` | `integrity_config`, `IntegrityConfigError` | validate the minimum |
| `policy.py` | `evaluate` | confidence floor, severity, rule, module and outside-address guardrails |
| `policy.py` | `load_policy`, `normalize`, `ignored_keys`, `policy_hash` | read, validate and fingerprint the policy |
| `policy.py` | `external_addresses`, `under`, `leaf_values`, `confidence_of` | helpers |
| `policy.py` | `PolicyConfigError` | invalid policy file |
| `skeptic.py` | `Skeptic.judge` | ask a second model; any failure escalates |
| `skeptic.py` | `build_system`, `message`, `evidence`, `describe`, `as_result` | show the verifier the same rows the investigator got |
| `skeptic.py` | `parse_decision`, `decision_objects`, `norm_decision` | read one unambiguous decision |

### Delayed audit: `audit.py`

| Function or class | Purpose |
|---|---|
| `audit_run` | select, audit in parallel, write `audit_cases.jsonl` and `audit_meta.json` |
| `reaudit`, `safe_reaudit` | one audit loop; a crash reopens the alert |
| `select`, `sample_key`, `sample_size` | reproducible sample of closed cases |
| `audit_clock` | later clock, must be after the first one |
| `build_system`, `first_message`, `prior_record` | what the auditor is told |
| `read_verdict`, `norm_choice` | parse decision, cause and reasoning judgement |
| `settle` | finish the record; no verdict means reopen |
| `new_audit` | empty audit record |
| `view_for`, `ExcludingView` | adapter wrapper that applies an `Exclusion` |
| `reached_post_close`, `excluded_rows_retrieved` | check what the auditor actually looked at |
| `load_audit`, `is_audit_dir`, `write_jsonl`, `unframe` | file and text helpers |
| `AuditError` | invalid audit settings |

### Models: `models.py`

| Function or class | Purpose |
|---|---|
| `ModelClient.complete` | one call shape for every provider, with timing |
| `OpenAIClient` | any OpenAI-compatible server (vLLM, llama.cpp, LiteLLM) |
| `AnthropicClient` | Claude, through the SDK or plain HTTP |
| `BedrockClient` | AWS Bedrock Converse |
| `MockClient`, `mock_decision`, `mock_audit`, `tagged_json`, `result_rows`, `row_moment` | scripted fake model for tests, no judgement |
| `resolve_spec`, `skeptic_spec`, `audit_spec`, `load_models_file`, `make_client` | turn `--model` into a client |
| `parse_reply`, `reply_objects`, `reply_from_tool_args` | extract one JSON reply; conflicting verdicts are rejected |
| `post_json`, `read_secret`, `public_spec` | HTTP with retry, load keys, keep keys out of run files |
| `estimate_tokens` | token estimate for the mock |
| `BackendError`, `Runaway` | call failure, reply cut off by the token cap |

### Scoring: `scorer.py`

| Function | Purpose |
|---|---|
| `score` | every KPI for a run, with breakdowns |
| `audit_score` | audit KPIs; with truth, saves and false alarms |
| `tally`, `kind_of` | missed, caught, auto-closed, needless |
| `verification_stats`, `by_layer`, `layer_of`, `skeptic_rounds` | what verification changed |
| `first_proposal`, `raw_closed`, `unverified` | what the investigator alone would have done |
| `operations` | latency, tokens, errors, hours saved |
| `injection`, `is_injection`, `leakage`, `row_time` | prompt-injection and future-data checks |
| `with_audit` | rescore with reopened closes escalated |
| `thresholds` | fail a run on a regression |
| `load_run`, `load_truth`, `label_of`, `group_value` | input |
| `ratio`, `wilson`, `percentile`, `f1` | statistics |
| `render`, `report`, `markdown_report`, `audit_report`, `to_csv`, `metric_rows` | output formats |
| `table`, `markdown_table`, `kpi_table`, `detail_table`, `breakdown_table`, `layer_table`, `group_rows`, `lift_line`, `skeptic_line`, `pct`, `pct_ci`, `num` | formatting |

### Shared utilities

| File | Function or class | Purpose |
|---|---|---|
| `clock.py` | `parse_time`, `parse_duration`, `resolve`, `iso`, `TimeSpecError` | all time handling, UTC |
| `frame.py` | `render`, `unframe` | safe, size-limited result text |
| `miniyaml.py` | `load_file`, `loads`, `parse_block`, `parse_map`, `parse_list`, `scalar`, `split_inline`, `strip_comment`, `YamlError` | small YAML subset so there are no dependencies |

### Around the core

| File | Purpose |
|---|---|
| `adapters/template_siem.py` | `LogScaleAdapter`, `SplunkAdapter`, `SentinelAdapter`, `ElasticAdapter` on `HttpSIEMAdapter`; untested against live systems |
| `benchmarks/generate_multimodule.py` | deterministic synthetic corpora across several modules |
| `benchmarks/import_soclab.py` | convert suites from the sibling `soclab` project |
| `benchmarks/public/import_ait.py` | convert the public AIT Linux datasets (needs PyYAML) |
| `benchmarks/public/remote_zip.py`, `pull_ait.sh` | download selected files from large archives |

## 5. Run it

With the bundled sample and no model:

```bash
python3 -m harness replay \
  --alerts examples/sample_historical/alerts.jsonl --truth examples/sample_historical/truth.jsonl \
  --adapter jsonl:examples/sample_historical/events.jsonl \
  --contract examples/sample_historical/contract.md \
  --model mock --out runs/sample --audit-rate 1.0
```

Expected: all 6 alerts close, the 3 attacks are missed, and the mock audit reopens those 3. This proves the wiring only.

## 6. Between here and "just works"

The sample runs out of the box. A new environment does not yet:

| Step still done by hand | Today |
|---|---|
| Write the adapter contract | fill in `templates/adapter-contract.template.md`; `replay` stops without it |
| Connect a live SIEM | adapt an untested class in `adapters/template_siem.py` |
| Export alerts and truth | no exporter for any SIEM |
| Choose a model | edit a profile in `config/models.json` and set its credentials |
| Run continuously | no live alert intake or scheduler; replay and audit are batch commands |

A failed model call escalates the alert, so a run where every call fails reports 0 missed. Check `backend_errors` before reading any result.
