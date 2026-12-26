# analyst-in-a-box: how it works

**It tests whether an AI can be trusted to close security alerts.** You give it alerts your team has already resolved. The AI investigates each one again without seeing the answer, and you get a score: how many real attacks it would have closed, and how many harmless alerts it would have passed to a person.

It does not watch live alerts, and it does not change anything in your systems.

**How to read the diagrams**

| Shape | Meaning |
|---|---|
| Slanted box | input |
| Rectangle | step done by software |
| Hexagon | step done by AI |
| Dashed frame | the AI chooses what to do next |

**What you provide**

| Name in the diagrams | What it is |
|---|---|
| Old, resolved alerts | alerts your team already worked (`alerts.jsonl`) |
| Answer key | how each one really turned out (`truth.jsonl`); only the scoring step reads it |
| Your SIEM logs | the logs the AI searches, live or exported |
| Data guide | a page describing your log fields and how to search them (`config/adapter_contract.md`) |
| Your rules | optional limits on what the AI may close |
| Choice of AI | which model to use |

The AI's instructions, including the audit instructions, come with the tool.

A new SIEM needs a new data guide and a SIEM connector. The AI's instructions stay the same.

## 1. How one alert flows

![How one alert flows from start to score](diagrams/flow.svg)

- **The AI does the investigating.** It decides what to search, reads what comes back and searches again until it can decide, up to 24 turns by default.
- **Software runs each search.** Searches are read-only and cannot see anything logged after the cut-off.
- **Any SIEM.** The data guide tells the AI what your logs look like and how to search them.
- **Closing has to be earned.** Only "harmless" can close an alert, and only if every check that is turned on passes. Anything unclear or broken goes to a person. The optional second reviewer can send one question back to the AI analyst before it agrees.

| | AI closed it | AI passed it to a person |
|---|---|---|
| **It was an attack** | missed attack | caught |
| **It was harmless** | work saved | work wasted |

Score = 20 x missed attacks + wasted work. Lower is better.

## 2. One log search

![What happens to one log search](diagrams/query.svg)

The AI is meant to see only what was knowable at the time, so anything logged after the cut-off is hidden. Attackers can write text into logs, so that text is disarmed before the AI reads it. A live SIEM connector must also apply the time limit inside the SIEM.

## 3. The optional second look

![A second look at closed alerts](diagrams/audit.svg)

Optional. Some closed alerts are investigated again with later logs, to catch bad closes. It measures quality after the fact and does not stop attacks in real time.

## 4. Try it

The included sample has 6 alerts, 3 of them attacks, and a stand-in for the AI, so you need no model:

```bash
python3 -m harness replay \
  --alerts examples/sample_historical/alerts.jsonl --truth examples/sample_historical/truth.jsonl \
  --adapter jsonl:examples/sample_historical/events.jsonl \
  --contract examples/sample_historical/contract.md \
  --model mock --out runs/sample --audit-rate 1.0
```

It closes all 6, so it misses the 3 attacks, and the second look reopens those 3. This only shows that the parts are connected; it says nothing about how good a real AI is.

## 5. What is not automatic yet

| You still have to | Today |
|---|---|
| Write the data guide | fill in `templates/adapter-contract.template.md` |
| Connect a live SIEM | adapt a starter connector that has never run against a real SIEM |
| Export alerts and the answer key | nothing exports them for you |
| Choose an AI | edit `config/models.json` and add its credentials |
| Run it continuously | you start each run by hand |

If the AI cannot be reached, every alert goes to a person, so the score shows 0 missed attacks. Check the error count (`backend-err`) before trusting a result.

## 6. Codebase map

![Where each job lives in the code](diagrams/codebase.svg)

```text
analyst-in-a-box/
├── harness/          core package, standard library only
├── prompts/          investigator, planner, judge, reviewer and auditor instructions
├── templates/        blank adapter contract
├── config/           model profiles, optional policy
├── adapters/         starting points for LogScale, Splunk, Sentinel, Elastic
├── examples/         6-alert sample and a filled contract
├── benchmarks/       corpus generator, importers, report
├── tests/            unittest suite
├── docs/             this file and the diagram generator
└── AGENTS.md         runbook for an agent setting it up
```

## For developers

The rest of this page is for people changing the code. The diagrams are generated: edit `docs/diagrams/build.py`, then run `python3 docs/diagrams/build.py`. Describes the working tree of 2026-12-22, including uncommitted work.

| Module | Imports |
|---|---|
| `__main__` | `adapter`, `audit`, `clock`, `integrity`, `models`, `policy`, `runner`, `scorer`, `skeptic`, `staged`, `verify` |
| `adapter` | `clock`, `query` |
| `audit` | `adapter`, `clock`, `frame`, `models`, `runner` |
| `dossier` | `frame`, `runner` |
| `models` | `miniyaml` |
| `policy` | `miniyaml` |
| `runner` | `clock`, `frame`, `models`, `verify` |
| `scorer` | `clock` |
| `skeptic` | `frame`, `models` |
| `staged` | `clock`, `dossier`, `models`, `runner`, `verify` |
| `verify` | `integrity`, `models`, `policy` |

`clock`, `frame`, `integrity`, `miniyaml`, `query` import no other harness module.

### Where the code differs from this design

The design above is one AI that chooses every search. That is what the default mode (`react`) does today. The code also has these, which run searches that were written in advance:

| In the code | What it does | Where |
|---|---|---|
| Fixed-step mode (`--engine staged`) | runs a set list of searches, then asks a planner and a judge | `harness/staged.py`, `prompts/evidence-planner.md`, `prompts/dossier-judge.md` |

These files have never been committed, so deleting any of them is permanent.

### Where each diagram step lives

| Step in the diagrams | File |
|---|---|
| Prepare the alert, AI analyst | `harness/runner.py` |
| SIEM connector | `harness/adapter.py` |
| Did it search? | `harness/integrity.py` |
| Your rules | `harness/policy.py` |
| Second AI reviewer | `harness/skeptic.py` |
| Order of the safety checks | `harness/verify.py` |
| Second look | `harness/audit.py` |
| Score card | `harness/scorer.py` |

### Function reference

#### Entry point: `__main__.py`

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
| `run_staged` | build the planner and judge clients for `--engine staged` |
| `run_audit`, `emit_audit`, `audit_progress` | run, print and report audit progress |
| `emit_score`, `truth_for`, `verify_label` | write `summary.json`, find the truth file, name a run's verify mode |
| `add_thresholds`, `threshold_args`, `output_format` | shared CLI flags |
| `options_from`, `split_list`, `slug`, `first_existing` | parse options and pick default paths (`*.local.*` wins) |
| `UsageError` | bad command line or missing input |

#### Investigation: `runner.py`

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

#### Fixed-step mode: `staged.py`

| Function or class | Purpose |
|---|---|
| `replay_staged` | run all alerts, write `cases.jsonl` and `run_meta.json` |
| `investigate_staged`, `safe_investigate_staged` | one alert; a crash becomes an escalated case |
| `StagedRun.run` | prefetch, plan, execute, judge, decide, dispatch |
| `StagedRun.call` | one model reply, with one retry |
| `StagedRun.plan`, `StagedRun.execute` | ask for queries, run them |
| `StagedRun.judge_once`, `StagedRun.adjudicate`, `StagedRun.gather` | judge rounds and the follow-up evidence between them |
| `StagedRun.decide`, `StagedRun.fail`, `StagedRun.finish` | verify the verdict, escalate on failure, close out the case |
| `planner_system_text`, `judge_system_text`, `alert_block`, `planner_message`, `judge_message` | build what each model reads |
| `clean_queries`, `text_list`, `strip_comments`, `read_text` | sanitise model output and files |

#### Evidence dossier: `dossier.py`

| Function or class | Purpose |
|---|---|
| `EvidenceToolbox` | per-alert query record; runs each query once and renders the results |
| `render_dossier`, `allocate`, `cut_lines`, `query_head`, `query_lines`, `as_result` | fit results into the size limit |
| `ActionDispatcher` | record a verdict as an outcome; nothing is actually done |
| `norm_four_way`, `frame_text`, `json_block`, `one_line`, `strip_comments` | normalise verdicts, escape and tidy text |
| `query_key` | identify a repeated query |

#### SIEM access: `adapter.py`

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

#### Offline query language: `query.py`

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

#### Close verification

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

#### Delayed audit: `audit.py`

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

#### Models: `models.py`

| Function or class | Purpose |
|---|---|
| `ModelClient.complete` | one call shape for every provider, with timing |
| `OpenAIClient` | the OpenAI API by default, or any compatible server (vLLM, llama.cpp, LiteLLM) |
| `AnthropicClient` | Claude, through the SDK or plain HTTP |
| `BedrockClient` | AWS Bedrock Converse |
| `MockClient`, `mock_decision`, `mock_audit`, `mock_stage`, `tagged_json`, `result_rows`, `row_moment` | scripted fake model for tests, no judgement |
| `resolve_spec`, `skeptic_spec`, `audit_spec`, `stage_spec`, `load_models_file`, `make_client` | turn `--model` into a client |
| `parse_reply`, `reply_objects`, `reply_keys`, `reply_from_tool_args` | extract one JSON reply; conflicting verdicts are rejected |
| `post_json`, `read_secret`, `public_spec` | HTTP with retry, load keys, keep keys out of run files |
| `estimate_tokens` | token estimate for the mock |
| `BackendError`, `Runaway` | call failure, reply cut off by the token cap |

#### Scoring: `scorer.py`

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

#### Shared utilities

| File | Function or class | Purpose |
|---|---|---|
| `clock.py` | `parse_time`, `parse_duration`, `resolve`, `iso`, `TimeSpecError` | all time handling, UTC |
| `frame.py` | `render`, `unframe` | safe, size-limited result text |
| `miniyaml.py` | `load_file`, `loads`, `parse_block`, `parse_map`, `parse_list`, `scalar`, `split_inline`, `strip_comment`, `YamlError` | small YAML subset so there are no dependencies |

#### Around the core

| File | Purpose |
|---|---|
| `adapters/template_siem.py` | `LogScaleAdapter`, `SplunkAdapter`, `SentinelAdapter`, `ElasticAdapter` on `HttpSIEMAdapter`; untested against live systems |
| `benchmarks/generate_multimodule.py` | deterministic synthetic corpora across several modules |
| `benchmarks/import_soclab.py` | convert suites from the sibling `soclab` project |
| `benchmarks/public/import_ait.py` | convert the public AIT Linux datasets (needs PyYAML) |
| `benchmarks/public/remote_zip.py`, `pull_ait.sh` | download selected files from large archives |
