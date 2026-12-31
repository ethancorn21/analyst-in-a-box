# analyst-in-a-box: how it works

**It is a defensive SOC that any AI agent can run, and a test of whether that AI can be trusted to close security alerts.** Section 7 covers the SOC part: discovery, hunts, rule and log-pipeline engineering, purple-team checks, response drafts and self-healing. The sections before it cover the test and the close checks.

**The test.** You give it alerts your team has already resolved. The AI investigates each one again without seeing the answer, and you get a score: how many real attacks it would have closed, and how many harmless alerts it would have passed to a person.

The same AI and the same checks can also decide live alerts, one at a time (`triage`) or around the clock (`watch`, section 5). Either way the tool only reads your logs and prints a decision. It changes nothing in your systems, and there is no database, no screen and nothing to install beyond Python. It translates between any log tool and any AI. Other AI agents can use the same checks through a single instruction file (`SKILL.md`), an MCP server, an HTTP server or a one-shot command (section 6).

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
- **Closing has to be earned.** Only "harmless" can close an alert, and only if every check that is turned on passes. The strictest software setting is `--verify gated`: eight fixed checks on the rows that were found. Anything unclear or broken goes to a person. The optional second reviewer can send one question back to the AI analyst before it agrees.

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

## 5. The translation layer

```mermaid
flowchart LR
    AL["Your alerts, as JSON"] --> T["This tool: alert, data guide, instructions"]
    T --> AI["Any AI: openai, anthropic, bedrock, gemini or a command-line AI"]
    AI -->|search| G["Guarded search: read-only, time limit, row limit"]
    G <--> LOG[("Any log tool: cmd:, jsonl:, module:Class")]
    G -->|rows| AI
    AI -->|verdict| D["Decision JSON, one line per alert"]
    D --> YT["Your tools"]
```

| Command | What it does |
|---|---|
| `gate`, `mcp`, `serve` | let an outside agent use the checks (section 6) |
| `probe` | checks that a log tool answers, that writes are refused and that timestamps are readable; can draft the data guide |
| `triage` | decides live alerts, prints one Decision JSON per alert, keeps no state of its own |
| `watch` | runs `triage` in a loop: polls for new alerts, decides each once, audits a sample of the closes later; its state is plain files in `--state-dir` |
| `replay` | runs old, resolved alerts and scores the result |
| `audit` | investigates a sample of closed alerts again with later logs |
| `mutate` | turns resolved alerts into a larger test set of new attacks and harmless look-alikes, in the same log format |

**Any log tool: `cmd:`.** `--adapter 'cmd:./query.sh'` runs your own command for every search. It gets `{"expr", "start", "end", "limit"}` as JSON on stdin and the same values in `SIEM_QUERY`, `SIEM_START`, `SIEM_END` and `SIEM_LIMIT`. It prints rows as a JSON list, `{"rows": [...]}` or one JSON object per line.

- The search text is written by an AI that reads untrusted logs. Pass it on as data (`"$SIEM_QUERY"` in quotes, or stdin); never `eval` it or paste it into another command line.
- Exit non-zero when the search fails (with `curl`, pass `--fail`): an error page printed as a JSON object with exit 0 would be read as one row. Print `[]` when nothing matched. Empty output also counts as no rows, unless the command wrote to stderr: then it counts as a failure.
- Apply `SIEM_START` and `SIEM_END` in the log tool, and keep a timestamp on every row. The tool drops rows after the cut-off, but it cannot see inside a count.
- The limit is one more than the row cap, so that a cut-off result can be recognised.
- Options (`--adapter-opt key=value`): `dialect`, `max_rows`, `timeout` (seconds, default 120), `schema_cmd` (prints `{"fields": [...], "modules": {"<module>": ["<event type>"]}}`).

**Any AI.** `gemini:<model>` calls the Gemini API. `cli:<command>` runs a command-line AI that is already signed in on this machine; the `claude-cli` and `codex-cli` profiles start it in an empty folder. `claude-cli` runs with no tools. `codex-cli` runs in its read-only sandbox, which can still read files on this machine. A command-line AI cannot be held to `max_tokens`, and one that prints plain text reports no token counts (they show as 0).

**Live decisions.**

```bash
your-alert-source | python3 -m harness triage --alert - --adapter 'cmd:./query.sh' \
  --model gemini --judge-model claude-cli --trace-dir runs/live --audit-queue runs/live-queue.jsonl
```

| `action` | When |
|---|---|
| `auto_close` | the judge says harmless and every check that is turned on passes |
| `escalate_tp` | the judge says it is an attack |
| `escalate_human` | anything else: undecided, a check refused the close, a bad alert, or any error |

The exit code is 0 even when alerts fail, because each failure is a decision for a person; it is 2 for a wrong command line or setup. `--on-decision '<command>'` gets each decision on stdin; if that command fails, a warning goes to stderr and the decision stands. The clock is `now` unless `--window 90m` or similar is given.

For the later audit, run `audit runs/live` a few hours afterwards, or move the queue file to `<folder>/cases.jsonl` and run `audit <folder>` with `--adapter`, `--contract` and `--model`. Each queued alert has an `audit_due` time, 6 hours after its decision clock. The audit clock is alert time plus `--delay`, so raise `--delay` for alerts that were already hours old when they were triaged; the audit refuses a clock that is not later than the first one.

**Around the clock.** `watch --poll-cmd '<command>'` does all of this in one process and sets each audit clock to the triage clock plus `--audit-delay`. The scripts it needs and the files it keeps are in `AGENTS.md`, step 6.

## 6. The box: other AI agents as the analyst

In sections 1 to 5 the harness runs the AI. Here an outside agent (Claude, ChatGPT, Cursor, your own) does the investigating, and the harness keeps the evidence and rules on the close.

```mermaid
flowchart TD
    AG["Any AI agent"] -->|"reads one link"| SK["SKILL.md"]
    AG -->|MCP over stdio| M["mcp_server.py"]
    AG -->|"HTTP, OpenAPI 3.1"| W["http_server.py"]
    AG -->|"JSON on stdin"| GC["harness gate"]
    M --> B["box_session.py: open case, numbered evidence, final decision"]
    W --> B
    B -->|"query_siem, with --adapter"| AD["adapter.py: read-only, clamped"]
    B -->|"record_evidence: the agent's own rows"| DO["dossier.py: later rows dropped, text disarmed"]
    AD --> DO
    B --> V["verify.py"]
    V --> G["gates.py: 8 fixed checks"]
    GC --> G
    G --> D["auto_close, escalate_tp or escalate_human"]
```

| Way in | Who enforces the gates | What it can still get wrong |
|---|---|---|
| `SKILL.md` alone | the agent, by following instructions | anything a model can misread |
| `gate`, or `mcp` and `serve` with `record_evidence` | software, on the rows the agent hands over | an agent that leaves out or alters rows |
| `mcp` and `serve` with `query_siem` | software, on rows the box fetched | an agent that never runs the telling search |
| `auto_triage`, `triage`, `watch --verify gated` | software, with the harness running the whole case | an attack that leaves no mark the checks know |

A decision is final. Submitting again, or opening a decided alert, is refused, so an agent cannot retry until a close gets through. Agents can test a proposal first with `evaluate_gates`; a proposal they then change is still judged on the same rows.

## 7. The SOC missions

```mermaid
flowchart TD
    IN["Tool list, variable names, signals"] --> WO["world.py: platform catalog, permission audit, world model"]
    WO --> DOC["world-model.md, coverage-map.md, known-good.md"]
    WO --> SO["soc.py"]
    CT["Adapter contract"] --> SO
    SO --> I["Incidents from alerts"]
    SO --> HU["Hunt plans and results"]
    SO --> DR["Rule drafts, checked read-only"]
    SO --> RP["Response plans, always waiting for a person"]
    FI["Pentest findings"] --> PU["purple.py"]
    EV["Searches, alerts, decisions"] --> PU
    PU --> ST["Status, next task and purple-team.md"]
    PU -->|"nothing was logged"| WO
    AS["Assets, edges, raw events"] --> SU["surface.py: asset graph, attack paths"]
    SU --> AG["asset-graph.md"]
    SC["Targets the operator authorized"] --> SW["sweep.py: live services, weak settings, shadow assets"]
    SW --> SU
    SW --> SD["surface-sweep.md"]
    SW --> AP["autopilot.py: a model proposes, canary audit"]
    AP -->|"each step"| BO{"boundaries.py"}
    BO -->|allowed| PR["probe_service, log search, finding, heal draft"]
    BO -->|"killed, nothing sent"| BL["boundaries.jsonl"]
    PR --> SU
    AP --> AD["autopilot-report.md, audit-lessons.md"]
    AX["ARTEX results, after an opt-in"] --> AB["artex_bridge.py"]
    AB --> SU
    AB --> PU
    LG["Rule catalog, raw events, log sources"] --> EN["engineer.py: grades, checks, tunes"]
    CT --> EN
    EN --> HE["heal.py: backtest and gates"]
    EN --> GR["detection-health.md, siem-health.md, soc-grade.md"]
```

Of these parts, only `autopilot.py` asks a model. In the others the outside agent does the thinking, and the software keeps the facts and the rules.

| Question | How the software answers it |
|---|---|
| Is this platform here? | whole-word matches in tool names, variable names and signals, so `SENTINELONE_TOKEN` is never read as Microsoft Sentinel |
| Can the agent read from it? | only if a tool is attached for it, the box's own adapter reaches it, or the operator says so |
| Is this tool too powerful? | its destructive label, then its name, then its read-only label, then its description. A read-only label cannot excuse a name such as `delete_host` |
| Do these alerts belong together? | they share a specific entity and are no further apart than the window. Generic values and the corporate egress never link |
| Can this hunt run? | a connected source logs that kind of activity and the contract names its fields. Otherwise it is a blind spot |
| Did we see the pentest step? | rows and alerts with the same entity in the same minutes, then what triage decided |

| Purple-team status | Logged | Alert fired | Triage |
|---|---|---|---|
| `DETECTED_AND_CAUGHT` | yes | yes | escalated |
| `DETECTED_BUT_MISSED` | yes | yes | closed |
| `LOGGED_NOT_DETECTED` | yes | no | |
| `BLIND_SPOT_UNLOGGED` | no, and a search worked | no | |
| `NOT_ASSESSED` | unknown, or the alert has no decision yet | | left out of the rates it cannot answer |

### Detection and SIEM engineering

`engineer.py` judges the rules and the logs under them. Like the rest, it asks no model and changes nothing.

```mermaid
flowchart TD
    R["Rule"] --> V["validate_rule: 5 checks"]
    CAT["Catalog, alerts, decisions, events"] --> A["audit_rules"]
    V --> A
    N["False positives, known attacks, ordinary rows"] --> T["Tuner: exact exclusions"]
    T -->|"matches one attack row"| X["Dropped"]
    T -->|"keeps every attack"| B["heal.backtest_detection"]
    B --> P["heal_plan, checked by plan_heal"]
    S["Sources and events"] --> H["audit_siem_health: 6 failure modes"]
    H -->|"renamed field"| Q["Migrated rule text"]
    A & H --> G["soc_grade: 5 pillars"]
```

| Question | How the software answers it |
|---|---|
| Is this field real? | it is in the live rows or `schema_fields`. If only the data guide is known, a missing field means "needs review", because a guide is rarely complete |
| Can it judge this rule? | the replay language is run. SPL, KQL and other native languages are read by pattern for fields and exclusions. Sigma fields are not judged |
| Is this exclusion safe? | it needs an exact value on a durable identity, and best a second one. A bare shared account, a wildcard, an attacker-written field, a time or a unique ID is refused |
| Does tuning lose an attack? | an exclusion that matches one row of `tp_rows` is dropped, then the whole new rule is backtested. Without attack rows there is no `heal_plan` |
| May a threshold rise? | only through a person: `plan_heal` holds every plan whose action is `tune_threshold`. It cannot see the old threshold, so it relies on that name |
| How is a score made? | each problem sets a ceiling, and the lowest ceiling is the score. A is 90, B 80, C 70, D 60. An unmeasured pillar caps the SOC at 89, and a failing one at 79 |

### Self-healing

`heal.py` decides whether a fix may be made, and keeps the proof and the way back. It never makes the change: the outside agent does, with its own tools.

```mermaid
stateDiagram-v2
    [*] --> blocked: a gate fails
    [*] --> pending_approval: gates pass, tier too low or a person is needed
    [*] --> ready_to_apply: gates pass and the tier allows it
    pending_approval --> healed_and_verified: approved by name, retest passed
    ready_to_apply --> healed_and_verified: retest passed
    pending_approval --> rollback_required: retest failed
    ready_to_apply --> rollback_required: retest failed
    healed_and_verified --> rollback_required: a later retest failed
    rollback_required --> rolled_back: undone
    healed_and_verified --> rolled_back: undone
```

| Gate | Applies to | Blocks when |
|---|---|---|
| `known_kind`, `target_and_rationale` | all | the kind is unknown, or the target or reason is empty |
| `not_destructive` | all | an action or command says delete, wipe, format, drop, purge or similar, or hides behind look-alike letters |
| `action_fits_kind` | all | the action works against its kind, or a containment is not one of the twelve reversible actions |
| `rollback_ready` | all | there is no concrete way back. Rules and permissions get a default one |
| `exact_target` | `micro_contain` | the target is a wildcard, a range, a list, everyone or a shared account |
| `evidence_cited` | `micro_contain` | nothing is cited |
| `less_access_than_before` | `permission_tighten` | the replacement can still change things, or is not named |
| `backtest_passed`, `rule_is_the_tested_rule` | `detection_deploy` | the proof is missing, failed or does not add up, or another rule, grouping or threshold was tested |

| Question | How the software answers it |
|---|---|
| Does the rule catch the attack without flooding the queue? | it runs the rule on the attack rows and the benign rows and counts matched events. Stages that hide the count (`head`, `tail`, `count`) are refused, and an empty sample proves nothing. With `group_by` it counts groups that reach the threshold, by rows or by different values |
| Did that backtest really happen? | the box keeps its own proofs. One it did not produce can only wait for a person |
| May the agent apply it alone? | tier 1 for rules, logging and permissions, tier 2 for containment. The tier comes from the world model, never from the request |
| Is the cited threat real? | containment is refused when this box closed the cited alert, and carries a warning when the box has no `escalate_tp` for it |

The names of actions are checked, not their effects, and the retest is what the caller reports. Both limits are why a real write permission should be as narrow as the heal itself.

## 8. What is not automatic yet

| You still have to | Today |
|---|---|
| Write the data guide | `probe --write-contract` drafts it from `templates/adapter-contract.template.md`; a person checks and finishes it |
| Connect a live SIEM | write a small command for `cmd:`, or try a starter connector (`--adapter splunk`, `sentinel`, `elastic`, `logscale`); none has run against a real SIEM |
| Export alerts and the answer key | nothing exports them for you |
| Choose an AI | edit `config/models.json` and add its credentials |
| Run it continuously | `watch` is the loop; you write the command that lists new alerts, and a supervisor or cron keeps it running |
| Act on a decision | `--on-decision` hands it to your own command |
| Connect a platform, run a response step | the box writes the instructions or the draft; a person does it |
| Apply a heal | the box gates and records it; the agent applies it with its own tools, or a person does |

If the AI cannot be reached, every alert goes to a person, so the score shows 0 missed attacks. Check the error count (`backend-err`) before trusting a result.

## 9. Codebase map

![Where each job lives in the code](diagrams/codebase.svg)

```text
analyst-in-a-box/
├── harness/          core package, standard library only
├── prompts/          investigator, judge, reviewer and auditor instructions
├── templates/        blank adapter contract
├── config/           model profiles, optional policy
├── adapters/         starting points for LogScale, Splunk, Sentinel, Elastic
├── examples/         6-alert sample and a filled contract
├── benchmarks/       corpus generator, importers, report
├── tests/            unittest suite
├── docs/             this file, the diagram generator, and references/ (connectors, examples)
├── SKILL.md          the whole SOC operator in one page under 20 KB, for any AI agent
├── pyproject.toml    the package, its two commands and the files that ship with it
└── AGENTS.md         runbook for an agent setting it up
```

## For developers

The rest of this page is for people changing the code. The diagrams are generated: edit `docs/diagrams/build.py`, then run `python3 docs/diagrams/build.py`.

| Module | Imports |
|---|---|
| `__main__` | `adapter`, `artex_bridge`, `assets`, `audit`, `autopilot`, `box_session`, `clock`, `doctor`, `engineer`, `gates`, `heal`, `http_server`, `integrity`, `mcp_server`, `models`, `mutate`, `policy`, `probe`, `purple`, `query`, `runner`, `scorer`, `skeptic`, `staged`, `surface`, `sweep`, `verify`, `watch` |
| `adapter` | `clock`, `query` |
| `artex_bridge` | `dossier`, `gates`, `purple`, `soc`, `surface`, `world` |
| `audit` | `adapter`, `clock`, `frame`, `models`, `runner` |
| `autopilot` | `audit`, `boundaries`, `clock`, `dossier`, `models`, `runner`, `soc`, `surface`, `sweep`, `watch`, `world` |
| `boundaries` | `clock`, `frame` |
| `box_session` | `adapter`, `artex_bridge`, `assets`, `audit`, `autopilot`, `boundaries`, `clock`, `dossier`, `engineer`, `gates`, `heal`, `policy`, `probe`, `purple`, `query`, `runner`, `schema`, `soc`, `staged`, `surface`, `sweep`, `verify`, `watch`, `world` |
| `doctor` | `assets`, `box_session`, `gates`, `http_server`, `mcp_server`, `policy` |
| `dossier` | `frame`, `runner`, `schema` |
| `engineer` | `adapter`, `clock`, `dossier`, `gates`, `heal`, `probe`, `query`, `schema`, `soc`, `world` |
| `gates` | `adapter`, `clock`, `integrity`, `policy`, `query`, `schema` |
| `heal` | `adapter`, `clock`, `dossier`, `gates`, `query`, `soc`, `watch`, `world` |
| `http_server` | `assets`, `box_session` |
| `mcp_server` | `assets`, `box_session`, `frame` |
| `models` | `miniyaml` |
| `mutate` | `adapter`, `clock`, `probe`, `query`, `runner`, `schema`, `scorer` |
| `policy` | `miniyaml` |
| `probe` | `adapter`, `clock`, `query`, `schema` |
| `purple` | `adapter`, `clock`, `dossier`, `gates`, `integrity`, `policy`, `query`, `runner`, `soc` |
| `runner` | `assets`, `clock`, `frame`, `models`, `verify` |
| `scorer` | `clock` |
| `skeptic` | `frame`, `models` |
| `soc` | `adapter`, `clock`, `dossier`, `gates`, `runner`, `schema`, `world` |
| `staged` | `clock`, `dossier`, `models`, `runner`, `verify` |
| `surface` | `clock`, `dossier`, `gates`, `query`, `schema`, `watch`, `world` |
| `sweep` | `boundaries`, `clock`, `dossier`, `soc`, `surface`, `watch`, `world` |
| `verify` | `gates`, `integrity`, `models`, `policy` |
| `watch` | `adapter`, `audit`, `clock`, `models`, `runner`, `scorer` |
| `world` | `clock`, `dossier`, `schema`, `watch` |

`assets`, `clock`, `frame`, `integrity`, `miniyaml`, `query`, `schema` import no other harness module.

### Two engines

Both let the AI write every search. Neither runs searches written in advance.

| Engine | How it decides | Used by | Where |
|---|---|---|---|
| `react` (default for `replay`) | one AI searches, then gives the verdict | `replay` | `harness/runner.py`, `prompts/universal-analyst.md` |
| `staged` | an investigator searches and hands off; a judge with a clean context decides from the rows alone and may ask for missing evidence | `triage`, `replay --engine staged` | `harness/staged.py`, `harness/dossier.py`, `prompts/evidence-investigator.md`, `prompts/dossier-judge.md` |

The judge can be a different, stronger model: `--judge-model`. The diagrams show `react`.

### Where each diagram step lives

| Step in the diagrams | File |
|---|---|
| Prepare the alert, AI analyst | `harness/runner.py` |
| SIEM connector | `harness/adapter.py`, checked by `harness/probe.py` |
| Did it search? | `harness/integrity.py` |
| Your rules | `harness/policy.py` |
| Second AI reviewer | `harness/skeptic.py` |
| Order of the safety checks | `harness/verify.py` |
| The eight close gates (`--verify gated`) | `harness/gates.py` |
| Second look | `harness/audit.py` |
| Score card | `harness/scorer.py` |

### Function reference

#### Entry point: `__main__.py`

Run as `python3 -m harness <command>` from a clone, or as `analyst-in-a-box <command>` or `soc-box <command>` once installed.

| Command | Function | Purpose |
|---|---|---|
| `replay` | `cmd_replay` | investigate every alert, record traces, score, optionally audit |
| `audit` | `cmd_audit` | re-investigate a sample of a run's closes |
| `score` | `cmd_score`, `score_audit_dir` | KPIs for a run or an audit |
| `compare` | `cmd_compare` | several runs side by side |
| `show` | `cmd_show` | one alert's full trace |
| `check-policy` | `cmd_check_policy` | apply a policy to a recorded run with no model calls |
| `check-gates` | `cmd_check_gates` | apply the close gates to a recorded run with no model calls |
| `gate` | `cmd_gate` | rule on one decision given as JSON; exit 0 only for `auto_close`, 1 for an escalation, 2 for bad input |
| `mcp` | `cmd_mcp`, `run_box` | serve the box to an MCP client over stdio |
| `serve` | `cmd_serve`, `run_box` | serve the box over HTTP with an OpenAPI description |
| `doctor` | `cmd_doctor` | check this installation without network or writes; exit 0 only when every check passes, 1 otherwise |
| `soc discover`, `soc correlate`, `soc hunts`, `soc purple` | `cmd_soc_discover`, `cmd_soc_correlate`, `cmd_soc_hunts`, `cmd_soc_purple` | the SOC missions from a shell, with no model |
| `soc surface` | `cmd_soc_surface` | build and print the asset graph, and name products in the logs that are not connected |
| `soc sweep` | `cmd_soc_sweep` | sweep an authorized scope, or list candidate scopes with `--seed`; exit 2 without `--seed` or `--targets` with `--authorize-scope` |
| `soc probe` | `cmd_soc_probe` | one closer read-only look at one service; exit 2 without `--authorize-scope` or when a boundary refuses it |
| `soc autopilot` | `cmd_soc_autopilot` | sweep, model loop inside the boundaries, canary audit; exit 1 when the circuit breaker or the model stopped it |
| `soc purple --artex-export`, `--artex-url` | `cmd_soc_artex` | the opt-in ARTEX loop; exit 2 without `--opt-in-purple` |
| `soc heal` | `cmd_soc_heal` | backtest, plan and verify a heal from JSON files, or print the healing report; exit 0 only when nothing is refused or waiting for a person |
| `soc engineer` | `cmd_soc_engineer` | grade a rule catalog and the log pipeline, validate or tune one rule; exit 1 when a rule fails or has no safe tuning, 2 for bad input |
| `validate` | `cmd_validate` | check an export for leaked answers and coverage |
| `schema` | `cmd_schema` | list what an adapter can discover about its data |
| `probe` | `cmd_probe` | check an adapter and a contract's example query, draft a contract; exit 1 on a problem |
| `triage` | `cmd_triage` | decide live alerts, one Decision JSON each |
| `watch` | `cmd_watch` | poll, triage new alerts once, run due audits, repeat; the loop and its state files are in `watch.py` |
| `mutate` | `cmd_mutate` | generate attacks and hard benign twins from a labelled corpus |

| Helper | Purpose |
|---|---|
| `build_parser`, `main` | define the CLI, dispatch, map errors to exit code 2 |
| `build_verifier`, `chosen_gates` | assemble integrity, gates, policy and skeptic from the flags |
| `recorded_proposal`, `replay_closes`, `report_closes`, `write_replayed`, `breach_code` | shared by `check-policy` and `check-gates` |
| `box_contract`, `bearer_token` | contract and token for `gate`, `mcp` and `serve` |
| `soc_box`, `existing_state`, `read_items`, `read_object`, `print_result` | shared by the `soc` commands |
| `staged_parts`, `run_staged` | build the investigator and judge clients, run `replay --engine staged` |
| `alerts_in`, `read_triage_input`, `cleaned` | read live alerts from a file or stdin, drop disposition fields |
| `deliver`, `attempt`, `run_hook`, `queue_record`, `open_trace`, `append_line`, `check_appendable` | print a decision, then trace, queue and hook it; a failure there is a warning |
| `live_bench`, `live_auditor`, `watch_delivery`, `warn_about_mock` | setup shared by `triage` and `watch`, the auditor for `watch`, what happens to each decision |
| `make_adapters_importable`, `require_contract`, `default_verify` | shared command setup |
| `run_audit`, `emit_audit`, `audit_progress` | run, print and report audit progress |
| `emit_score`, `truth_for`, `verify_label` | write `summary.json`, find the truth file, name a run's verify mode |
| `add_thresholds`, `threshold_args`, `output_format` | shared CLI flags |
| `options_from`, `split_list`, `slug` | parse options |
| `program_name` | show the command that was typed in the help text |
| `UsageError` | bad command line or missing input |

#### Runtime files: `assets.py`

`SKILL.md`, the reference pages, prompts, contract template and default config live once, at the top of the repository. `pyproject.toml` maps them into the package as `harness/_assets/` when a wheel is built, so nothing is copied in git and the lookup works for `pip`, `pip --user`, `--target` and `uvx`.

| Name | Purpose |
|---|---|
| `RUNTIME_ASSETS` | every file that ships; a test compares it with the list in `pyproject.toml` |
| `in_checkout`, `asset_root`, `asset_path`, `read_asset` | find a shipped file: `harness/_assets/` when it exists, otherwise the repository |
| `user_path`, `user_or_bundled` | your own `config/` files: in the repository, or in the working directory when installed. `*.local.*` wins |

#### Self-check: `doctor.py`

| Function | Purpose |
|---|---|
| `examine`, `attempt`, `render` | run all seven checks, so that one failure hides no other, and print them |
| `check_python`, `check_assets`, `check_skill_size` | Python version, shipped files, `SKILL.md` at most 20,000 bytes |
| `check_gates` | the example case must close, and must escalate once text is injected |
| `check_openapi`, `check_mcp`, `check_discovery` | at most 30 operations, an MCP handshake in memory, discovery from variable names only |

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

#### Investigator and judge: `staged.py`

| Function or class | Purpose |
|---|---|
| `build_bench`, `Bench` | clients, prompts, contract, verifier and provenance shared by `replay` and `triage` |
| `replay_staged` | run all alerts, write `cases.jsonl` and `run_meta.json` |
| `triage_alert` | one live alert to a decision and its trace; any crash becomes `escalate_human` |
| `refuse_partial_search` | live only: escalate when the investigator model failed partway, whatever the judge said. `replay` keeps the judge's verdict |
| `decision_record`, `decision_action`, `decision_reason`, `failed_decision` | turn a case into the Decision JSON |
| `investigate_staged`, `safe_investigate_staged` | one alert; a crash becomes an escalated case |
| `StagedRun.run` | investigate, judge, decide, dispatch |
| `StagedRun.complete` | one model reply, with one retry after a cut-off |
| `StagedRun.investigate`, `StagedRun.follow_up`, `StagedRun.search`, `StagedRun.run_batch` | the investigator's turns and the searches it writes |
| `StagedRun.judge_once`, `StagedRun.adjudicate` | judge rounds, with follow-up searches between them |
| `StagedRun.decide`, `StagedRun.fail`, `StagedRun.finish` | verify the verdict, escalate on failure, close out the case |
| `investigator_system_text`, `judge_system_text`, `alert_block`, `followup_request`, `judge_message` | build what each model reads |
| `requested_queries`, `investigator_action`, `investigator_problem`, `judge_problem`, `clean_hypotheses`, `text_list`, `read_text` | read and sanitise model output and files |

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
| `CommandSIEMAdapter` | any SIEM behind a shell command (`cmd:`) |
| `parse_command_output`, `parse_json_line`, `parse_document`, `tail` | read a JSON list, a `rows` object or JSON lines |
| `JsonlReplayAdapter` | offline SIEM over `events.jsonl` |
| `describe_rows` | field, module and event-type inventory of a set of rows |
| `MockSIEMAdapter` | canned rows for tests |
| `Exclusion` | hide chosen event types from the auditor after the close |
| `siem_shorthand` | turn `splunk`, `sentinel:<workspace_id>`, `elastic:https://...` and the like into a built-in adapter |
| `load_adapter` | turn a shorthand, `mock`, `jsonl:<path>`, `cmd:<command>` or `module:Class` into an adapter |
| `normalize` | accept a list or dict result and detect aggregates |
| `AdapterError` | refused or failed query |

#### Adapter check: `probe.py`

| Function | Purpose |
|---|---|
| `probe` | read the schema, test the read-only guard, run the sample and contract example queries, collect problems |
| `run_query`, `query_findings` | one guarded query that asks past the clock on purpose; errors, untimed rows, clamping |
| `example_query` | the contract's filled-in `Example:` query |
| `merge_facts`, `shared_keys`, `candidates` | fields and modules from the schema and the rows, and likely shared-key fields |
| `draft_contract` | fill the contract template with those facts and leave the rest as `{{...}}` |
| `clean_name`, `clean_names` | drop names that are too long or odd, because log values end up in a prompt |
| `render` | text report |

#### Corpus mutator: `mutate.py`

```text
alerts + truth + events
   |  Corpus.survey   pass 1: field names, trigger events, one example row per event type
   |  Corpus.slice    pass 2: each alert's own history, -30d..+6h, capped
   v
plan (mutator x source alert, shuffled) -> Case -> mutator plants rows -> finish (new ids, renames, time shift)

 originals | 91+ empty days | mutant 1: -30d..+6h | 91+ empty days | mutant 2 | ...
```

| Function or class | Purpose |
|---|---|
| `mutate`, `write_corpus`, `render` | whole run, the four output files, the text summary |
| `Schema` | find the time, id, action and shared-key fields by name, by the alerts' own entity values, and from the contract's table |
| `Corpus`, `Stratum` | two streaming passes; keep the nearest, earliest and an even spread of rows per event type |
| `Case` | one mutant in the making: the user's own account, assets, session and usual origin, and helpers that plant matching rows |
| `MUTATORS`, `eligible_sources`, `plan` | the eight mutators, which source alerts each may use, and an even, shuffled assignment |
| `finish`, `rename_map`, `next_shift` | new ids, entity renames and the whole-week shift that isolates a mutant |
| `shift_dates` | move dates inside text too: ISO, syslog, web-log and audit formats |

Time isolates mutants; renaming is a second layer. Shared accounts (`root`), plain-word hosts (`mail`) and anything the contract names keep their names, because renaming them would change the evidence.

#### Offline query language: `query.py`

| Function or class | Purpose |
|---|---|
| `execute` | run a whole expression: filters, then pipe stages |
| `run_stage` | `groupBy`, `count`, `select`, `head`, `tail`, `sort` |
| `compile_filter`, `value_matcher` | `field=value`, comparisons, wildcards, regex, `in()`, and `not(a="x" b="y")`, which drops a row only when every filter inside matches |
| `negated_terms` | the filters inside `not(...)`. The model prompt does not mention it; tuned rules use it |
| `reject_unsupported` | explain why `OR` and parentheses fail |
| `split_outside`, `unquote`, `field_list` | parsing |
| `flatten`, `IndexedRow`, `haystack` | dotted keys and fast free-text search |
| `values_of`, `as_text`, `as_number` | type coercion |
| `QueryError` | unreadable query |

#### Close verification

| File | Function or class | Purpose |
|---|---|---|
| `verify.py` | `Verifier.judge` | run integrity, gates, policy, skeptic in order |
| `verify.py` | `Verifier.veto`, `Verifier.describe` | record an escalation, record the setup |
| `verify.py` | `fresh_state` | empty verification record |
| `integrity.py` | `check`, `succeeded`, `why_refused` | a close needs a successful query |
| `integrity.py` | `integrity_config`, `IntegrityConfigError` | validate the minimum |
| `gates.py` | `evaluate_gates` | run the eight checks on a proposed close; pass, reasons and red lines |
| `gates.py` | `gates_config`, `GateConfigError` | validate the gate settings |
| `gates.py` | `Evidence`, `Record` | flatten rows once and resolve each shared key to the fields present |
| `gates.py` | `check_execution`, `check_clock`, `check_injection`, `check_lookalike`, `check_session`, `check_authorization`, `check_citations`, `check_confidence` | one function per check; returns the reason it failed |
| `gates.py` | `imitates`, `own_domains`, `approved_domains`, `Authorizations` | look-alike test, domain lists, which ticket is about this alert |
| `gates.py` | `not_enforced` | checks the contract gives too little information to run |
| `policy.py` | `evaluate` | confidence floor, severity, rule, module and outside-address guardrails |
| `policy.py` | `load_policy`, `normalize`, `ignored_keys`, `policy_hash` | read, validate and fingerprint the policy |
| `policy.py` | `external_addresses`, `under`, `leaf_values`, `confidence_of` | helpers |
| `policy.py` | `PolicyConfigError` | invalid policy file |
| `skeptic.py` | `Skeptic.judge` | ask a second model; any failure escalates |
| `skeptic.py` | `build_system`, `message`, `evidence`, `describe`, `as_result` | show the verifier the same rows the investigator got |
| `skeptic.py` | `parse_decision`, `decision_objects`, `norm_decision` | read one unambiguous decision |

#### The box: `box_session.py`, `mcp_server.py`, `http_server.py`

| File | Function or class | Purpose |
|---|---|---|
| `box_session.py` | `AnalystBox` | thread-safe cases: start, search or record, dossier, test, submit; state files and hook |
| `box_session.py` | `OpenCase`, `RecordedAdapter` | one case; the agent's own rows sent down the same guarded path as a search |
| `box_session.py` | `gate_payload`, `gate_decision` | the stateless ruling behind `gate` and `POST /v1/gate` |
| `box_session.py` | `Operation`, `OPERATIONS` | the one list of operations and argument schemas that both servers publish |
| `box_session.py` | `BoxError`, `NotFound`, `Conflict`, `NotConfigured` | failures, each with its HTTP status |
| `mcp_server.py` | `McpServer`, `run_stdio` | JSON-RPC methods, tools, resources and prompts |
| `mcp_server.py` | `read_message`, `write_message` | line and `Content-Length` framing, detected per message and mirrored in the reply |
| `http_server.py` | `BoxServer`, `Handler` | loopback by default, bearer token, Host check, body limits |
| `http_server.py` | `ROUTES`, `openapi` | the routes, and the OpenAPI 3.1 document built from them |

#### SOC missions: `world.py`, `surface.py`, `sweep.py`, `boundaries.py`, `autopilot.py`, `artex_bridge.py`, `soc.py`, `purple.py`, `heal.py`, `engineer.py`

| File | Function or class | Purpose |
|---|---|---|
| `world.py` | `CONNECTOR_CATALOG`, `MISSIONS`, `CATEGORIES` | the platforms it knows, with setup, scopes and drawbacks; the missions of the unlock menu that need a platform |
| `world.py` | `connectors_in`, `connectors_in_env`, `connector_id` | whole-word platform matching, longest name first. A bare `AWS_` variable counts only when it is a sign-in name, not a setting such as `AWS_CA_BUNDLE` |
| `world.py` | `audit_permissions`, `classify_tool`, `write_word_in_name`, `write_word_in_scope` | which tools and scopes can change something |
| `world.py` | `is_open_shell`, `os_excess`, `ROOT_GROUPS` | general shells, operating system groups that lead to root, and passwordless sudo |
| `world.py` | `WorldModel` | what is known, saved as JSON and Markdown; `discover`, `update`, `unlock_menu`, `onboarding_questions`, `render_markdown` |
| `surface.py` | `discover_products_in_logs`, `spot_products` | products named by raw log fields, processes, domains and app names, split into connected and not connected |
| `surface.py` | `SurfaceGraph` | assets and edges merged under one id per name, saved as `asset-graph.json` and `asset-graph.md`; `ingest_assets`, `ingest_events`, `analyze`, `record_finding`. `analyze(assumed_breach=True)` also starts paths at the sweep host and at assets with findings |
| `surface.py` | `SurfaceGraph.record_snapshot`, `diff_snapshots` | one compact line per sweep or autopilot run in `surface-history.jsonl`, and what changed between two of them |
| `sweep.py` | `seed_local_scope` | candidate scopes from local routes, neighbors, resolvers and listeners, with no packet sent |
| `sweep.py` | `require_authorized_scope`, `expand_targets`, `plan_sweep` | refuse before any packet without `authorized=True`, exact targets and a scope within the limits |
| `sweep.py` | `probe_service` | one adaptive read-only probe under a `BoundaryPolicy`; connects to the address that was vetted, so a name cannot change under it |
| `boundaries.py` | `BoundaryPolicy` | scope, action, HTTP and budget checks that raise before a packet is sent; can be narrowed, never widened; opens its circuit breaker after `max_violations` |
| `boundaries.py` | `frame_untrusted` | strips control characters, breaks closing tags, caps and wraps device text before a model reads it |
| `autopilot.py` | `run_autopilot`, `Mission` | baseline sweep, one JSON step per model turn, evidence-bound findings, `defense-graph.json` and `autopilot-report.md` |
| `autopilot.py` | `audit_autopilot_outputs` | the canary audit: a hash picks the sample, a second prompt tries to refute it, lessons are kept |
| `sweep.py` | `scan`, `inspect_service` | the sweep's own packets: TCP reach, then one read-only probe per open service. Unknown ports are only listened to |
| `sweep.py` | `parse_certificate`, `parse_kexinit`, `parse_dns` | bounded readers for bytes that a scanned host controls |
| `sweep.py` | `synthesize`, `shadow_hosts`, `draft_heals`, `render_sweep_markdown` | observations to findings, graph, unlogged hosts, heal drafts and `surface-sweep.md`; no network |
| `artex_bridge.py` | `normalize_artex_assets`, `normalize_artex_findings`, `ArtexClient` | read ARTEX's public HTTP answers into the graph and into purple-team findings. Written from the API paths alone, with no ARTEX code |
| `artex_bridge.py` | `run_opt_in_purple_loop`, `recommended_heal` | score every finding, mark it on the graph and draft the heal; refuses without `opt_in=True` |
| `soc.py` | `correlate_incidents`, `Ignored` | connected alerts, minus values that everyone shares |
| `soc.py` | `HUNT_PLAYBOOKS`, `plan_hunts`, `record_hunt` | hunts in the contract's field names, and six Linux host hunts that need no SIEM; a hit becomes an alert, and a clean result needs a control search |
| `soc.py` | `draft_detection` | refuse writes, build the rule record and its YAML |
| `soc.py` | `RESPONSE_ACTIONS`, `draft_response_plan` | known actions only, one explicit target each, never executable |
| `purple.py` | `assess_finding`, `Finding`, `Telemetry`, `Triage` | one finding to a status and a task |
| `purple.py` | `gather_evidence` | search the connected SIEM for a finding, through the same read-only guard |
| `purple.py` | `purple_summary`, `render_purple` | rates over what could be answered, and `purple-team.md` |
| `heal.py` | `backtest_detection` | run a rule on attack and benign rows; recall, false-positive rate and reasons |
| `heal.py` | `plan_heal`, `safety_gates`, `rollback_record` | one planned heal through the gates to a status, with its rollback |
| `heal.py` | `verify_heal` | the retest: healed, rollback required or rolled back |
| `heal.py` | `HealLedger`, `heal_kpis`, `render_healing` | the append-only log, the proofs this box produced, the counts and `healing-report.md` |
| `engineer.py` | `validate_rule`, `Review`, `exclusion_risks` | one rule through five checks |
| `engineer.py` | `audit_rules`, `Audited`, `mark_duplicates`, `priority_fixes` | a grade and status for every rule, and what to fix first |
| `engineer.py` | `suggest_rule_tuning`, `Tuner`, `Candidate` | exact exclusions that lose no known attack, each with its backtest and plan |
| `engineer.py` | `audit_siem_health`, `Pipeline`, `rename_field` | six pipeline failure modes, and rule text moved to a renamed field. `cadence_of` tells event-driven logs from continuous ones, so a quiet firewall log gets a note and not an F |
| `engineer.py` | `soc_grade`, `grade_of` | five pillars to one grade |
| `engineer.py` | `render_detection_health`, `render_siem_health`, `render_soc_grade` | the three Markdown reports |
| all | `WorldError`, `SocError`, `PurpleError`, `HealError`, `EngineerError` | bad input |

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
| `GeminiClient` | Gemini `generateContent` over plain HTTP; the key travels in a header |
| `CliClient`, `cli_text`, `cli_json`, `cli_envelope`, `reply_schema` | a headless command-line model: prompt on stdin, plain text or a Claude Code result object on stdout |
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
| `schema.py` | `SHARED_KEYS`, `TICKET_ROLES`, `OWN_DOMAIN`, `key_of`, `strip_comments` | common field names for each shared key, and how to read the contract; used by `probe`, `mutate`, `dossier` and `gates` |
| `clock.py` | `parse_time`, `parse_duration`, `window_end`, `resolve`, `iso`, `TimeSpecError` | all time handling, UTC |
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
