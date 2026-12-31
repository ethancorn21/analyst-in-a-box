import argparse
import contextlib
import concurrent.futures as futures
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

from . import __version__, artex_bridge, assets, audit, autopilot, doctor, engineer, heal, mutate, probe, purple, scorer, surface, sweep, watch
from .adapter import AdapterError, load_adapter
from .box_session import MIN_CONFIDENCE, OPERATIONS, AnalystBox, gate_payload
from .clock import iso, parse_duration, parse_time
from .gates import GateConfigError, evaluate_gates, gates_config
from .http_server import BoxServer
from .integrity import IntegrityConfigError, integrity_config
from .mcp_server import run_stdio
from .models import BackendError, audit_spec, make_client, resolve_spec, skeptic_spec, stage_spec
from .policy import PolicyConfigError, evaluate as evaluate_policy, ignored_keys, leaf_values, load_policy, policy_hash
from .query import flatten
from .runner import DISPOSITION_LANGUAGE, as_of_for, load_alerts, read_jsonl, replay, select_split, sha256_text, strip_leaks
from .skeptic import Skeptic, build_system as skeptic_system
from .staged import StagedConfig, build_bench, replay_staged, triage_alert
from .verify import MODES, Verifier

MODULE_COMMAND, SCRIPTS = "python3 -m harness", ("analyst-in-a-box", "soc-box")
DEFAULT_PROMPT = assets.asset_path("prompts/universal-analyst.md")
DEFAULT_SKEPTIC_PROMPT = assets.asset_path("prompts/skeptic-verifier.md")
DEFAULT_AUDIT_PROMPT = assets.asset_path("prompts/delayed-audit.md")
DEFAULT_INVESTIGATOR_PROMPT = assets.asset_path("prompts/evidence-investigator.md")
DEFAULT_JUDGE_PROMPT = assets.asset_path("prompts/dossier-judge.md")
DEFAULT_POLICY = assets.user_or_bundled("config/policy.local.yaml", assets.POLICY)
DEFAULT_MODELS = assets.user_or_bundled("config/models.local.json", assets.MODELS)
DEFAULT_CONTRACT = assets.user_path("config/adapter_contract.md")
CONTRACT_TEMPLATE = assets.asset_path(assets.CONTRACT_TEMPLATE)
HOOK_TIMEOUT = 60
SOC_DIR, SOC_CONTRACT = ".soc-box", "adapter-contract.md"
QUEUE_DELAY = timedelta(hours=6)


class UsageError(Exception):
    pass


def options_from(pairs):
    out = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise UsageError(f"--adapter-opt {pair!r}: use key=value")
        key, value = pair.split("=", 1)
        try:
            out[key] = json.loads(value)
        except ValueError:
            out[key] = value
    return out


def make_adapters_importable():
    for path in (os.getcwd(), assets.CHECKOUT):
        if path not in sys.path:
            sys.path.insert(0, path)


def require_contract(path):
    if not os.path.exists(path):
        raise UsageError(f"{path} does not exist: create it from {CONTRACT_TEMPLATE} (AGENTS.md step 2) or pass --contract")


def default_verify(args):
    return args.verify or ("policy" if args.policy else "autonomous")


def add_thresholds(parser):
    parser.add_argument("--max-miss-rate", type=float)
    parser.add_argument("--min-auto-close", type=float)
    parser.add_argument("--max-tool-err-rate", type=float)
    parser.add_argument("--max-runaways", type=int)
    parser.add_argument("--max-leakage", type=int)


def threshold_args(args):
    return dict(max_miss_rate=args.max_miss_rate, min_auto_close=args.min_auto_close,
                max_tool_err_rate=args.max_tool_err_rate, max_runaways=args.max_runaways, max_leakage=args.max_leakage)


def output_format(args):
    return "json" if getattr(args, "json", False) else getattr(args, "format", None) or "text"


def slug(text):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-")[:40] or "run"


def cmd_replay(args):
    make_adapters_importable()
    require_contract(args.contract)
    alerts, stripped = load_alerts(args.alerts, args.strip_field)
    if stripped:
        print(f"anti-leakage: stripped {sum(stripped.values())} field(s) from alerts: {', '.join(f'{k} x{v}' for k, v in sorted(stripped.items()))}", file=sys.stderr)
    args.verify = default_verify(args)
    if args.audit_rate is not None:
        audit.sample_size(args.audit_rate, 0)
        audit.parse_duration(args.audit_delay)
    alerts = select_split(alerts, args.split, args.holdout_frac, args.salt)
    if args.ids:
        wanted = set(args.ids.split(","))
        alerts = [a for a in alerts if str(a["alert_id"]) in wanted]
    if args.limit:
        alerts = alerts[: args.limit]
    if not alerts:
        raise UsageError("no alerts selected")
    spec = resolve_spec(args.model, args.models, {"base_url": args.base_url, "max_tokens": args.max_tokens})
    client = make_client(spec)
    verifier, extra = build_verifier(args, spec)
    adapter = load_adapter(args.adapter, options_from(args.adapter_opt))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out or os.path.join("runs", f"{stamp}-{slug(spec['name'])}-{args.split}")
    if os.path.exists(os.path.join(out_dir, "cases.jsonl")) and not args.force:
        raise UsageError(f"{out_dir} already has a run; pass --force or another --out")

    def progress(case, done, total):
        state = case["verification"]
        rounds = "".join(f" skeptic:{r['decision']}" for r in state["skeptic"])
        mark = f" veto:{state['veto_by']}" if state["vetoed"] else ""
        staged = case.get("staged") or {}
        judged = f" judge={staged.get('judge_verdict')} rounds={staged.get('evidence_rounds')} investigator-err={staged.get('investigator_errors')}" if staged else ""
        print(f"[{done}/{total}] {case['alert_id']} {case['module']}: model={case['model_verdict']}{judged}{rounds} -> {case['outcome']}{mark}"
              f"{' (' + case['error_kind'] + ')' if case['error_kind'] else ''}", file=sys.stderr)

    meta_extra = {"alerts_path": os.path.abspath(args.alerts), "truth_path": os.path.abspath(args.truth) if args.truth else None,
                  "adapter_spec": args.adapter, "split": args.split, "holdout_frac": args.holdout_frac, "salt": args.salt,
                  "stripped_fields": stripped, "command": " ".join(sys.argv), **extra}
    if args.engine == "staged":
        cases, meta = run_staged(args, spec, alerts, adapter, verifier, out_dir, meta_extra, progress)
    else:
        cases, meta = replay(alerts, adapter, client, args.prompt, args.contract, verifier, out_dir, args.max_turns,
                             args.window, args.workers, args.max_tokens, meta_extra, progress)
    print(f"run written to {out_dir}")
    code = emit_score(out_dir, cases, scorer.load_truth(args.truth), args) if args.truth else 0
    if args.audit_rate is None:
        return code
    audit_dir = os.path.join(out_dir, "audit")
    print(f"\ndelayed re-audit of {out_dir} into {audit_dir}", file=sys.stderr)
    records, audit_meta = run_audit(out_dir, cases, meta, adapter, args.audit_model or args.model, args.models, args.audit_prompt,
                                    args.contract, audit_dir, args.audit_rate, args.audit_delay, args.audit_max_turns, args.audit_seed,
                                    args.audit_exclude_actions, args.audit_exclude_field, args.workers, args.audit_max_tokens)
    emit_audit(audit_dir, cases, records, audit_meta, scorer.load_truth(args.truth) if args.truth else None)
    return code


def staged_parts(args, spec):
    for flag in ("max_investigator_turns", "followup_turns", "max_evidence_rounds"):
        if getattr(args, flag) < 1:
            raise UsageError(f"--{flag.replace('_', '-')} must be >= 1")
    judge_base = spec
    if args.judge_model:
        judge_base = resolve_spec(args.judge_model, args.models, {"max_tokens": args.max_tokens})
        if args.base_url and judge_base["provider"] == spec["provider"]:
            judge_base["base_url"] = args.base_url
    config = StagedConfig(args.max_investigator_turns, args.followup_turns, args.max_evidence_rounds, args.window, args.max_tokens)
    return make_client(stage_spec(spec, "investigate")), make_client(stage_spec(judge_base, "judge")), config


def run_staged(args, spec, alerts, adapter, verifier, out_dir, meta_extra, progress):
    investigator, judge, config = staged_parts(args, spec)
    return replay_staged(alerts, adapter, investigator, judge, args.investigator_prompt, args.judge_prompt, args.contract, verifier, out_dir,
                         config, args.workers, {**meta_extra, "engine": "staged"}, progress)


def note(message):
    print(message, file=sys.stderr)


def json_or_none(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def alerts_in(text):
    if not text.strip():
        raise UsageError("no alerts: the input is empty")
    whole = json_or_none(text)
    if whole is not None:
        found = whole if isinstance(whole, list) else [whole]
        if not found:
            raise UsageError("no alerts: the input is an empty list")
        return found
    lines = [line for line in text.split("\n") if line.strip()]
    parsed = [json_or_none(line) for line in lines]
    return parsed if any(isinstance(alert, dict) for alert in parsed) else [None]


def read_triage_input(args):
    path = args.alert or args.alerts
    if path == "-":
        return alerts_in(sys.stdin.read())
    with open(path, encoding="utf-8-sig") as handle:
        return alerts_in(handle.read())


def append_line(path, record):
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, default=str) + "\n")


def check_appendable(path):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a", encoding="utf-8"):
        pass


def open_trace(trace_dir, meta):
    meta_path = os.path.join(trace_dir, "run_meta.json")
    if os.path.exists(meta_path):
        with open(meta_path, encoding="utf-8") as handle:
            if not json.load(handle).get("live"):
                raise UsageError(f"{trace_dir} holds a replay run; pass another --trace-dir")
    check_appendable(os.path.join(trace_dir, "cases.jsonl"))
    with open(meta_path, "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=1, default=str)


def queue_record(case, decision, delay=QUEUE_DELAY):
    return {**case, "decision": decision, "audit_due": iso(parse_time(case["as_of"]) + delay)}


def run_hook(command, decision):
    done = subprocess.run(command, shell=True, input=json.dumps(decision, default=str) + "\n", capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=HOOK_TIMEOUT)
    if done.stdout.strip():
        note(f"--on-decision {decision['alert_id']}: {done.stdout.strip()}")
    if done.returncode:
        raise RuntimeError(f"exited with status {done.returncode}: {done.stderr.strip()[-500:]}")


def attempt(label, action, *values):
    try:
        action(*values)
    except Exception as error:
        note(f"warning: {label} failed: {type(error).__name__}: {error}")


def deliver(args, decision, case):
    print(json.dumps(decision, default=str), flush=True)
    if args.trace_dir and case is not None:
        attempt("--trace-dir", append_line, os.path.join(args.trace_dir, "cases.jsonl"), case)
    if args.audit_queue and decision["audit_eligible"]:
        attempt("--audit-queue", lambda: append_line(args.audit_queue, queue_record(case, decision)))
    if args.on_decision:
        attempt("--on-decision", run_hook, args.on_decision, decision)


def cleaned(alert):
    if not isinstance(alert, dict):
        return alert
    clean, removed = strip_leaks(alert)
    if removed:
        note(f"{alert.get('alert_id')}: dropped disposition field(s) before triage: {', '.join(sorted(removed))}")
    return clean


def live_bench(args):
    make_adapters_importable()
    require_contract(args.contract)
    args.verify = default_verify(args)
    if args.window.strip().lower() != "now":
        parse_duration(args.window)
    if args.workers < 1:
        raise UsageError("--workers must be >= 1")
    spec = resolve_spec(args.model, args.models, {"base_url": args.base_url, "max_tokens": args.max_tokens})
    verifier, extra = build_verifier(args, spec)
    investigator, judge, config = staged_parts(args, spec)
    adapter = load_adapter(args.adapter, options_from(args.adapter_opt))
    bench = build_bench(adapter, investigator, judge, args.investigator_prompt, args.judge_prompt, args.contract, verifier, config)
    return bench, {**bench.meta, "live": True, "adapter_spec": args.adapter, "command": " ".join(sys.argv), **extra}


def warn_about_mock(*clients):
    if any(client.spec["provider"] == "mock" for client in clients):
        note("warning: the mock model is a test stand-in with no judgement; do not act on its decisions (pass --model)")


def cmd_triage(args):
    bench, meta = live_bench(args)
    alerts = read_triage_input(args)
    warn_about_mock(bench.investigator.client, bench.judge.client)
    if args.trace_dir:
        open_trace(args.trace_dir, meta)
    if args.audit_queue:
        check_appendable(args.audit_queue)
    with futures.ThreadPoolExecutor(args.workers) as pool:
        for job in futures.as_completed([pool.submit(triage_alert, cleaned(alert), bench) for alert in alerts]):
            deliver(args, *job.result())
    return 0


def live_auditor(args, bench):
    audit.sample_size(args.audit_rate, 0)
    if parse_duration(args.audit_delay) <= timedelta(0):
        raise UsageError("--audit-delay must be greater than 0")
    if args.audit_max_turns < 1:
        raise UsageError("--audit-max-turns must be >= 1")
    exclude = tuple(split_list(args.audit_exclude_actions))
    if exclude and not getattr(bench.adapter, "supports_exclusion", False):
        raise UsageError(f"--audit-exclude-actions: {type(bench.adapter).__name__} cannot hide events before a query runs (the jsonl replay adapter can)")
    spec = audit_spec(args.audit_model or args.model, args.models, {"max_tokens": args.audit_max_tokens})
    if args.base_url and (not args.audit_model or (spec["provider"] == bench.investigator.client.spec["provider"] and not spec.get("base_url"))):
        spec["base_url"] = args.base_url
    system = audit.build_system(read_optional(args.audit_prompt), read_optional(args.contract), args.audit_max_turns)
    return watch.Auditor(bench.adapter, make_client(spec), system, args.audit_rate, args.audit_delay, args.audit_seed, args.audit_max_turns,
                         args.audit_max_tokens, exclude, args.audit_exclude_field, args.workers, bench.meta["model"])


def watch_delivery(args, state):
    delay = parse_duration(args.audit_delay)

    def deliver_live(decision, case):
        attempt(watch.DECISIONS, state.append, watch.DECISIONS, decision)
        if case is not None:
            attempt(watch.CASES, state.append, watch.CASES, case)
        if decision["audit_eligible"] and audit.sampled(args.audit_seed, decision["alert_id"], args.audit_rate):
            attempt(watch.QUEUE, state.append, watch.QUEUE, queue_record(case, decision, delay))
        attempt("printing the decision", lambda: print(json.dumps(decision, default=str), flush=True))
        if args.on_decision:
            attempt("--on-decision", run_hook, args.on_decision, decision)
    return deliver_live


def cmd_watch(args):
    interval = parse_duration(args.interval).total_seconds()
    if interval < 0:
        raise UsageError("--interval must not be negative")
    max_ticks = 1 if args.once else args.max_ticks
    if max_ticks is not None and max_ticks < 1:
        raise UsageError("--max-ticks must be >= 1")
    bench, meta = live_bench(args)
    auditor = live_auditor(args, bench)
    warn_about_mock(bench.investigator.client, bench.judge.client, *([auditor.client] if args.audit_rate else []))
    poll = watch.command_source(args.poll_cmd, note) if args.poll_cmd else watch.file_source(args.alerts)
    with watch.State(args.state_dir).locked() as state:
        open_trace(args.state_dir, meta)
        state.load()
        loop = watch.Watch(state, poll, lambda alert: triage_alert(cleaned(alert), bench), watch_delivery(args, state), auditor, args.workers, note)
        try:
            failures = loop.run(interval, max_ticks)
        except KeyboardInterrupt:
            note("[watch] stopped; run the same command to resume")
            return 130
    return 1 if args.once and failures else 0


def read_optional(path):
    if not path:
        return None
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def cmd_probe(args):
    make_adapters_importable()
    target = args.write_contract
    if target and os.path.exists(target) and not args.force:
        raise UsageError(f"{target} already exists; pass --force or another path")
    contract = read_optional(args.contract)
    adapter = load_adapter(args.adapter, options_from(args.adapter_opt))
    report = probe.probe(adapter, contract, args.sample_query, args.window)
    if target:
        os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(probe.draft_contract(read_optional(CONTRACT_TEMPLATE), report))
        report["contract_written"] = target
    print(json.dumps(report, indent=1, default=str) if args.json else probe.render(report))
    return 0 if report["ok"] else 1


def split_list(text):
    return [part.strip() for part in (text or "").split(",") if part.strip()]


def audit_progress(record, done, total):
    extra = f" cause={record['cause']}" if record["outcome"] == "reopened" else ""
    print(f"[audit {done}/{total}] {record['alert_id']} {record.get('module')}: {record['outcome']}{extra}"
          f"{' (' + record['error_kind'] + ')' if record.get('error_kind') else ''}", file=sys.stderr)


def run_audit(run_dir, cases, meta, adapter, model, models, prompt, contract, out_dir, rate, delay, max_turns, seed,
              exclude_actions, exclude_field, workers, max_tokens):
    spec = audit_spec(model, models, {"max_tokens": max_tokens})
    client = make_client(spec)
    extra = {"command": " ".join(sys.argv), "adapter_spec": meta.get("adapter_spec")}
    return audit.audit_run(run_dir, cases, meta, adapter, client, prompt, contract, out_dir, rate, delay, max_turns, seed,
                           split_list(exclude_actions), exclude_field, workers, max_tokens, extra, audit_progress)


def emit_audit(audit_dir, cases, records, meta, truth, write=True, fmt="text"):
    summary = scorer.audit_score(cases, records, truth, meta)
    if write:
        with open(os.path.join(audit_dir, "audit_summary.json"), "w", encoding="utf-8") as handle:
            json.dump(summary, handle, indent=1)
    print(json.dumps(summary, indent=1) if fmt == "json" else scorer.audit_report(summary))
    return summary


def cmd_audit(args):
    make_adapters_importable()
    cases, meta = scorer.load_run(args.run_dir)
    contract = args.contract or (meta.get("contract") or {}).get("path") or DEFAULT_CONTRACT
    if not os.path.exists(contract):
        raise UsageError(f"{contract} does not exist: pass --contract")
    adapter_spec = args.adapter or meta.get("adapter_spec")
    if not adapter_spec:
        raise UsageError(f"{args.run_dir}: run_meta.json names no adapter; pass --adapter")
    adapter = load_adapter(adapter_spec, options_from(args.adapter_opt))
    out_dir = args.out or os.path.join(args.run_dir, "audit")
    if os.path.exists(os.path.join(out_dir, "audit_cases.jsonl")) and not args.force:
        raise UsageError(f"{out_dir} already has an audit; pass --force or another --out")
    model = args.model or (meta.get("model") or {}).get("name")
    if not model:
        raise UsageError("pass --model for the auditor (ideally a different, stronger model family than triage)")
    records, audit_meta = run_audit(args.run_dir, cases, meta, adapter, model, args.models, args.prompt, contract, out_dir,
                                    args.sample_rate, args.delay, args.max_turns, args.seed, args.exclude_actions,
                                    args.exclude_field, args.workers, args.max_tokens)
    print(f"audit written to {out_dir}")
    truth_path = args.truth or meta.get("truth_path")
    truth = scorer.load_truth(truth_path) if truth_path and os.path.exists(truth_path) else None
    emit_audit(out_dir, cases, records, audit_meta, truth, fmt="json" if args.json else "text")
    return 0


def chosen_gates(args):
    return gates_config(args.min_successful_queries, args.require_raw_rows, args.min_confidence, args.require_subject_event)


def build_verifier(args, spec, contract=None):
    contract = read_optional(args.contract) if contract is None else contract
    integrity = integrity_config(args.min_successful_queries)
    policy_path = args.policy or (DEFAULT_POLICY if args.verify == "policy" else None)
    if args.min_confidence is not None and args.verify != "gated" and not args.gates:
        raise UsageError("--min-confidence is a gate setting: add --verify gated or --gates (a policy file has its own min_confidence)")
    if policy_path and args.verify == "autonomous":
        raise UsageError("--policy with --verify autonomous: autonomous mode applies no policy; drop --verify or pass --verify policy, gated or skeptic")
    policy = load_policy(policy_path) if policy_path else None
    for key in ignored_keys(policy_path):
        print(f"note: {policy_path}: ignoring legacy gate key {key!r}", file=sys.stderr)
    extra = {"policy_path": policy_path}
    skeptic = None
    gates = chosen_gates(args) if args.verify == "gated" or args.gates else None
    if args.verify == "skeptic":
        if spec is None and not args.skeptic_model:
            raise UsageError("--verify skeptic needs --skeptic-model or --model")
        chosen = skeptic_spec(spec, args.skeptic_model, args.models, {"max_tokens": args.skeptic_max_tokens})
        with open(args.skeptic_prompt, encoding="utf-8") as handle:
            prompt = handle.read()
        system = skeptic_system(prompt, contract)
        skeptic = Skeptic(make_client(chosen), system, args.skeptic_max_tokens)
        extra["skeptic_prompt"] = {"path": args.skeptic_prompt, "sha256": sha256_text(prompt)}
        extra["skeptic_system_sha256"] = sha256_text(system)
    return Verifier(args.verify, integrity, policy, skeptic, args.max_followups, gates, contract), extra


def emit_score(run_dir, cases, truth, args, write=True):
    summary = scorer.score(cases, truth, args.w_miss, args.human_minutes)
    if write:
        with open(os.path.join(run_dir, "summary.json"), "w", encoding="utf-8") as handle:
            json.dump(summary, handle, indent=1)
    summary["_label"] = os.path.basename(os.path.normpath(run_dir))
    print(scorer.render([summary], output_format(args)))
    breaches = scorer.thresholds(summary, **threshold_args(args))
    for breach in breaches:
        print(f"THRESHOLD BREACH: {breach}", file=sys.stderr)
    return 1 if breaches else 0


def truth_for(run_dir, meta, override):
    path = override or meta.get("truth_path")
    if not path or not os.path.exists(path):
        raise UsageError(f"{run_dir}: no truth file; pass --truth")
    return scorer.load_truth(path)


def cmd_score(args):
    if audit.is_audit_dir(args.run_dir) and not os.path.exists(os.path.join(args.run_dir, "cases.jsonl")):
        return score_audit_dir(args.run_dir, args)
    cases, meta = scorer.load_run(args.run_dir)
    truth = truth_for(args.run_dir, meta, args.truth)
    code = emit_score(args.run_dir, cases, truth, args, write=not args.no_write)
    if args.audit:
        records, audit_meta = audit.load_audit(args.audit)
        print()
        emit_audit(args.audit, cases, records, audit_meta, truth, write=not args.no_write, fmt=output_format(args))
    return code


def score_audit_dir(audit_dir, args):
    records, meta = audit.load_audit(audit_dir)
    cases = None
    triage = meta.get("triage_run")
    if triage and os.path.exists(os.path.join(triage, "cases.jsonl")):
        cases, triage_meta = scorer.load_run(triage)
        meta.setdefault("truth_path", triage_meta.get("truth_path"))
    truth_path = args.truth or meta.get("truth_path")
    truth = scorer.load_truth(truth_path) if truth_path and os.path.exists(truth_path) else None
    emit_audit(audit_dir, cases, records, meta, truth, write=not args.no_write, fmt=output_format(args))
    return 0


def cmd_compare(args):
    summaries, metas, code = [], [], 0
    for run_dir in args.run_dirs:
        cases, meta = scorer.load_run(run_dir)
        summary = scorer.score(cases, truth_for(run_dir, meta, args.truth), args.w_miss, args.human_minutes)
        summary["_label"] = os.path.basename(os.path.normpath(run_dir))
        summaries.append(summary)
        metas.append(meta)
        for breach in scorer.thresholds(summary, **threshold_args(args)):
            print(f"THRESHOLD BREACH {summary['_label']}: {breach}", file=sys.stderr)
            code = 1
    fmt = output_format(args)
    print(scorer.render(summaries, fmt, compare=True))
    if fmt in ("json", "csv"):
        return code
    print()
    rows = [{"_label": s["_label"], "model": (m.get("model") or {}).get("name", "?"), "verify": verify_label(m),
             "prompt": (m.get("prompt") or {}).get("sha256", "?")[:10], "contract": (m.get("contract") or {}).get("sha256", "?")[:10],
             "split": m.get("split", "?"), "alerts": os.path.basename(os.path.dirname(m.get("alerts_path") or "?"))} for s, m in zip(summaries, metas)]
    print(scorer.table(rows, [(k, (lambda k: lambda r: r[k])(k)) for k in ("_label", "model", "verify", "prompt", "contract", "split", "alerts")]))
    for key in ("prompt", "contract", "verify", "split", "alerts"):
        if len({r[key] for r in rows}) > 1:
            print(f"note: runs differ in {key}")
    if len({tuple(sorted(s["missed_ids"] + s["needless_ids"])) for s in summaries}) > 1:
        for summary in summaries:
            print(f"{summary['_label']}: missed {summary['missed_ids'] or '-'}; needless {summary['needless_ids'] or '-'}")
    return code


def verify_label(meta):
    state = meta.get("verification")
    if not state:
        return f"legacy gate {(meta.get('gate') or {}).get('config_hash', '?')}" if meta.get("gate") else "?"
    label = state.get("mode", "?")
    if state.get("gates") and state.get("mode") != "gated":
        label += " + gates"
    if state.get("skeptic_model"):
        label += f" ({state['skeptic_model'].get('name', '?')})"
    if state.get("policy"):
        label += f" policy {state['policy']['hash']}"
    return label


def cmd_show(args):
    cases, meta = scorer.load_run(args.run_dir)
    case = next((c for c in cases if str(c["alert_id"]) == args.alert_id), None)
    if case is None:
        raise UsageError(f"{args.alert_id} not in {args.run_dir}")
    truth = None
    path = meta.get("truth_path")
    if path and os.path.exists(path):
        truth = scorer.load_truth(path).get(str(case["alert_id"]))
    if args.json:
        print(json.dumps(case, indent=1))
        return 0
    print(f"{case['alert_id']}  module={case['module']} rule={case['rule_id']} severity={case['severity']}")
    print(f"alert_time={case['alert_time']} as_of={case['as_of']}")
    if truth:
        print(f"truth: {truth['label']}{' (' + truth['variant'] + ')' if truth.get('variant') else ''}")
    for number, turn in enumerate(case["turns"], 1):
        print(f"\n--- turn {number}")
        reply = turn["reply"] if args.full else turn["reply"][:600]
        print(f"reply: {reply}")
        if turn.get("problem"):
            print(f"problem: {turn['problem']}")
        if "query_index" in turn:
            q = case["queries"][turn["query_index"]]
            print(f"query: {q['expr']}  [{q.get('start')} .. {q.get('end')}]")
            if q.get("error"):
                print(f"ERROR: {q['error']}")
            else:
                flags = [f for f in ("truncated", "aggregated", "clamped") if q.get(f)]
                extra = "".join(f" {k}={q[k]}" for k in ("future_rows_dropped", "untimed_rows") if q.get(k))
                print(f"rows: {len(q.get('rows') or [])}{' ' + ','.join(flags) if flags else ''}{extra}")
                for row in (q.get("rows") or [])[: None if args.full else 5]:
                    print(f"  {json.dumps(row, default=str)[:300 if not args.full else None]}")
    staged = case.get("staged")
    if staged:
        print(f"\nstaged: rounds={staged.get('evidence_rounds')} investigator_turns={staged.get('investigator_turns')} "
              f"followup_turns={staged.get('followup_turns')} queries={len(case['queries'])} judge={staged.get('judge_verdict')} action={(staged.get('action') or {}).get('action')}")
        print(f"search: {staged.get('search_status')} (investigator errors: {staged.get('investigator_errors')})")
        if staged.get("hypotheses"):
            print(f"hypotheses: {json.dumps(staged['hypotheses'], default=str)[:None if args.full else 600]}")
        if staged.get("deciding_question"):
            print(f"deciding question: {staged['deciding_question']}")
        for verdict in staged.get("judge_verdicts") or ():
            print(f"judge round {verdict.get('round')}: {verdict.get('verdict')} ({verdict.get('confidence')}): {verdict.get('reason')}")
            if verdict.get("missing_evidence"):
                print(f"  missing: {verdict['missing_evidence']}")
        for number, q in enumerate(case["queries"], 1):
            print(f"\n[{q.get('stage')}] query {number}: {q['expr']}  [{q.get('start')} .. {q.get('end')}]")
            if q.get("error"):
                print(f"ERROR: {q['error']}")
                continue
            flags = [f for f in ("truncated", "aggregated", "clamped") if q.get(f)]
            print(f"rows: {len(q.get('rows') or [])}{' ' + ','.join(flags) if flags else ''}")
            for row in (q.get("rows") or [])[: None if args.full else 3]:
                print(f"  {json.dumps(row, default=str)[:300 if not args.full else None]}")
    print()
    for number, proposal in enumerate(case.get("proposals") or (), 1):
        print(f"proposal {number} after {proposal['after_queries']} queries: {proposal['verdict']} ({proposal.get('confidence')}): {proposal.get('reason')}")
    print(f"model verdict: {case['model_verdict']} ({case.get('confidence')}): {case.get('model_reason')}")
    if case.get("error"):
        print(f"error ({case.get('error_kind')}): {case['error']}")
    state = case.get("verification") or {}
    if state.get("integrity") and not state["integrity"]["passed"]:
        print(f"INTEGRITY: {state['integrity']['reason']}")
    gates = state.get("gates")
    if gates and gates["passed"]:
        print(f"GATES: all {len(gates['checks'])} checks passed")
    for name in (gates or {}).get("failed") or ():
        print(f"GATES: {name}{' [red line]' if gates['checks'][name]['red_line'] else ''}: {gates['checks'][name]['reason']}")
    for reason in (state.get("policy") or {}).get("reasons") or ():
        print(f"POLICY: {reason}")
    for number, verdict in enumerate(state.get("skeptic") or (), 1):
        error = f" [error: {verdict['error']}]" if verdict.get("error") else ""
        question = f" question: {verdict['question']}" if verdict.get("decision") == "request_followup" else ""
        print(f"skeptic {number} ({verdict.get('seconds')} s): {verdict['decision']}{error}: {verdict.get('reason')}{question}")
    if state.get("vetoed"):
        print(f"VETO by {state['veto_by']}: {state['veto_reason']}")
    for reason in (case.get("gate") or {}).get("gate_reasons", []):
        print(f"LEGACY GATE VETO {reason['check']}: {reason['detail']}")
    print(f"outcome: {case['outcome']} (final verdict {case['final_verdict']})")
    return 0


def recorded_proposal(case):
    return {"verdict": "false_positive", "confidence": case.get("confidence"), "reason": case.get("model_reason")}


def replay_closes(args, cases, layer, evaluate):
    replayed = []
    for case in cases:
        if "alert" not in case:
            raise UsageError(f"{args.run_dir}: cases lack the alert record; re-run replay with this harness version")
        new = dict(case)
        if case["outcome"] == "closed":
            result = evaluate(case)
            if not result["passed"]:
                state = {**(case.get("verification") or {}), layer: result, "vetoed": True, "veto_by": layer, "veto_reason": "; ".join(result["reasons"])}
                new.update(verification=state, final_verdict="unknown", outcome="escalated")
        replayed.append(new)
    return replayed


def report_closes(args, cases, replayed, meta, label):
    truth = truth_for(args.run_dir, meta, args.truth)
    none, before, after = [scorer.score(rows, truth, args.w_miss, args.human_minutes) for rows in (scorer.unverified(cases), cases, replayed)]
    none["_label"], before["_label"], after["_label"] = "investigator alone", f"recorded ({verify_label(meta)})", f"recorded + {label}"
    fmt = output_format(args)
    if fmt in ("json", "csv", "markdown"):
        print(scorer.render([none, before, after], fmt, compare=True))
    else:
        print(scorer.kpi_table([none, before, after]))
        print()
        print(scorer.detail_table([none, before, after]))
        for old, new in zip(cases, replayed):
            if old["outcome"] != new["outcome"]:
                print(f"  {new['alert_id']} ({truth[str(new['alert_id'])]['label']}): closed -> escalated; {new['verification']['veto_reason']}")
    return after


def write_replayed(folder, replayed, meta, layer):
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "cases.jsonl"), "w", encoding="utf-8") as handle:
        for case in replayed:
            handle.write(json.dumps(case, default=str) + "\n")
    with open(os.path.join(folder, "run_meta.json"), "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=1, default=str)
    print(f"{layer}-replayed run written to {folder}")


def breach_code(args, summary):
    breaches = scorer.thresholds(summary, **threshold_args(args))
    for breach in breaches:
        print(f"THRESHOLD BREACH: {breach}", file=sys.stderr)
    return 1 if breaches else 0


def cmd_check_policy(args):
    cases, meta = scorer.load_run(args.run_dir)
    config = load_policy(args.policy)
    replayed = replay_closes(args, cases, "policy", lambda case: evaluate_policy(case["alert"], recorded_proposal(case), config))
    after = report_closes(args, cases, replayed, meta, f"{os.path.basename(args.policy)} ({policy_hash(config)})")
    if args.write:
        write_replayed(args.write, replayed, {**meta, "policy_replayed_from": args.run_dir, "policy_path": args.policy,
                                              "policy": {"hash": policy_hash(config), "config": config}}, "policy")
    return breach_code(args, after)


def cmd_check_gates(args):
    cases, meta = scorer.load_run(args.run_dir)
    config = chosen_gates(args)
    contract_path = args.contract or (meta.get("contract") or {}).get("path")
    if not contract_path or not os.path.exists(contract_path):
        raise UsageError(f"{args.run_dir}: contract {contract_path!r} not found; pass --contract")
    contract, policy = read_optional(contract_path), load_policy(args.policy) if args.policy else None
    replayed = replay_closes(args, cases, "gates", lambda case: evaluate_gates(case["alert"], case["queries"], recorded_proposal(case), contract, policy,
                                                                               case.get("as_of"), case.get("staged"), config))
    after = report_closes(args, cases, replayed, meta, "gates")
    if args.write:
        write_replayed(args.write, replayed, {**meta, "gates_replayed_from": args.run_dir, "gates": config}, "gate")
    return breach_code(args, after)


def box_contract(path, state_dir=None):
    if path:
        require_contract(path)
    else:
        path = next((known for known in (DEFAULT_CONTRACT, os.path.join(state_dir or SOC_DIR, SOC_CONTRACT)) if os.path.exists(known)), None)
    return path, read_optional(path) or ""


def cmd_gate(args):
    path, contract = box_contract(args.contract)
    policy = load_policy(args.policy) if args.policy else None
    args.min_confidence = MIN_CONFIDENCE if args.min_confidence is None else args.min_confidence
    payload = json_or_none(sys.stdin.read() if args.input == "-" else read_optional(args.input))
    result = gate_payload(payload, contract, policy, chosen_gates(args), args.window)
    print(json.dumps(result, indent=1, default=str))
    return 0 if result["action"] == "auto_close" else 1


def run_box(args, serve):
    make_adapters_importable()
    path, contract = box_contract(args.contract, args.state_dir)
    args.verify = args.verify or "gated"
    if args.min_confidence is None and (args.verify == "gated" or args.gates):
        args.min_confidence = MIN_CONFIDENCE
    if args.model and not args.adapter:
        raise UsageError("--model runs auto_triage, which also needs --adapter")
    spec = resolve_spec(args.model, args.models, {"base_url": args.base_url, "max_tokens": args.max_tokens}) if args.model else None
    adapter = load_adapter(args.adapter, options_from(args.adapter_opt)) if args.adapter else None
    make_bench = None
    if spec:
        investigator, judge, config = staged_parts(args, spec)
        warn_about_mock(investigator, judge)

        def make_bench(text, verifier):
            return build_bench(adapter, investigator, judge, args.investigator_prompt, args.judge_prompt, path, verifier, config, contract=text)
    source = watch.command_source(args.poll_cmd, note) if args.poll_cmd else watch.file_source(args.alerts) if args.alerts else None
    on_decision = (lambda decision: run_hook(args.on_decision, decision)) if args.on_decision else None
    with watch.State(args.state_dir).locked() if args.state_dir else contextlib.nullcontext():
        box = AnalystBox(contract, adapter, lambda text: build_verifier(args, spec, text)[0], make_bench, source, args.window, args.state_dir,
                         on_decision, args.audit_rate, args.audit_delay, note=note, max_autonomy_tier=args.max_autonomy_tier)
        if args.state_dir:
            open_trace(args.state_dir, {**(box.bench.meta if box.bench else {"engine": "box", "model": {"name": "external-agent"}}), "live": True,
                                        "harness_version": __version__, "started": iso(datetime.now(timezone.utc)), "adapter_spec": args.adapter,
                                        "contract": {"path": path, "sha256": sha256_text(contract)}, "verification": box.verifier.describe(),
                                        "command": " ".join(sys.argv)})
        for warning in box.warnings():
            note(f"warning: {warning}")
        try:
            return serve(box)
        except KeyboardInterrupt:
            return 130


def cmd_mcp(args):
    return run_box(args, lambda box: run_stdio(box, note))


def bearer_token(name):
    if not name:
        return None
    token = os.environ.get(name, "").strip()
    if not token:
        raise UsageError(f"--token-env {name}: that environment variable is empty or not set")
    return token


def cmd_serve(args):
    token = bearer_token(args.token_env)
    if args.public_url and not re.match(r"https?://[^/\s]+", args.public_url):
        raise UsageError("--public-url must start with http:// or https://")

    def serve(box):
        with BoxServer(box, args.host, args.port, token, args.public_url, note) as server:
            note(f"serving http://{server.address()} (OpenAPI at /openapi.json, SKILL.md at /, {'bearer token required' if token else 'this machine only'})")
            server.serve_forever()
        return 0
    return run_box(args, serve)


def read_items(path, name):
    found = alerts_in(sys.stdin.read() if path == "-" else read_optional(path))
    if len(found) == 1 and isinstance(found[0], dict) and isinstance(found[0].get(name), list):
        found = found[0][name]
    if not all(isinstance(item, dict) for item in found):
        raise UsageError(f"{path}: expected {name} as a JSON list or JSON lines")
    return found


def print_result(args, result, lines):
    print(json.dumps(result, indent=1, default=str) if args.json else "\n".join(lines))
    return 0


@contextlib.contextmanager
def soc_box(state_dir, contract="", adapter=None):
    with watch.State(state_dir).locked() if state_dir else contextlib.nullcontext():
        yield AnalystBox(contract, adapter, state_dir=state_dir, note=note)


def existing_state(args):
    return args.state_dir or (SOC_DIR if os.path.isdir(SOC_DIR) else None)


def cmd_soc_discover(args):
    tools = read_items(args.tools, "tools") if args.tools else None
    with soc_box(args.state_dir or SOC_DIR) as box:
        found = box.soc_discover(tools, [] if args.no_env else sorted(os.environ), args.signals, args.scopes, args.os_groups, args.sudo_nopasswd)
        folder = box.world.state_dir
    audit = found["permission_audit"]
    lines = ["Security stack:"] + [f"  {item['name']}: {'connected' if item['connected'] else 'found, no confirmed access'} ({', '.join(name for names in item['evidence'].values() for name in names)})"
                                   for item in found["detected_stack"]]
    lines += [] if found["detected_stack"] else ["  nothing recognised"]
    lines += [] if found["connected_stack"] else ["  On a Linux host no SIEM is needed: read its logs, then run this again with --signals journalctl /var/log/auth.log (only what you could read) --os-groups $(id -nG)"]
    lines += ["", f"Permissions: {audit['posture']}"] + [f"  - {advice}" for advice in audit["recommendations"]]
    for item in audit["under_provisioned"]:
        lines += ["", f"To connect {item['name']}:", f"  MCP: {item['connection_options']['mcp']}", f"  API: {item['connection_options']['rest_api']}"]
        lines += [f"  Risk: {risk}" for risk in item["security_tradeoffs"]]
    lines += ["", "Unlock menu:"] + [f"  {item['number']}. {item['title']} [{item['status']}]: {item['next']}" for item in found["unlock_menu"]]
    lines += ["", "Questions for you:"] + [f"  - {item['question']}" for item in found["onboarding_questions"]]
    return print_result(args, found, lines + ["", f"Written to {os.path.join(folder, 'world-model.md')} and coverage-map.md. {found['notice']}"])


def cmd_soc_correlate(args):
    with soc_box(existing_state(args)) as box:
        found = box.correlate_incidents(read_items(args.alerts, "alerts"), args.window)
    lines = [f"{found['alerts']} alert(s) in {len(found['incidents'])} incident(s)"]
    for item in found["incidents"]:
        lines += ["", f"{item['incident_id']}  {item['severity']}  {', '.join(item['alert_ids'])}  ({', '.join(item['modules'])})", f"  {item['recommended_focus']}"]
    return print_result(args, found, lines)


def cmd_soc_hunts(args):
    with soc_box(existing_state(args), box_contract(args.contract, args.state_dir)[1]) as box:
        found = box.plan_hunts(args.focus)
    lines = [f"Query language: {found['dialect']}"]
    for hunt in found["hunts"]:
        lines += ["", f"{hunt['hunt_id']} [{hunt['status']}] {hunt['title']}"] + [f"  blind spot: {reason}" for reason in hunt["blind_spot_reasons"]] + [f"  note: {text}" for text in hunt["notes"]]
        lines += [f"  {number}. {step}" for number, step in enumerate(hunt["steps"], 1)] if hunt["status"] == "ready" else []
    return print_result(args, found, lines)


def read_document(path):
    found = json_or_none(sys.stdin.read() if path == "-" else read_optional(path))
    if found is None:
        raise UsageError(f"{path}: expected JSON")
    return found


def surface_lines(found):
    lines = [f"{found['nodes_total']} node(s), {found['edges_total']} edge(s), {found['exposed_count']} exposed, {found['unmonitored_nodes']} without confirmed telemetry",
             f"{found['reachable_crown_jewels']} of {found['crown_jewel_count']} crown jewel(s) can be reached, over {found['attack_paths_total']} path(s)"]
    for path in found["attack_paths"]:
        lines += ["", f"{path['visibility_pct']:g}% visible, {path['hops']} hop(s): {' -> '.join(path['labels'])}", *(f"  blind: {hop['label']} ({hop['why']})" for hop in path["blind_hops"]), *(f"  fix: {fix}" for fix in path["recommended"])]
    return lines + [f"note: {note}" for note in found["notes"]]


def cmd_soc_surface(args):
    if [args.events, args.assets, args.artex_assets].count("-") > 1:
        raise UsageError("only one input can be read from stdin")
    events = read_items(args.events, "events") if args.events else None
    inventory = read_document(args.assets) if args.assets else None
    inventory = inventory if isinstance(inventory, dict) and "assets" in inventory else {"assets": inventory}
    imported = artex_bridge.normalize_artex_assets(read_document(args.artex_assets)) if args.artex_assets else None
    crown_jewels = (inventory.get("crown_jewels") or []) + (args.crown_jewels or []) or None
    changes = any(given is not None for given in (events, inventory["assets"], imported, crown_jewels))
    with soc_box((args.state_dir or SOC_DIR) if changes else existing_state(args), box_contract(args.contract, args.state_dir)[1]) as box:
        products = box.discover_log_products(events) if events is not None else None
        if imported:
            box.surface.ingest_assets(imported["nodes"], imported["edges"], source=artex_bridge.SOURCE)
        found = box.map_surface(inventory["assets"], inventory.get("edges"), events, crown_jewels)
        folder = box.world.state_dir
    lines = surface_lines(found)
    if products:
        lines += ["", "Seen in the logs but not connected:"] + ([f"  - {question}" for question in products["access_questions"]] or ["  none"])
    lines += ["", f"Written to {os.path.join(folder, surface.SURFACE_DOC)}"] if changes else []
    left_out = imported["skipped"] if imported else []
    lines += [f"note: {len(left_out)} ARTEX asset(s) were left out: {', '.join(sorted({item['type'] for item in left_out}))}"] if left_out else []
    return print_result(args, {**found, "log_products": products, "artex_assets_skipped": left_out}, lines)


def split_words(values):
    return [word for value in values or [] for word in value.split(",") if word]


def seed_lines(found):
    lines = [f"Sweep host: {found['vantage_host']} ({', '.join(found['vantage_ips']) or 'no address found'})"]
    for title, name in (("Candidate networks", "candidate_cidrs"), ("Candidate hosts", "candidate_hosts"), ("Name servers", "nameservers")):
        lines += ["", f"{title}:"] + ([f"  {value}" for value in found[name]] or ["  none"])
    return lines + ["", f"note: {found['notice']}"]


def sweep_lines(found, folder):
    counts = found["finding_counts"]
    lines = [f"{len(found['live_hosts'])} live host(s) of {found['hosts_scanned']} address(es), {found['shadow_host_count']} without confirmed logs, in {found['seconds']:g} s",
             f"Findings: {', '.join(f'{count} {name}' for name, count in counts.items())}"]
    lines += [f"  [{item['severity']}] {item['category']} at {item['asset']}: {item['evidence']}" for item in found["findings"]]
    lines += ["", "Shadow hosts (live, no confirmed logs):"] + ([f"  {item['label']}: {', '.join(item['services'])}" for item in found["shadow_assets"] if item["kind"] == "ip"] or ["  none"])
    lines += ["", *surface_lines(found["surface"]), *(f"note: {note}" for note in found["notes"]), "", f"{len(found['recommended_heals'])} heal(s) drafted, nothing was changed. SOC grade: {found['soc_grade']['grade'] or 'not measured yet'}"]
    return lines + [f"Written to {os.path.join(folder, sweep.SWEEP_DOC)}, {surface.SURFACE_DOC} and {engineer.GRADE_DOC}"]


def cmd_soc_sweep(args):
    if args.seed:
        found = AnalystBox(note=note).sweep_surface(seed_only=True)
        return print_result(args, found, seed_lines(found))
    targets, ports = split_words(args.targets), split_words(args.ports)
    if not targets or not args.authorize_scope:
        raise UsageError("pass --seed to list candidate scopes, or --targets with --authorize-scope once the operator confirmed that scope. No packet was sent")
    if not all(port.isdigit() for port in ports):
        raise UsageError("--ports takes whole numbers, such as 22,80,443")
    given = {"ports": [int(port) for port in ports] or None, "assumed_breach": args.assumed_breach, "timeout": args.timeout, "max_hosts": args.max_hosts, "concurrency": args.concurrency, "crown_jewels": args.crown_jewels}
    sweep.plan_sweep(targets, True, *(given[name] for name in ("ports", "timeout", "max_hosts", "concurrency")))
    with soc_box(args.state_dir or SOC_DIR) as box:
        found = box.sweep_surface(targets, True, **given)
        folder = box.world.state_dir
    return print_result(args, found, sweep_lines(found, folder))


def probe_lines(found):
    lines = [f"{found['service']} [{found['outcome']}] {found['protocol']}: {sweep.service_summary(found) or 'it says nothing'}"]
    for title, place in (("page", found), ("redirect", found["redirect"])):
        page = (place or {}).get("http")
        lines += [f"  {title}: HTTP {page['status_code']} at {page['path']}" + (f", Location: {page['location']}" if page["location"] else "") + (f", clock off by {page['clock_skew_seconds']} s" if page["clock_skew_seconds"] else "")] if page else []
        lines += [f"  [{item['severity']}] {item['category']}: {item['evidence']}" for item in place["findings"]] + [f"  note: {note}" for note in place["notes"]] if place else []
    return lines


def cmd_soc_probe(args):
    if not args.authorize_scope:
        raise UsageError("pass --authorize-scope once the operator confirmed that they own this target or may assess it. No packet was sent")
    with soc_box(existing_state(args)) as box:
        found = box.probe_service(args.target, args.port, True, split_words(args.authorized_targets) or [args.target], args.protocol, args.path, args.method, args.follow_redirect, args.timeout)
    return print_result(args, found, probe_lines(found))


def autopilot_lines(found, folder):
    audited = found["audit"]
    lines = [f"Autopilot: {found['status']} after {found['turns']} turn(s) and {found['probes_run']} probe(s). {found['summary']}".rstrip(),
             f"Baseline: {found['baseline']['live_hosts']} live host(s), {found['baseline']['shadow_hosts']} without confirmed logs, {found['baseline']['findings']} finding(s)", "", "Findings:"]
    lines += [f"  [{item['severity']}] {item['asset']}: {item['title']} ({', '.join(item['evidence_refs'])})" for item in found["semantic_findings"]] or ["  none"]
    lines += ["", "Killed actions:"] + ([f"  {item['rule']}: {item['detail']}" for item in found["violations"]] or ["  none"])
    lines += ["", f"Changes since the last snapshot: {'first snapshot' if found['drift'] is None else 'yes' if found['drift']['has_drift'] else 'none'}", f"Heals drafted: {len(found['heals'])}, nothing was changed",
              f"Canary audit: {audited['sampled']} of {audited['items']} sampled, {audited['audited']} audited, {audited['overturned']} overturned, {audited['queued']} waiting", *(f"note: {note}" for note in found["notes"])]
    return lines + ["", f"SOC grade: {found['soc_grade']['grade'] or 'not measured yet'}", f"Written to {os.path.join(folder, autopilot.REPORT_DOC)}, {autopilot.GRAPH_FILE}, {surface.SURFACE_DOC} and {engineer.GRADE_DOC}"]


def cmd_soc_autopilot(args):
    targets, ports = split_words(args.targets), split_words(args.ports)
    if not targets or not args.authorize_scope:
        raise UsageError("pass --targets with --authorize-scope once the operator confirmed that scope. No packet was sent")
    if not all(port.isdigit() for port in ports):
        raise UsageError("--ports takes whole numbers, such as 22,80,443")
    client, auditor = (autopilot.client_for(resolve_spec(name, args.models, {"base_url": base}), tool) if name else None for name, base, tool in (
        (args.model, args.base_url, "autopilot"), (args.audit_model, None, "canary")))
    with soc_box(args.state_dir or SOC_DIR) as box:
        found = autopilot.run_autopilot(box, targets, True, client=client, goal=args.goal, ports=[int(port) for port in ports] or None, max_turns=args.max_turns, max_probes=args.max_probes, max_violations=args.max_violations,
                                        timeout=args.timeout, concurrency=args.concurrency, crown_jewels=args.crown_jewels, audit_rate=args.audit_rate, audit_client=auditor, audit_delay=args.audit_delay, local_log_paths=args.local_logs)
        folder = box.world.state_dir
    print_result(args, found, autopilot_lines(found, folder))
    return 1 if found["status"] in autopilot.STOPPED_EARLY else 0


def artex_lines(found):
    lines = ["ARTEX purple loop (opted in):"] + [f"  {item['finding_id']} [{item['status']}] {item['title']}" for item in found["assessments"]]
    lines += [f"  {item['finding_id']} [skipped] {item['reason']}" for item in found["skipped"]] + ["", "Recommended heals (drafts, nothing was changed):"]
    lines += [f"  - {item['kind']}: {item['target']}. {item['rationale']}" for item in found["recommended_heals"]] or ["  none"]
    return lines + ["", *surface_lines(found["surface"]), *(f"note: {note}" for note in found["notes"])]


def cmd_soc_artex(args):
    if args.findings:
        raise UsageError("use --findings, or --artex-export and --artex-url, not both")
    artex_bridge.require_opt_in(args.opt_in_purple)
    export = read_document(args.artex_export) if args.artex_export else None
    held = export if isinstance(export, dict) else {}
    given = {"findings": export, "assets": held.get("assets"), "artex_url": args.artex_url, "token_env": args.artex_token_env, "task_id": args.task_id, "evidence_by_finding": held.get("evidence_by_finding"),
             "alerts": read_items(args.alerts, "alerts") if args.alerts else None, "decisions": read_items(args.decisions, "decisions") if args.decisions else None, "opt_in": args.opt_in_purple}
    adapter = load_adapter(args.adapter, options_from(args.adapter_opt)) if args.adapter else None
    with soc_box(args.state_dir or SOC_DIR, box_contract(args.contract, args.state_dir)[1], adapter) as box:
        found = box.import_artex_purple(**given)
        folder = box.world.state_dir
    return print_result(args, found, artex_lines(found) + ["", f"Written to {os.path.join(folder, purple.PURPLE_DOC)} and {surface.SURFACE_DOC}"])


def cmd_soc_purple(args):
    make_adapters_importable()
    if args.artex_export or args.artex_url or args.opt_in_purple:
        return cmd_soc_artex(args)
    if not args.findings:
        raise UsageError("pass --findings, or --artex-export or --artex-url with --opt-in-purple")
    findings = read_items(args.findings, "findings")
    alerts = read_items(args.alerts, "alerts") if args.alerts else None
    decisions = read_items(args.decisions, "decisions") if args.decisions else None
    adapter = load_adapter(args.adapter, options_from(args.adapter_opt)) if args.adapter else None
    with soc_box(args.state_dir or SOC_DIR, box_contract(args.contract, args.state_dir)[1], adapter) as box:
        assessed = [box.assess_purple_finding(finding, finding.get("evidence_queries"), alerts, decisions) for finding in findings]
        summary = box.purple_summary()
        folder = box.world.state_dir
    lines = [summary["markdown"].rstrip()] + [f"note: {item['finding_id']}: {text}" for item in assessed for text in item["notes"]]
    return print_result(args, {"assessments": assessed, "summary": summary}, lines + ["", f"Written to {os.path.join(folder, purple.PURPLE_DOC)}"])


def read_object(path):
    found = json_or_none(sys.stdin.read() if path == "-" else read_optional(path))
    if not isinstance(found, dict):
        raise UsageError(f"{path}: expected one JSON object")
    return found


def proof_lines(proof):
    unit = heal.unit_of(proof)
    return [f"Backtest {proof['backtest_id']}: {'passed' if proof['passed'] else 'FAILED'}", f"  attack {unit} matched: {proof['attack_hits']} of {proof['attack_total']}",
            f"  benign {unit} matched: {proof['benign_hits']} of {proof['benign_total']} (limit {proof['max_fp_rate']:.1%})",
            *(f"  failed: {reason}" for reason in proof["reasons"]), *(f"  note: {warning}" for warning in proof["warnings"])]


def heal_lines(record):
    return [f"{record['heal_id']} [{record['status']}] {record['kind']}: {record['target']}", *(f"  blocked: {reason}" for reason in record["reasons"]),
            *(f"  waiting: {reason}" for reason in record["held_because"] if record["status"] == heal.PENDING), f"  next: {record['next']}"]


def cmd_soc_heal(args):
    if [args.backtest, args.plan, args.verify].count("-") > 1:
        raise UsageError("only one input can be read from stdin")
    wanted = [(name, read_object(path)) for name, path in (("backtest_detection", args.backtest), ("plan_heal", args.plan), ("verify_heal", args.verify)) if path]
    results, lines = {}, []
    with soc_box((args.state_dir or SOC_DIR) if wanted else existing_state(args)) as box:
        for name, given in wanted:
            if name == "plan_heal" and "backtest_detection" in results and given.get("kind") == heal.DEPLOY:
                given.setdefault("backtest", results["backtest_detection"])
            results[name] = OPERATIONS[name].call(box, given)
            lines += proof_lines(results[name]) if name == "backtest_detection" else heal_lines(results[name])
        if args.summary or not wanted:
            results["summary"] = box.heal_summary()
            lines.append(results["summary"]["markdown"].rstrip())
        folder = box.world.state_dir
    lines += ["", f"Written to {os.path.join(folder, heal.HEAL_DOC)}"] if results.keys() & {"plan_heal", "verify_heal"} else []
    print_result(args, results, lines)
    refused = any(record.get("status") in (heal.BLOCKED, heal.PENDING, heal.ROLLBACK_REQUIRED) for record in results.values())
    return 1 if refused or not results.get("backtest_detection", {"passed": True})["passed"] else 0


def grade_lines(grade):
    return [f"SOC grade: {grade['grade']} ({grade['score']:.0f} of 100), {grade['measured']} of {len(grade['pillars'])} pillars measured",
            *(f"  {item['grade'] or '-'} {item['title']}: {item['note']}" for item in grade["pillars"])]


def validation_lines(found):
    marks = {True: "pass", False: "FAIL", None: "not run"}
    return [f"{found['rule_id']}: {'passed' if found['passed'] else 'FAILED'}, grade {found['grade']}", *(f"  {marks[item['passed']]:<8}{name}: {item['detail']}" for name, item in found["checks"].items()),
            *(f"  fix: {advice}" for advice in found["recommendations"])]


def tuning_lines(found):
    lines = [f"{found['rule_id']}: {found['status']}, {found['fp_hits']} false positive(s) and {found['tp_hits']} known attack hit(s) before"]
    for number, item in enumerate(found["suggestions"], 1):
        change = f"exclude {item['exclusion']}" if item["exclusion"] else f"count per {', '.join(item['group_by'])}, fire at {item['threshold']}"
        lines += [f"  {number}. {change}", f"     noise -{item['noise_reduction_pct']:.0f}% ({item['before_fp_hits']} to {item['after_fp_hits']}), "
                  f"attacks kept: {'not measured' if item['tp_preserved'] is None else format(item['tp_preserved'], '.0f') + '%'}, evasion safety: {item['evasion_safety']['level']}",
                  f"     query: {item['tuned_query']}", f"     heal plan: {'ready to submit' if item['heal_plan'] else item['heal_plan_withheld']}"]
    return lines + ([f"  {found['reason']}"] if found["reason"] else [])


def rule_case(path):
    found = read_object(path)
    return found if isinstance(found.get("rule"), (dict, str)) else {"rule": found}


def cmd_soc_engineer(args):
    given = {name: read_items(path, name) if path else None for name, path in (
        ("rules", args.rules), ("sources", args.sources), ("events", args.events), ("alerts", args.alerts), ("decisions", args.decisions), ("fp_rows", args.fp_rows), ("tp_rows", args.tp_rows),
        ("benign_rows", args.benign_rows))}
    if not (args.rules or args.validate_rule or args.tune_rule or args.siem_health):
        raise UsageError("choose at least one of --rules, --validate-rule, --tune-rule or --siem-health")
    results, lines, documents = {}, [], []
    with soc_box(args.state_dir or SOC_DIR, box_contract(args.contract, args.state_dir)[1]) as box:
        def run(name, **arguments):
            results[name] = OPERATIONS[name].call(box, {key: value for key, value in arguments.items() if value is not None})
            return results[name]
        if args.siem_health:
            found = run("audit_siem_health", sources=given["sources"], events=given["events"], rules=given["rules"], as_of=args.as_of)
            lines += [found["markdown"].rstrip(), ""]
            documents.append(found["saved_in"])
        if args.rules:
            active = [item["name"] for item in given["sources"] if item.get("name") and item.get("enabled") is not False] if given["sources"] else None
            found = run("audit_rules", rules=given["rules"], alerts=given["alerts"], decisions=given["decisions"], events=given["events"], active_sources=active)
            lines += [found["markdown"].rstrip(), ""]
            documents.append(found["saved_in"])
        if args.validate_rule:
            seen = sorted({field for row in given["events"] or () for field in flatten(row)}) or None
            lines += validation_lines(run("validate_rule", **{"schema_fields": seen, "attack_rows": given["tp_rows"], "benign_rows": given["benign_rows"], **rule_case(args.validate_rule)})) + [""]
        if args.tune_rule:
            rows = {name: given[name] for name in ("fp_rows", "tp_rows", "benign_rows") if given[name] is not None}
            lines += tuning_lines(run("suggest_rule_tuning", **{**rows, **rule_case(args.tune_rule)})) + [""]
        if documents:
            lines += [*grade_lines(box.soc_grade()), "", f"Written to {', '.join(documents)}"]
    print_result(args, results, lines)
    failed = results.get("validate_rule", {"passed": True})["passed"] is False or results.get("suggest_rule_tuning", {"suggestions": True})["suggestions"] == []
    return 1 if failed else 0


def cmd_validate(args):
    problems, notes = [], []
    raw = read_jsonl(args.alerts)
    leaks = Counter(k for a in raw for k in strip_leaks(a)[1])
    if leaks:
        problems.append(f"alerts carry resolution/disposition fields that leak the answer (replay strips them, but fix the export): {dict(leaks)}")
    try:
        alerts, _ = load_alerts(args.alerts)
    except ValueError as error:
        print(f"ERROR: {error}")
        return 1
    missing_entities = [a["alert_id"] for a in alerts if not a.get("entities")]
    if missing_entities:
        problems.append(f"{len(missing_entities)} alert(s) have no entities map; the investigator has nothing to pivot on: {missing_entities[:5]}")
    truth = scorer.load_truth(args.truth) if args.truth else {}
    if truth:
        ids = {str(a["alert_id"]) for a in alerts}
        if ids - set(truth):
            problems.append(f"{len(ids - set(truth))} alert(s) have no truth: {sorted(ids - set(truth))[:5]}")
        if set(truth) - ids:
            notes.append(f"{len(set(truth) - ids)} truth row(s) match no alert")
        by_module = Counter((a.get("module"), truth.get(str(a["alert_id"]), {}).get("label")) for a in alerts)
        for module in sorted({m for m, _ in by_module}):
            mal, ben = by_module[(module, "malicious")], by_module[(module, "benign")]
            notes.append(f"module {module}: {mal} malicious, {ben} benign")
            if not mal or not ben:
                notes.append(f"  module {module} has only one class; its miss or auto-close rate cannot be measured")
        for alert in alerts:
            text = json.dumps({k: v for k, v in alert.items() if k not in ("entities",)})
            hit = DISPOSITION_LANGUAGE.search(text)
            if hit:
                problems.append(f"{alert['alert_id']}: alert text contains disposition language {hit.group(0)!r}")
    if args.events:
        events = []
        for event in read_jsonl(args.events):
            stamp = event.get("@timestamp") or event.get("timestamp")
            values = {str(v).lower() for v in leaf_values(event)}
            events.append((parse_time(stamp) if stamp else None, values))
        for alert in alerts:
            alert_time, as_of = as_of_for(alert, args.window)
            entities = {str(v).lower() for v in leaf_values(alert.get("entities") or {})}
            later = sum(1 for moment, values in events if moment and moment > as_of and values & entities)
            if later:
                notes.append(f"{alert['alert_id']}: {later} event(s) on its entities fall after as_of {iso(as_of)}; the clamp hides them from the agent")
    for note in notes:
        print(f"note: {note}")
    for problem in problems:
        print(f"PROBLEM: {problem}")
    print(f"{len(alerts)} alerts checked: {len(problems)} problem(s)")
    return 1 if problems else 0


def cmd_schema(args):
    make_adapters_importable()
    adapter = load_adapter(args.adapter, options_from(args.adapter_opt))
    schema = adapter.discover_schema()
    print(json.dumps(schema, indent=1, default=str) if schema is not None else f"{type(adapter).__name__} does not implement discover_schema()")
    return 0


def cmd_mutate(args):
    variants = None
    if args.variants is not None:
        variants = split_list(args.variants)
        if not variants:
            raise UsageError(f"--variants is empty: use {', '.join(mutate.MUTATORS)}")
    summary = mutate.mutate(args.alerts, args.truth, args.events, args.out, args.contract, args.count, args.per_source, variants, args.seed,
                            args.include_originals, args.force)
    print(json.dumps({"out": args.out, **summary}, indent=1) if args.json else mutate.render(summary, args.out))
    return 0


ADAPTER_HELP = ("mock | jsonl:<events.jsonl> | cmd:<shell command> | splunk, sentinel, elastic or logscale (URL and token from the environment, "
                "or splunk:https://...) | <module>:<Class>")


def cmd_doctor(args):
    report = doctor.examine(sorted(os.environ))
    print(json.dumps(report, indent=1) if args.json else doctor.render(report))
    return 0 if report["ok"] else 1


def program_name():
    called = os.path.splitext(os.path.basename(sys.argv[0]))[0]
    return called if called in SCRIPTS else MODULE_COMMAND


def build_parser():
    parser = argparse.ArgumentParser(prog=program_name(), description="Shadow-replay an analyst agent over historical alerts and score it.")
    sub = parser.add_subparsers(dest="command", required=True)

    def scoring(p):
        p.add_argument("--w-miss", type=float, default=20)
        p.add_argument("--human-minutes", type=float, default=15)
        add_thresholds(p)

    def siem(p):
        p.add_argument("--adapter", required=True, help=ADAPTER_HELP)
        p.add_argument("--adapter-opt", action="append", help="key=value passed to the adapter constructor (repeatable)")

    def gate_settings(p, floor="0.0"):
        p.add_argument("--min-confidence", type=float, help=f"gates: refuse a close below this confidence (default {floor})")
        p.add_argument("--require-raw-rows", action=argparse.BooleanOptionalAction, default=True,
                       help="gates: a close needs at least one whole raw record, not only counts (default on)")
        p.add_argument("--require-subject-event", action="store_true",
                       help="gates: a close needs the alert's own event (event_ids) among the retrieved raw rows (default off)")

    def verification(p):
        p.add_argument("--verify", choices=MODES, default=None,
                       help="autonomous (default): trust the investigator, integrity check only; pair it with the delayed audit (--audit-rate or the audit command). "
                            "gated: integrity plus deterministic close gates that need no model (harness/gates.py). "
                            "policy: integrity plus --policy guardrails (the default when --policy is given); skeptic: an inline verifier agent must confirm every close")
        p.add_argument("--skeptic-model", help="profile or provider:model for the verifier; default the profile's skeptic_model, else --model")
        p.add_argument("--skeptic-prompt", default=DEFAULT_SKEPTIC_PROMPT)
        p.add_argument("--skeptic-max-tokens", type=int)
        gate_settings(p)
        p.add_argument("--gates", action="store_true", help="also run the deterministic close gates with another --verify mode, such as skeptic")
        p.add_argument("--max-followups", type=int, default=1, help="verifier follow-up questions per alert (each adds up to 3 investigator replies)")
        p.add_argument("--policy", help="org guardrails YAML (config/policy.yaml); used by --verify policy, optional with gated and skeptic")
        p.add_argument("--min-successful-queries", type=int, help="integrity: successful queries a close needs (default 1)")

    def investigator_model(p):
        p.add_argument("--model", default="mock", help="profile in --models, or provider:model (openai, anthropic, bedrock, gemini, cli, mock)")
        p.add_argument("--models", default=DEFAULT_MODELS)
        p.add_argument("--base-url")
        p.add_argument("--max-tokens", type=int)

    def staged_engine(p):
        p.add_argument("--judge-model", help="staged: profile or provider:model for the judge; default --model")
        p.add_argument("--investigator-prompt", default=DEFAULT_INVESTIGATOR_PROMPT)
        p.add_argument("--judge-prompt", default=DEFAULT_JUDGE_PROMPT)
        p.add_argument("--max-investigator-turns", type=int, default=10, help="staged: investigator replies before the first judgement (default 10)")
        p.add_argument("--followup-turns", type=int, default=4, help="staged: investigator replies per follow-up search (default 4)")
        p.add_argument("--max-evidence-rounds", type=int, default=2, help="staged: judge rounds; each but the last may send missing evidence back to the investigator (default 2)")

    p = sub.add_parser("replay", help="investigate every alert and record the trace")
    p.add_argument("--alerts", required=True)
    p.add_argument("--truth")
    siem(p)
    p.add_argument("--contract", default=DEFAULT_CONTRACT, help="default config/adapter_contract.md")
    p.add_argument("--prompt", default=DEFAULT_PROMPT)
    verification(p)
    investigator_model(p)
    p.add_argument("--max-turns", type=int, default=24, help="anti-loop ceiling on agent replies including verdict (default 24)")
    p.add_argument("--window", default="90m", help="as_of = alert time + window")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--split", choices=("all", "dev", "holdout"), default="all")
    p.add_argument("--holdout-frac", type=float, default=0.3)
    p.add_argument("--salt", default="analyst-harness")
    p.add_argument("--limit", type=int)
    p.add_argument("--ids")
    p.add_argument("--strip-field", action="append", default=[])
    p.add_argument("--out")
    p.add_argument("--force", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--audit-rate", type=float, help="after the replay, retroactively audit this random fraction of closed alerts (e.g. 0.20); off by default")
    p.add_argument("--audit-delay", default=audit.DEFAULT_DELAY, help="audit clock = alert time + this (default 6h)")
    p.add_argument("--audit-model", help="auditor profile; default --model. Use a different, stronger model family in production")
    p.add_argument("--audit-max-turns", type=int, default=audit.DEFAULT_TURNS)
    p.add_argument("--audit-max-tokens", type=int)
    p.add_argument("--audit-seed", default=audit.DEFAULT_SEED)
    p.add_argument("--audit-prompt", default=DEFAULT_AUDIT_PROMPT)
    p.add_argument("--audit-exclude-actions", help="comma-separated actions hidden from the auditor after the initial close (benchmark IR records)")
    p.add_argument("--audit-exclude-field", default=audit.DEFAULT_EXCLUDE_FIELD)
    p.add_argument("--engine", choices=["react", "staged"], default="react",
                   help="react (default): one investigator agent in a query loop. staged: an evidence investigator searches the SIEM, then a clean-context 4-way judge decides from the dossier")
    staged_engine(p)
    scoring(p)
    p.set_defaults(func=cmd_replay)

    p = sub.add_parser("audit", help="delayed deep re-audit of a sample of a run's closed alerts on a later clock")
    p.add_argument("run_dir")
    p.add_argument("--adapter", help="default: the adapter the run used")
    p.add_argument("--adapter-opt", action="append")
    p.add_argument("--contract", help="default: the contract the run used")
    p.add_argument("--prompt", default=DEFAULT_AUDIT_PROMPT)
    p.add_argument("--model", help="auditor profile; default the triage model. Use a different, stronger model family in production")
    p.add_argument("--models", default=DEFAULT_MODELS)
    p.add_argument("--max-tokens", type=int)
    p.add_argument("--sample-rate", type=float, default=audit.DEFAULT_RATE, help="random fraction of closed alerts to audit (default 0.20; 1.0 audits all)")
    p.add_argument("--delay", default=audit.DEFAULT_DELAY, help="audit clock = alert time + delay (default 6h)")
    p.add_argument("--max-turns", type=int, default=audit.DEFAULT_TURNS)
    p.add_argument("--seed", default=audit.DEFAULT_SEED, help="sampling seed: same seed, same sample")
    p.add_argument("--exclude-actions", help="comma-separated action values hidden after the initial close clock (benchmark IR records)")
    p.add_argument("--exclude-field", default=audit.DEFAULT_EXCLUDE_FIELD)
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--truth")
    p.add_argument("--out", help="default <run_dir>/audit")
    p.add_argument("--force", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("score", help="KPIs for a run")
    p.add_argument("run_dir")
    p.add_argument("--truth")
    p.add_argument("--json", action="store_true")
    p.add_argument("--format", choices=scorer.FORMATS, default="text")
    p.add_argument("--no-write", action="store_true")
    p.add_argument("--audit", help="an audit directory to score with the run (or pass the audit directory as run_dir)")
    scoring(p)
    p.set_defaults(func=cmd_score)

    p = sub.add_parser("compare", help="KPIs for several runs side by side")
    p.add_argument("run_dirs", nargs="+")
    p.add_argument("--truth")
    p.add_argument("--format", choices=scorer.FORMATS, default="text")
    scoring(p)
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("show", help="print one alert's trace")
    p.add_argument("run_dir")
    p.add_argument("alert_id")
    p.add_argument("--full", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("check-policy", help="replay org guardrails offline on a recorded run")
    p.add_argument("run_dir")
    p.add_argument("--policy", default=DEFAULT_POLICY)
    p.add_argument("--truth")
    p.add_argument("--write", help="write the policy-replayed run to this directory")
    p.add_argument("--format", choices=scorer.FORMATS, default="text")
    scoring(p)
    p.set_defaults(func=cmd_check_policy)

    p = sub.add_parser("check-gates", help="replay the deterministic close gates offline on a recorded run")
    p.add_argument("run_dir")
    p.add_argument("--contract", help="default: the contract the run used")
    p.add_argument("--policy", help="org guardrails YAML; only its domain lists are read here (check-policy replays the rest)")
    gate_settings(p)
    p.add_argument("--min-successful-queries", type=int, help="successful queries a close needs (default 1)")
    p.add_argument("--truth")
    p.add_argument("--write", help="write the gate-replayed run to this directory")
    p.add_argument("--format", choices=scorer.FORMATS, default="text")
    scoring(p)
    p.set_defaults(func=cmd_check_gates)

    p = sub.add_parser("validate", help="check an export for leakage and coverage before replaying")
    p.add_argument("--alerts", required=True)
    p.add_argument("--truth")
    p.add_argument("--events")
    p.add_argument("--window", default="90m")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("mutate", help="generate attacks and hard benign twins from a labelled corpus, in its own schema")
    p.add_argument("--alerts", required=True)
    p.add_argument("--truth", required=True)
    p.add_argument("--events", required=True)
    p.add_argument("--contract", help="adapter contract; names the own domain, the shared-key fields and hosts or accounts to leave unrenamed")
    p.add_argument("--out", required=True, help=f"directory for {', '.join(mutate.OUTPUTS)}")
    size = p.add_mutually_exclusive_group()
    size.add_argument("--count", type=int, help=f"mutants to generate, originals not counted (default {mutate.DEFAULT_COUNT})")
    size.add_argument("--per-source", "--multiplier", type=int, dest="per_source", help="mutants per source alert on average, instead of --count")
    p.add_argument("--variants", help=f"comma-separated subset of {', '.join(mutate.MUTATORS)}")
    p.add_argument("--seed", type=int, default=mutate.DEFAULT_SEED, help=f"same inputs and seed, same bytes (default {mutate.DEFAULT_SEED})")
    p.add_argument("--include-originals", action="store_true", help="also copy the source alerts, truth and events, unchanged")
    p.add_argument("--force", action="store_true", help="overwrite existing files in --out")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_mutate)

    p = sub.add_parser("schema", help="print what an adapter can discover about its data")
    siem(p)
    p.set_defaults(func=cmd_schema)

    p = sub.add_parser("probe", help="check that an adapter works, and draft its contract")
    siem(p)
    p.add_argument("--contract", help="also run this contract's Example query")
    p.add_argument("--sample-query", help="a read-only query to run over the window, to see real rows")
    p.add_argument("--window", default="24h", help="look back this far from now (default 24h)")
    p.add_argument("--write-contract", help="write a draft contract, schema facts only, to this path")
    p.add_argument("--force", action="store_true", help="overwrite an existing --write-contract file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("triage", help="decide live alerts and print one Decision JSON per alert")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--alert", help="one alert as JSON, or - for JSON or JSONL on stdin")
    source.add_argument("--alerts", help="a JSONL file of alerts")
    siem(p)
    p.add_argument("--contract", default=DEFAULT_CONTRACT, help="default config/adapter_contract.md")
    verification(p)
    investigator_model(p)
    staged_engine(p)
    p.add_argument("--window", default="now", help='investigation clock: "now" (default), or alert time + a duration such as 90m')
    p.add_argument("--workers", type=int, default=4, help="alerts triaged at once (default 4)")
    p.add_argument("--trace-dir", help="append full traces here; the audit and show commands read this directory")
    p.add_argument("--audit-queue", help="append auto-closed cases to this JSONL file for a delayed audit")
    p.add_argument("--on-decision", help="shell command run once per decision, with the Decision JSON on stdin")
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("gate", help="test one proposed decision against the close gates: JSON in, JSON out, no model and no SIEM access")
    p.add_argument("input", nargs="?", default="-", help='file with {"alert": {...}, "queries": [{"query": "...", "rows": [...]}], '
                                                         '"proposal": {"verdict": "...", "confidence": 0.9, "reason": "... [Q1]"}}; default: stdin')
    p.add_argument("--contract", help="default config/adapter_contract.md, then .soc-box/adapter-contract.md, when one exists; a contract inside the input wins")
    p.add_argument("--policy", help="org guardrails YAML, applied after the gates")
    gate_settings(p, f"{MIN_CONFIDENCE:.2f}")
    p.add_argument("--min-successful-queries", type=int, help="successful queries a close needs (default 1)")
    p.add_argument("--window", default="now", help='investigation clock when the input has no as_of: "now" (default), or alert time + a duration')
    p.set_defaults(func=cmd_gate)

    def box_server(p):
        p.add_argument("--adapter", help=f"optional SIEM connection for query_siem; without it, agents search with their own tools. {ADAPTER_HELP}")
        p.add_argument("--adapter-opt", action="append", help="key=value passed to the adapter constructor (repeatable)")
        p.add_argument("--contract", help="default config/adapter_contract.md, then .soc-box/adapter-contract.md, when one exists; agents can also set one")
        source = p.add_mutually_exclusive_group()
        source.add_argument("--alerts", help="a JSONL file of alerts for list_alerts, read again on each call")
        source.add_argument("--poll-cmd", help="shell command that prints open alerts for list_alerts")
        verification(p)
        investigator_model(p)
        staged_engine(p)
        p.set_defaults(model=None)
        p.add_argument("--window", default="now", help='investigation clock: "now" (default), or alert time + a duration such as 90m')
        p.add_argument("--state-dir", help="keep decisions, traces and the audit queue here; decided alerts stay decided after a restart")
        p.add_argument("--on-decision", help="shell command run once per decision, with the Decision JSON on stdin")
        p.add_argument("--audit-rate", type=float, default=audit.DEFAULT_RATE, help="fraction of auto-closes marked for a delayed audit (default 0.20)")
        p.add_argument("--audit-delay", default=audit.DEFAULT_DELAY, help="audit clock = triage clock + this (default 6h)")
        p.add_argument("--max-autonomy-tier", type=int, choices=(0, 1, 2), help="hard ceiling on autonomy_tier that agents cannot raise above (0, 1 or 2)")

    p = sub.add_parser("mcp", help="serve the box to an MCP client over stdio (--verify gated and a 0.80 confidence floor by default)")
    box_server(p)
    p.set_defaults(func=cmd_mcp)

    p = sub.add_parser("serve", help="serve the box over HTTP with an OpenAPI 3.1 description (same defaults as mcp)")
    box_server(p)
    p.add_argument("--host", default="127.0.0.1", help="default 127.0.0.1; any other address needs --token-env")
    p.add_argument("--port", type=int, default=8787, help="default 8787; 0 picks a free port")
    p.add_argument("--token-env", help="name of the environment variable that holds the bearer token clients must send")
    p.add_argument("--public-url", help="the URL clients use, for the OpenAPI servers entry, when behind a proxy or tunnel")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("doctor", help="check this installation in about a second: files, close gates, OpenAPI, MCP and discovery; no network, nothing written; exit 0 only when every check passes")
    p.add_argument("--json", action="store_true", help="print the full report as JSON")
    p.set_defaults(func=cmd_doctor)

    actions = sub.add_parser("soc", help="run the proactive SOC jobs: discover, surface, sweep, probe, autopilot, correlate, hunts, purple, heal, engineer").add_subparsers(dest="soc_action", required=True)

    def soc_action(name, func, help_text, state_help):
        p = actions.add_parser(name, help=help_text)
        p.add_argument("--state-dir", help=state_help)
        p.add_argument("--json", action="store_true", help="print the full result as JSON")
        p.set_defaults(func=func)
        return p
    writes, reads = f"where the world model and its Markdown files are kept (default {SOC_DIR})", f"read the world model from here (default {SOC_DIR} when it exists)"

    p = soc_action("discover", cmd_soc_discover, "find the security stack, audit permissions and print the unlock menu", writes)
    p.add_argument("--signals", nargs="*", help="software, log sources or products seen here; on a Linux host, journalctl, ss, systemctl or a /var/log file that you could read counts as read access")
    p.add_argument("--tools", help='JSON file of attached tools: a list, or an MCP tools/list result {"tools": [...]}')
    p.add_argument("--scopes", nargs="*", help="API scopes, roles or permissions the agent holds")
    p.add_argument("--os-groups", nargs="*", help="groups of the agent's own user on this host: --os-groups $(id -nG)")
    p.add_argument("--sudo-nopasswd", action=argparse.BooleanOptionalAction, help="whether sudo runs commands for this user without a password")
    p.add_argument("--no-env", action="store_true", help="do not look at environment variable names (values are never read)")

    p = soc_action("surface", cmd_soc_surface, "map exposed entry points, attack paths to crown jewels and the hops nobody would see", writes)
    p.add_argument("--events", help="JSON or JSONL raw log events; also searched for products that are not connected")
    p.add_argument("--assets", help='JSON list of assets, or {"assets": [...], "edges": [...], "crown_jewels": [...]}')
    p.add_argument("--artex-assets", help="JSON answer of ARTEX GET /api/assets")
    p.add_argument("--crown-jewels", nargs="*", help="exact names of the systems and accounts that matter most; those in the world model count too")
    p.add_argument("--contract", help="default config/adapter_contract.md, then .soc-box/adapter-contract.md, when one exists")

    p = soc_action("sweep", cmd_soc_sweep, "find live hosts, weak settings and hosts without logs in a scope you are authorized to assess; read-only; exit 2 without --seed, or --targets with --authorize-scope", writes)
    p.add_argument("--seed", action="store_true", help="list candidate scopes from this machine's routes, neighbors and resolvers; sends nothing and saves nothing")
    p.add_argument("--targets", nargs="*", help="IP addresses, host names or CIDRs, separated by spaces or commas")
    p.add_argument("--authorize-scope", action="store_true", help="the operator owns these targets or may assess them")
    p.add_argument("--ports", nargs="*", help=f"TCP ports, separated by spaces or commas; at most {sweep.PORT_CEILING} (default {len(sweep.DEFAULT_PORTS)} common ones)")
    p.add_argument("--assumed-breach", action=argparse.BooleanOptionalAction, default=True, help="also map attack paths that start at this machine (default on)")
    p.add_argument("--timeout", type=float, default=sweep.DEFAULT_TIMEOUT, help=f"seconds to wait for each answer, 0.1 to 5 (default {sweep.DEFAULT_TIMEOUT})")
    p.add_argument("--max-hosts", type=int, default=sweep.DEFAULT_HOSTS, help=f"most addresses in one sweep (default {sweep.DEFAULT_HOSTS}, at most {sweep.HOST_CEILING})")
    p.add_argument("--concurrency", type=int, default=sweep.DEFAULT_CONCURRENCY, help=f"connections at once (default {sweep.DEFAULT_CONCURRENCY}, at most {sweep.CONCURRENCY_CEILING})")
    p.add_argument("--crown-jewels", nargs="*", help="exact names or addresses that matter most; those in the world model count too")

    p = soc_action("probe", cmd_soc_probe, "take one closer read-only look at one service you are authorized to assess; exit 2 without --authorize-scope or when a boundary refuses it", f"where killed actions are logged (default {SOC_DIR} when it exists)")
    p.add_argument("--target", required=True, help="one IP address or host name")
    p.add_argument("--port", required=True, type=int)
    p.add_argument("--authorize-scope", action="store_true", help="the operator owns this target or may assess it")
    p.add_argument("--authorized-targets", nargs="*", help="the confirmed scope, when it is not just --target: IP addresses, host names or CIDRs")
    p.add_argument("--protocol", choices=sweep.PROTOCOLS, default=sweep.AUTO, help="auto picks by port; banner only listens (default auto)")
    p.add_argument("--path", default="/", help="page to read over http or https (default /)")
    p.add_argument("--method", default="GET", help="GET, HEAD or OPTIONS (default GET)")
    p.add_argument("--follow-redirect", action="store_true", help="follow one redirect, only to the same host")
    p.add_argument("--timeout", type=float, default=sweep.PROBE_TIMEOUT, help=f"seconds to wait for each answer, 0.1 to 5 (default {sweep.PROBE_TIMEOUT})")

    p = soc_action("autopilot", cmd_soc_autopilot, "sweep an authorized scope, then let a model explore it read-only inside software-enforced boundaries, and audit a sample of its findings; exit 1 when the circuit breaker or the model stopped it", writes)
    p.add_argument("--targets", nargs="*", help="IP addresses, host names or CIDRs, separated by spaces or commas")
    p.add_argument("--authorize-scope", action="store_true", help="the operator owns these targets or may assess them")
    p.add_argument("--model", help="profile in --models, or provider:model; without it only the baseline sweep runs")
    p.add_argument("--models", default=DEFAULT_MODELS)
    p.add_argument("--base-url")
    p.add_argument("--goal", help="what to look for; default: explain what the baseline sweep could not")
    p.add_argument("--ports", nargs="*", help="TCP ports of the baseline sweep, separated by spaces or commas")
    p.add_argument("--max-turns", type=int, default=25, help="most model turns, at most 200 (default 25)")
    p.add_argument("--max-probes", type=int, default=60, help="most adaptive probes after the sweep, at most 500 (default 60)")
    p.add_argument("--max-violations", type=int, default=3, help="killed actions that end the run, 1 to 20 (default 3)")
    p.add_argument("--audit-rate", type=float, default=0.10, help="share of findings and closed cases that get a second look (default 0.10)")
    p.add_argument("--audit-model", help="auditor profile; default --model. Use a different, stronger model family")
    p.add_argument("--audit-delay", default="6h", help="when a sampled item is due for its second look if no model can take it now (default 6h)")
    p.add_argument("--crown-jewels", nargs="*", help="exact names or addresses that matter most; those in the world model count too")
    p.add_argument("--local-logs", nargs="*", help="log files the model may search, read-only, such as /var/log/auth.log; matching lines are sent to the model (default none)")
    p.add_argument("--timeout", type=float, default=1.5, help="seconds to wait for each answer, 0.1 to 5 (default 1.5)")
    p.add_argument("--concurrency", type=int, default=sweep.DEFAULT_CONCURRENCY, help=f"connections at once in the sweep (default {sweep.DEFAULT_CONCURRENCY}, at most {sweep.CONCURRENCY_CEILING})")

    p = soc_action("correlate", cmd_soc_correlate, "group related alerts into incidents", reads)
    p.add_argument("--alerts", required=True, help="JSON or JSONL alerts, or - for stdin")
    p.add_argument("--window", default="4h", help="longest gap between two linked alerts (default 4h)")

    p = soc_action("hunts", cmd_soc_hunts, "plan threat hunts with this environment's field names", reads)
    p.add_argument("--contract", help="default config/adapter_contract.md, then .soc-box/adapter-contract.md, when one exists")
    p.add_argument("--focus", nargs="*", help="hunt ids or words from their titles")

    p = soc_action("purple", cmd_soc_purple, "check authorized pentest findings against logs, alerts and triage", writes)
    p.add_argument("--findings", help="JSON or JSONL findings, or - for stdin; each may carry its own evidence_queries")
    p.add_argument("--artex-export", help="JSON export of ARTEX findings, optionally with assets and evidence_by_finding; needs --opt-in-purple")
    p.add_argument("--artex-url", help="read findings and assets from this ARTEX server with GET requests; needs --opt-in-purple")
    p.add_argument("--artex-token-env", default=artex_bridge.TOKEN_ENV, metavar="NAME", help="environment variable with the read-only ARTEX token; its name must contain ARTEX (default ARTEX_TOKEN)")
    p.add_argument("--task-id", help="optional ARTEX task_id filter when reading findings and assets from --artex-url")
    p.add_argument("--opt-in-purple", action="store_true", help="the operator agreed to run the ARTEX purple loop; it never starts a scan or a retest")
    p.add_argument("--alerts", help="JSON or JSONL alerts from the test window")
    p.add_argument("--decisions", help="Decision JSON lines from triage, such as decisions.jsonl")
    p.add_argument("--adapter", help=f"search the SIEM for each finding. {ADAPTER_HELP}")
    p.add_argument("--adapter-opt", action="append", help="key=value passed to the adapter constructor (repeatable)")
    p.add_argument("--contract", help="default config/adapter_contract.md, then .soc-box/adapter-contract.md, when one exists")

    p = soc_action("heal", cmd_soc_heal, "backtest a rule, plan a heal through the safety gates, record its retest, or print the healing report; exit 0 only when nothing is refused or waiting for a person", writes)
    p.add_argument("--backtest", help="JSON object with rule_query, attack_rows, benign_rows and optionally max_fp_rate, group_by, distinct_field and threshold, or - for stdin")
    p.add_argument("--plan", help="JSON object with kind, target, rationale, action_payload, evidence_refs and rollback; with --backtest it uses that result as its proof")
    p.add_argument("--verify", help="JSON object with heal_id and post_check (before_state, after_state, retest_passed, approved_by, rolled_back)")
    p.add_argument("--summary", action="store_true", help="print the healing report (default when no file is given)")

    p = soc_action("engineer", cmd_soc_engineer, "grade detection rules, validate or tune one rule, and check the SIEM pipeline; exit 1 when a rule fails validation or no safe tuning exists", writes)
    p.add_argument("--rules", help="JSON or JSONL detection rules to grade; with --siem-health, also the rules a broken field would affect")
    p.add_argument("--validate-rule", help='JSON rule, or {"rule": {...}, "attack_rows": [...], "benign_rows": [...]}, for the five checks')
    p.add_argument("--tune-rule", help="JSON rule to make quieter without losing a known attack; needs --fp-rows")
    p.add_argument("--fp-rows", help="JSON or JSONL raw events behind the false positives")
    p.add_argument("--tp-rows", help="JSON or JSONL raw events of known attacks: every one must still match")
    p.add_argument("--benign-rows", help="JSON or JSONL raw events from ordinary days, to measure the false-positive rate")
    p.add_argument("--siem-health", action="store_true", help="check the log pipeline; needs --sources, --events or both")
    p.add_argument("--sources", help="JSON or JSONL log sources: name, enabled, last_event, daily_events, baseline_daily_events, expected, cadence (continuous or event_driven)")
    p.add_argument("--events", help="JSON or JSONL raw sample events")
    p.add_argument("--alerts", help="JSON or JSONL alerts, to measure how noisy each rule is")
    p.add_argument("--decisions", help="Decision JSON lines from triage, such as decisions.jsonl")
    p.add_argument("--contract", help="default config/adapter_contract.md, then .soc-box/adapter-contract.md, when one exists")
    p.add_argument("--as-of", help="the time to judge silent and late logs from, ISO-8601 UTC (default now)")

    p = sub.add_parser("watch", help="poll for new alerts around the clock, triage each once, and run due delayed audits")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--poll-cmd", help='shell command run each tick; prints new alerts as a JSON list, {"alerts": [...]} or JSONL. '
                                           "$WATCH_SINCE holds the latest alert time seen (unset on the first run)")
    source.add_argument("--alerts", help="a JSONL file of alerts, read again each tick")
    siem(p)
    p.add_argument("--contract", default=DEFAULT_CONTRACT, help="default config/adapter_contract.md")
    verification(p)
    investigator_model(p)
    staged_engine(p)
    p.add_argument("--window", default="now", help='investigation clock: "now" (default), or alert time + a duration such as 90m')
    p.add_argument("--workers", type=int, default=4, help="alerts triaged, or closes audited, at once (default 4)")
    p.add_argument("--on-decision", help="shell command run once per new alert, with the Decision JSON on stdin")
    p.add_argument("--state-dir", default=os.path.join("runs", "watch"), help="plain files that survive a restart: seen alerts, decisions, traces, audits (default runs/watch)")
    p.add_argument("--interval", default="30s", help="time from the start of one tick to the start of the next (default 30s)")
    p.add_argument("--max-ticks", type=int, help="stop after this many ticks; default: run until stopped")
    p.add_argument("--once", action="store_true", help="one tick, for cron; exit 1 if the poll failed")
    p.add_argument("--audit-rate", type=float, default=0.0, help="fraction of auto-closes audited later (default 0.0; 0.20 is a good start)")
    p.add_argument("--audit-delay", default=audit.DEFAULT_DELAY, help="audit clock = triage clock + this (default 6h)")
    p.add_argument("--audit-model", help="auditor profile; default --model. Use a different, stronger model family")
    p.add_argument("--audit-prompt", default=DEFAULT_AUDIT_PROMPT)
    p.add_argument("--audit-max-turns", type=int, default=audit.DEFAULT_TURNS)
    p.add_argument("--audit-max-tokens", type=int)
    p.add_argument("--audit-seed", default=audit.DEFAULT_SEED)
    p.add_argument("--audit-exclude-actions", help="comma-separated actions hidden from the auditor after the initial close (replayed data only)")
    p.add_argument("--audit-exclude-field", default=audit.DEFAULT_EXCLUDE_FIELD)
    p.set_defaults(func=cmd_watch)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (UsageError, AdapterError, BackendError, PolicyConfigError, IntegrityConfigError, GateConfigError, audit.AuditError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
