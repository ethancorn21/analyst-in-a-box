import argparse
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone

from . import audit, scorer
from .adapter import AdapterError, load_adapter
from .clock import iso, parse_time
from .integrity import IntegrityConfigError, integrity_config
from .models import BackendError, audit_spec, make_client, resolve_spec, skeptic_spec, stage_spec
from .policy import PolicyConfigError, evaluate as evaluate_policy, ignored_keys, leaf_values, load_policy, policy_hash
from .runner import as_of_for, load_alerts, read_jsonl, replay, select_split, sha256_text, strip_leaks
from .skeptic import Skeptic, build_system as skeptic_system
from .verify import MODES, Verifier

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def first_existing(*names):
    paths = [os.path.join(ROOT, *name.split("/")) for name in names]
    return next((p for p in paths if os.path.exists(p)), paths[-1])


DEFAULT_PROMPT = os.path.join(ROOT, "prompts", "universal-analyst.md")
DEFAULT_SKEPTIC_PROMPT = os.path.join(ROOT, "prompts", "skeptic-verifier.md")
DEFAULT_AUDIT_PROMPT = os.path.join(ROOT, "prompts", "delayed-audit.md")
DEFAULT_INVESTIGATOR_PROMPT = os.path.join(ROOT, "prompts", "evidence-investigator.md")
DEFAULT_JUDGE_PROMPT = os.path.join(ROOT, "prompts", "dossier-judge.md")
DEFAULT_POLICY = first_existing("config/policy.local.yaml", "config/policy.yaml")
DEFAULT_MODELS = first_existing("config/models.local.json", "config/models.json")
DEFAULT_CONTRACT = os.path.join(ROOT, "config", "adapter_contract.md")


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
    for path in (cwd for cwd in (os.getcwd(), ROOT) if cwd not in sys.path):
        sys.path.insert(0, path)
    if not os.path.exists(args.contract):
        raise UsageError(f"{args.contract} does not exist: create it from templates/adapter-contract.template.md (AGENTS.md step 1) or pass --contract")
    alerts, stripped = load_alerts(args.alerts, args.strip_field)
    if stripped:
        print(f"anti-leakage: stripped {sum(stripped.values())} field(s) from alerts: {', '.join(f'{k} x{v}' for k, v in sorted(stripped.items()))}", file=sys.stderr)
    if args.verify is None:
        args.verify = "policy" if args.policy else "autonomous"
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


def run_staged(args, spec, alerts, adapter, verifier, out_dir, meta_extra, progress):
    from .staged import StagedConfig, replay_staged
    for flag in ("max_investigator_turns", "followup_turns", "max_evidence_rounds"):
        if getattr(args, flag) < 1:
            raise UsageError(f"--{flag.replace('_', '-')} must be >= 1")
    judge_base = resolve_spec(args.judge_model, args.models, {"base_url": args.base_url, "max_tokens": args.max_tokens}) if args.judge_model else spec
    investigator = make_client(stage_spec(spec, "investigate"))
    judge = make_client(stage_spec(judge_base, "judge"))
    config = StagedConfig(args.max_investigator_turns, args.followup_turns, args.max_evidence_rounds, args.window, args.max_tokens)
    return replay_staged(alerts, adapter, investigator, judge, args.investigator_prompt, args.judge_prompt, args.contract, verifier, out_dir,
                         config, args.workers, {**meta_extra, "engine": "staged"}, progress)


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
    for path in (cwd for cwd in (os.getcwd(), ROOT) if cwd not in sys.path):
        sys.path.insert(0, path)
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


def build_verifier(args, spec):
    integrity = integrity_config(args.min_successful_queries)
    policy_path = args.policy or (DEFAULT_POLICY if args.verify == "policy" else None)
    if policy_path and args.verify == "autonomous":
        raise UsageError("--policy with --verify autonomous: autonomous mode applies no policy; drop --verify or pass --verify policy or skeptic")
    policy = load_policy(policy_path) if policy_path else None
    for key in ignored_keys(policy_path):
        print(f"note: {policy_path}: ignoring legacy gate key {key!r}", file=sys.stderr)
    extra = {"policy_path": policy_path}
    skeptic = None
    if args.verify == "skeptic":
        chosen = skeptic_spec(spec, args.skeptic_model, args.models, {"max_tokens": args.skeptic_max_tokens})
        with open(args.skeptic_prompt, encoding="utf-8") as handle:
            prompt = handle.read()
        with open(args.contract, encoding="utf-8") as handle:
            contract = handle.read()
        system = skeptic_system(prompt, contract)
        skeptic = Skeptic(make_client(chosen), system, args.skeptic_max_tokens)
        extra["skeptic_prompt"] = {"path": args.skeptic_prompt, "sha256": sha256_text(prompt)}
        extra["skeptic_system_sha256"] = sha256_text(system)
    return Verifier(args.verify, integrity, policy, skeptic, args.max_followups), extra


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


def cmd_check_policy(args):
    cases, meta = scorer.load_run(args.run_dir)
    config = load_policy(args.policy)
    replayed = []
    for case in cases:
        if "alert" not in case:
            raise UsageError(f"{args.run_dir}: cases lack the alert record; re-run replay with this harness version")
        new = dict(case)
        if case["outcome"] == "closed":
            proposal = {"verdict": "false_positive", "confidence": case.get("confidence"), "reason": case.get("model_reason")}
            result = evaluate_policy(case["alert"], proposal, config)
            if not result["passed"]:
                state = {**(case.get("verification") or {}), "policy": result, "vetoed": True, "veto_by": "policy", "veto_reason": "; ".join(result["reasons"])}
                new.update(verification=state, final_verdict="unknown", outcome="escalated")
        replayed.append(new)
    truth = truth_for(args.run_dir, meta, args.truth)
    none = scorer.score(scorer.unverified(cases), truth, args.w_miss, args.human_minutes)
    before = scorer.score(cases, truth, args.w_miss, args.human_minutes)
    after = scorer.score(replayed, truth, args.w_miss, args.human_minutes)
    none["_label"] = "investigator alone"
    before["_label"] = f"recorded ({verify_label(meta)})"
    after["_label"] = f"recorded + {os.path.basename(args.policy)} ({policy_hash(config)})"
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
    if args.write:
        os.makedirs(args.write, exist_ok=True)
        with open(os.path.join(args.write, "cases.jsonl"), "w", encoding="utf-8") as handle:
            for case in replayed:
                handle.write(json.dumps(case, default=str) + "\n")
        with open(os.path.join(args.write, "run_meta.json"), "w", encoding="utf-8") as handle:
            json.dump({**meta, "policy_replayed_from": args.run_dir, "policy_path": args.policy, "policy": {"hash": policy_hash(config), "config": config}}, handle, indent=1, default=str)
        print(f"policy-replayed run written to {args.write}")
    breaches = scorer.thresholds(after, **threshold_args(args))
    for breach in breaches:
        print(f"THRESHOLD BREACH: {breach}", file=sys.stderr)
    return 1 if breaches else 0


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
        leak_words = re.compile(r"(?i)(true[ _-]?positive|false[ _-]?positive|benign[ _-]?positive|confirmed (malicious|benign|compromise)|closed as|resolved as|not malicious)")
        for alert in alerts:
            text = json.dumps({k: v for k, v in alert.items() if k not in ("entities",)})
            hit = leak_words.search(text)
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
    for path in (os.getcwd(), ROOT):
        if path not in sys.path:
            sys.path.insert(0, path)
    adapter = load_adapter(args.adapter, options_from(args.adapter_opt))
    schema = adapter.discover_schema()
    print(json.dumps(schema, indent=1, default=str) if schema is not None else f"{type(adapter).__name__} does not implement discover_schema()")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="python3 -m harness", description="Shadow-replay an analyst agent over historical alerts and score it.")
    sub = parser.add_subparsers(dest="command", required=True)

    def scoring(p):
        p.add_argument("--w-miss", type=float, default=20)
        p.add_argument("--human-minutes", type=float, default=15)
        add_thresholds(p)

    p = sub.add_parser("replay", help="investigate every alert and record the trace")
    p.add_argument("--alerts", required=True)
    p.add_argument("--truth")
    p.add_argument("--adapter", required=True, help="mock | jsonl:<events.jsonl> | <module>:<Class>")
    p.add_argument("--adapter-opt", action="append", help="key=value passed to the adapter constructor (repeatable)")
    p.add_argument("--contract", default=DEFAULT_CONTRACT, help="default config/adapter_contract.md")
    p.add_argument("--prompt", default=DEFAULT_PROMPT)
    p.add_argument("--verify", choices=MODES, default=None,
                   help="autonomous (default): trust the investigator, integrity check only; pair it with the delayed audit (--audit-rate or the audit command). "
                        "policy: integrity plus --policy guardrails (the default when --policy is given); skeptic: an inline verifier agent must confirm every close")
    p.add_argument("--skeptic-model", help="profile or provider:model for the verifier; default the profile's skeptic_model, else --model")
    p.add_argument("--skeptic-prompt", default=DEFAULT_SKEPTIC_PROMPT)
    p.add_argument("--skeptic-max-tokens", type=int)
    p.add_argument("--max-followups", type=int, default=1, help="verifier follow-up questions per alert (each adds up to 3 investigator replies)")
    p.add_argument("--policy", help="org guardrails YAML (config/policy.yaml); used by --verify policy, optional with skeptic")
    p.add_argument("--min-successful-queries", type=int, help="integrity: successful queries a close needs (default 1)")
    p.add_argument("--model", default="mock", help="profile in --models, or provider:model (openai, anthropic, bedrock, mock)")
    p.add_argument("--models", default=DEFAULT_MODELS)
    p.add_argument("--base-url")
    p.add_argument("--max-tokens", type=int)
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
    p.add_argument("--judge-model", help="staged: profile or provider:model for the judge; default --model")
    p.add_argument("--investigator-prompt", default=DEFAULT_INVESTIGATOR_PROMPT)
    p.add_argument("--judge-prompt", default=DEFAULT_JUDGE_PROMPT)
    p.add_argument("--max-investigator-turns", type=int, default=10, help="staged: investigator replies before the first judgement (default 10)")
    p.add_argument("--followup-turns", type=int, default=4, help="staged: investigator replies per follow-up search (default 4)")
    p.add_argument("--max-evidence-rounds", type=int, default=2, help="staged: judge rounds; each but the last may send missing evidence back to the investigator (default 2)")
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

    p = sub.add_parser("validate", help="check an export for leakage and coverage before replaying")
    p.add_argument("--alerts", required=True)
    p.add_argument("--truth")
    p.add_argument("--events")
    p.add_argument("--window", default="90m")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("schema", help="print what an adapter can discover about its data")
    p.add_argument("--adapter", required=True)
    p.add_argument("--adapter-opt", action="append")
    p.set_defaults(func=cmd_schema)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (UsageError, AdapterError, BackendError, PolicyConfigError, IntegrityConfigError, audit.AuditError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
