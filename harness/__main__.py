import argparse
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone

from . import scorer
from .adapter import AdapterError, load_adapter
from .clock import iso, parse_time
from .gate import GateConfigError, config_hash, evaluate, leaf_values, load_config
from .models import BackendError, make_client, resolve_spec
from .runner import as_of_for, load_alerts, read_jsonl, replay, select_split, strip_leaks

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def first_existing(*names):
    paths = [os.path.join(ROOT, *name.split("/")) for name in names]
    return next((p for p in paths if os.path.exists(p)), paths[-1])


DEFAULT_PROMPT = os.path.join(ROOT, "prompts", "universal-analyst.md")
DEFAULT_GATE = first_existing("config/gate.local.yaml", "config/gate.yaml")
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
    alerts = select_split(alerts, args.split, args.holdout_frac, args.salt)
    if args.ids:
        wanted = set(args.ids.split(","))
        alerts = [a for a in alerts if str(a["alert_id"]) in wanted]
    if args.limit:
        alerts = alerts[: args.limit]
    if not alerts:
        raise UsageError("no alerts selected")
    gate_config = load_config(args.gate)
    if not gate_config["org_domains"]:
        print(f"WARNING: {args.gate} has no org_domains; the external_or_lookalike_destination check cannot run. Fill it in (AGENTS.md step 1).", file=sys.stderr)
    spec = resolve_spec(args.model, args.models, {"base_url": args.base_url, "max_tokens": args.max_tokens})
    client = make_client(spec)
    adapter = load_adapter(args.adapter, options_from(args.adapter_opt))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out or os.path.join("runs", f"{stamp}-{slug(spec['name'])}-{args.split}")
    if os.path.exists(os.path.join(out_dir, "cases.jsonl")) and not args.force:
        raise UsageError(f"{out_dir} already has a run; pass --force or another --out")

    def progress(case, done, total):
        gate = case["gate"]
        mark = f" gate:{','.join(r['check'] for r in gate['gate_reasons'])}" if gate["vetoed"] else ""
        print(f"[{done}/{total}] {case['alert_id']} {case['module']}: model={case['model_verdict']} -> {case['outcome']}{mark}"
              f"{' (' + case['error_kind'] + ')' if case['error_kind'] else ''}", file=sys.stderr)

    meta_extra = {"alerts_path": os.path.abspath(args.alerts), "truth_path": os.path.abspath(args.truth) if args.truth else None,
                  "adapter_spec": args.adapter, "split": args.split, "holdout_frac": args.holdout_frac, "salt": args.salt,
                  "stripped_fields": stripped, "gate_path": args.gate, "command": " ".join(sys.argv)}
    cases, meta = replay(alerts, adapter, client, args.prompt, args.contract, gate_config, out_dir, args.max_turns,
                         args.window, args.workers, args.max_tokens, meta_extra, progress, args.gate_retries)
    print(f"run written to {out_dir}")
    if not args.truth:
        return 0
    return emit_score(out_dir, cases, scorer.load_truth(args.truth), args)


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
    cases, meta = scorer.load_run(args.run_dir)
    return emit_score(args.run_dir, cases, truth_for(args.run_dir, meta, args.truth), args, write=not args.no_write)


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
    rows = [{"_label": s["_label"], "model": (m.get("model") or {}).get("name", "?"), "prompt": (m.get("prompt") or {}).get("sha256", "?")[:10],
             "contract": (m.get("contract") or {}).get("sha256", "?")[:10], "gate": (m.get("gate") or {}).get("config_hash", "?"),
             "split": m.get("split", "?"), "alerts": os.path.basename(m.get("alerts_path") or "?")} for s, m in zip(summaries, metas)]
    print(scorer.table(rows, [(k, (lambda k: lambda r: r[k])(k)) for k in ("_label", "model", "prompt", "contract", "gate", "split", "alerts")]))
    for key in ("prompt", "contract", "gate", "split", "alerts"):
        if len({r[key] for r in rows}) > 1:
            print(f"note: runs differ in {key}")
    if len({tuple(sorted(s["missed_ids"] + s["needless_ids"])) for s in summaries}) > 1:
        for summary in summaries:
            print(f"{summary['_label']}: missed {summary['missed_ids'] or '-'}; needless {summary['needless_ids'] or '-'}")
    return code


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
    print(f"\nmodel verdict: {case['model_verdict']} ({case.get('confidence')}): {case.get('model_reason')}")
    if case.get("error"):
        print(f"error ({case.get('error_kind')}): {case['error']}")
    gate = case["gate"]
    for found in case.get("reviews") or ():
        print(f"review {found['kind']} (proposed {found['verdict']} after {found['after_queries']} queries): {found['detail']}")
    for reason in gate.get("gate_reasons", []):
        print(f"GATE VETO {reason['check']}: {reason['detail']}")
    for warning in gate.get("gate_warnings", []):
        print(f"gate warning {warning['check']}: {warning['detail']}")
    for note in gate.get("notes", []):
        print(f"gate note: {note}")
    print(f"outcome: {case['outcome']} (final verdict {case['final_verdict']})")
    return 0


def cmd_check_gate(args):
    cases, meta = scorer.load_run(args.run_dir)
    config = load_config(args.gate)
    regated = []
    for case in cases:
        if "alert" not in case:
            raise UsageError(f"{args.run_dir}: cases lack the alert record; re-run replay with this harness version")
        new = dict(case)
        gate = evaluate(case["alert"], case["model_verdict"] or "unknown", case.get("model_reason") or "", case["queries"], config, case["alert_time"], case["as_of"],
                        case.get("reviews") or ())
        new["gate"] = gate
        if case["model_verdict"] == "false_positive" and not gate["vetoed"]:
            new.update(final_verdict="false_positive", outcome="closed")
        else:
            new.update(final_verdict="unknown" if gate["vetoed"] else (case["model_verdict"] or "unknown"), outcome="escalated")
        regated.append(new)
    truth = truth_for(args.run_dir, meta, args.truth)
    none = scorer.score(scorer.ungated(cases), truth, args.w_miss, args.human_minutes)
    before = scorer.score(cases, truth, args.w_miss, args.human_minutes)
    after = scorer.score(regated, truth, args.w_miss, args.human_minutes)
    none["_label"] = "no gate (model verdict only)"
    before["_label"] = f"recorded (gate {(meta.get('gate') or {}).get('config_hash', '?')})"
    after["_label"] = f"replayed {os.path.basename(args.gate)} ({config_hash(config)})"
    fmt = output_format(args)
    if fmt in ("json", "csv", "markdown"):
        print(scorer.render([none, before, after], fmt, compare=True))
        if fmt == "markdown":
            print("\n" + scorer.check_table(after, scorer.markdown_table))
        return finish_check_gate(args, regated, meta, config, after)
    print(scorer.kpi_table([none, before, after]))
    print()
    print(scorer.detail_table([none, before, after]))
    print()
    print(scorer.lift_line(after))
    changed = [(old, new) for old, new in zip(cases, regated) if old["outcome"] != new["outcome"] or old["gate"].get("gate_reasons") != new["gate"].get("gate_reasons")]
    for old, new in changed:
        label = truth[str(new["alert_id"])]["label"]
        reasons = ", ".join(r["check"] for r in new["gate"]["gate_reasons"]) or "none"
        print(f"  {new['alert_id']} ({label}): {old['outcome']} -> {new['outcome']}; gate now: {reasons}")
    if after["gate_by_check"]:
        print("\nper check on the replayed config:")
        print(scorer.check_table(after))
    return finish_check_gate(args, regated, meta, config, after)


def finish_check_gate(args, regated, meta, config, after):
    if args.write:
        os.makedirs(args.write, exist_ok=True)
        with open(os.path.join(args.write, "cases.jsonl"), "w", encoding="utf-8") as handle:
            for case in regated:
                handle.write(json.dumps(case, default=str) + "\n")
        with open(os.path.join(args.write, "run_meta.json"), "w", encoding="utf-8") as handle:
            json.dump({**meta, "regated_from": args.run_dir, "gate": {"config_hash": config_hash(config), "config": config}, "gate_path": args.gate}, handle, indent=1, default=str)
        print(f"re-gated run written to {args.write}")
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
        problems.append(f"{len(missing_entities)} alert(s) have no entities map; the gate cannot scope evidence to them: {missing_entities[:5]}")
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
    p.add_argument("--gate", default=DEFAULT_GATE)
    p.add_argument("--model", default="mock", help="profile in --models, or provider:model (openai, anthropic, bedrock, mock)")
    p.add_argument("--models", default=DEFAULT_MODELS)
    p.add_argument("--base-url")
    p.add_argument("--max-tokens", type=int)
    p.add_argument("--max-turns", type=int, default=8)
    p.add_argument("--gate-retries", type=int, default=1, help="evidence reviews per alert; 0 disables them")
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
    scoring(p)
    p.set_defaults(func=cmd_replay)

    p = sub.add_parser("score", help="KPIs for a run")
    p.add_argument("run_dir")
    p.add_argument("--truth")
    p.add_argument("--json", action="store_true")
    p.add_argument("--format", choices=scorer.FORMATS, default="text")
    p.add_argument("--no-write", action="store_true")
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

    p = sub.add_parser("check-gate", help="replay a gate config offline on a recorded run")
    p.add_argument("run_dir")
    p.add_argument("--gate", default=DEFAULT_GATE)
    p.add_argument("--truth")
    p.add_argument("--write", help="write the re-gated run to this directory")
    p.add_argument("--format", choices=scorer.FORMATS, default="text")
    scoring(p)
    p.set_defaults(func=cmd_check_gate)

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
    except (UsageError, AdapterError, BackendError, GateConfigError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
