import argparse
import concurrent.futures as futures
import copy
import hashlib
import json
import os
import platform
import re
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from harness import __version__, scorer
from harness.__main__ import DEFAULT_CONTRACT, DEFAULT_MODELS, UsageError, make_adapters_importable, options_from, require_contract, slug
from harness.adapter import load_adapter
from harness.clock import iso
from harness.models import REPLY_TOOL, TOOLS, BackendError, make_client, parse_reply, public_spec, resolve_spec
from harness.runner import (PROTOCOL, SHORTER, as_of_for, finalize, first_message, git_commit, load_alerts, new_case, norm_verdict, propose,
                            run_query, sha256_text)
from harness.verify import Verifier

WINDOW = "90m"
MODES = ("files", "inline")
DOCS_DIR = os.path.join(HERE, "lean_docs")
BASE_DOCS = ("triage.md", "red_lines.md")
EPISTEMIC_DOC = "epistemic_rules.md"
CONTRACT_DOC = "adapter_contract.md"
FILES_REPLY_TOOL = "lean_files"
ROLE = "You are a SOC analyst. Triage one security alert with read-only SIEM queries, then give a verdict."
FILES_INTRO = "Reference files you can read. Read what you need before you query or decide:"
FILES_PROTOCOL = 'To read a reference file: {"action": "read_file", "path": "<a file name listed above>"}. Each read uses one reply.'
CITATION_PROTOCOL = ("Every returned row carries a reference such as [E1#001]: evidence set 1, row 1. The reason for a false_positive verdict must cite "
                     "the rows that prove it, in that form. A close that cites no row, or a row you were not shown, is refused and escalated.")
BAD_REPLY = "That was not one JSON object with action {actions}. Reply with exactly one JSON object as specified."
BAD_VERDICT = 'verdict must be "false_positive", "suspicious" or "unknown".'
LAST_REPLY = "This is your last reply: give your verdict now."
ROW_REF = re.compile(r"\bE(\d+)#(\d+)(?:[-\u2013](?:E\1#)?(\d+))?", re.I)


def files_reply_tool():
    tool = copy.deepcopy(REPLY_TOOL)
    properties = tool["function"]["parameters"]["properties"]
    properties["action"]["enum"] = ["read_file", "query", "verdict"]
    properties["path"] = {"type": "string"}
    return tool


TOOLS[FILES_REPLY_TOOL] = files_reply_tool()


@dataclass(frozen=True)
class LeanConfig:
    mode: str = "files"
    include_epistemic: bool = False
    citation_gate: bool = False
    max_turns: int = 24
    max_tokens: int | None = None
    doc_paths: tuple[str, ...] = ()

    @property
    def actions(self):
        return ("read_file", "query", "verdict") if self.mode == "files" else ("query", "verdict")


def lean_spec(spec, mode):
    return {**spec, "reply_tool": FILES_REPLY_TOOL} if mode == "files" and spec.get("reply_tool") else spec


def read_text(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def load_docs(contract_path, include_epistemic, docs_dir=DOCS_DIR, doc_paths=()):
    if doc_paths:
        docs = {os.path.basename(p): read_text(p).strip() for p in doc_paths}
    else:
        names = (*BASE_DOCS, EPISTEMIC_DOC) if include_epistemic else BASE_DOCS
        docs = {name: read_text(os.path.join(docs_dir, name)).strip() for name in names}
    docs[CONTRACT_DOC] = re.sub(r"<!--.*?-->", "", read_text(contract_path), flags=re.S).strip()
    return docs


def doc_title(name, text):
    if name == CONTRACT_DOC:
        return "the query language, event types and fields of this SIEM"
    return text.splitlines()[0].lstrip("# ")


def build_lean_system(docs, config):
    if config.mode == "files":
        listing = "\n".join(f"- {name}: {doc_title(name, text)}" for name, text in docs.items())
        parts = [ROLE, f"{FILES_INTRO}\n{listing}"]
    else:
        parts = [ROLE, *(f"# Adapter contract\n{text}" if name == CONTRACT_DOC else text for name, text in docs.items())]
    protocol = [PROTOCOL.format(max_turns=config.max_turns)]
    if config.mode == "files":
        protocol.append(FILES_PROTOCOL)
    if config.citation_gate:
        protocol.append(CITATION_PROTOCOL)
    return "\n\n".join([*parts, "\n".join(protocol)])


def canonical_digest(rows):
    text = json.dumps(rows, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def snapshot_evidence(number, record, shown):
    lines, cited = shown.split("\n"), 0
    for position, line in enumerate(lines):
        if line.startswith("{"):
            cited += 1
            lines[position] = f"[E{number}#{cited:03d}] {line}"
    snapshot = {"revision": f"E{number}", "query_index": number - 1, "rows": len(record["rows"]), "rows_shown": cited, "sha256": canonical_digest(record["rows"])}
    return snapshot, "\n".join(lines)


def cited_refs(text):
    refs = set()
    for match in ROW_REF.finditer(text):
        revision = int(match[1])
        refs.add((revision, int(match[2])))
        if match[3]:
            refs.add((revision, int(match[3])))
    return sorted(refs)


def verify_citations(text, snapshots):
    shown = {snapshot["revision"]: snapshot["rows_shown"] for snapshot in snapshots}
    valid, invalid = [], []
    for revision, row in cited_refs(text):
        known = 1 <= row <= shown.get(f"E{revision}", 0)
        (valid if known else invalid).append(f"E{revision}#{row:03d}")
    reason = None
    if invalid:
        reason = f"the close cites rows that were never shown: {', '.join(invalid)}"
    elif not valid:
        reason = "the close cites no retrieved row"
    return {"passed": reason is None, "valid": valid, "invalid": invalid, "reason": reason}


class LeanRun:
    def __init__(self, alert, adapter, client, system, docs, config):
        self.alert, self.adapter, self.client = alert, adapter, client
        self.system, self.docs, self.config = system, docs, config
        self.alert_time, self.as_of = as_of_for(alert, WINDOW)
        self.verifier = Verifier()
        self.messages = [{"role": "user", "content": first_message(alert, self.alert_time, self.as_of)}]
        self.case = new_lean_case(alert, self.alert_time, self.as_of, config)
        self.turn = -1

    @property
    def left(self):
        return self.config.max_turns - self.turn - 1

    def tell(self, text):
        self.messages.append({"role": "user", "content": text})

    def tail(self):
        return LAST_REPLY if self.left <= 1 else f"{self.left} replies left."

    def run(self):
        handlers = {"read_file": self.read_file, "query": self.query, "verdict": self.verdict}
        while self.left > 0:
            self.turn += 1
            text = self.ask()
            if self.case["error"]:
                break
            if text is None:
                continue
            obj = parse_reply(text)
            action = (obj or {}).get("action") or ("verdict" if obj and "verdict" in obj else "")
            entry = {"reply": text[:4000]}
            self.case["turns"].append(entry)
            if action not in self.config.actions:
                self.reject(entry, "not a JSON reply object" if obj is None else f"unknown action {action!r}",
                            f"{BAD_REPLY.format(actions=' or '.join(self.config.actions))}{' ' + LAST_REPLY if self.left <= 1 else ''}")
            elif action != "verdict" and self.left <= 0:
                break
            elif handlers[action](obj, entry):
                break
        if self.case["model_verdict"] is None and not self.case["error"]:
            self.case.update(error="no verdict within the turn limit", error_kind="turn_cap")
        return finalize(self.case)

    def ask(self):
        case = self.case
        try:
            out = self.client.complete(self.system, self.messages, self.config.max_tokens)
        except BackendError as error:
            case["seconds"] += error.seconds
            case["tokens_out"] += error.tokens_out
            if error.kind == "runaway" and not case["runaways_recovered"] and self.left > 0:
                case["runaways_recovered"] += 1
                self.messages[-1] = {"role": "user", "content": f"{self.messages[-1]['content']}\n{SHORTER}"}
            else:
                case.update(error=str(error), error_kind=error.kind)
            return None
        for key in ("tokens_in", "tokens_out", "seconds"):
            case[key] += out.get(key) or 0
        text = out.get("text") or ""
        self.messages.append({"role": "assistant", "content": text})
        return text

    def reject(self, entry, problem, answer):
        entry["problem"] = problem
        self.case["protocol_errors"] += 1
        self.tell(answer)

    def read_file(self, obj, entry):
        path = str(obj.get("path") or "").strip()
        entry["read_file"] = path
        known = path in self.docs
        self.case["file_reads" if known else "file_read_errors"] += 1
        body = self.docs[path] if known else f"ERROR: no such file. Available: {', '.join(self.docs)}"
        self.tell(f"<file_result>\n{body}\n</file_result>\n{self.tail()}")

    def query(self, obj, entry):
        case = self.case
        case["tool_calls"] += 1
        record, shown = run_query(self.adapter, obj, self.alert_time, self.as_of)
        entry["query_index"] = len(case["queries"])
        case["queries"].append(record)
        if record.get("error"):
            case["tool_errors"] += 1
        elif self.config.citation_gate:
            snapshot, shown = snapshot_evidence(len(case["queries"]), record, shown)
            case["evidence"].append(snapshot)
        self.tell(f"<tool_result>\n{shown}\n</tool_result>\n{self.tail()}")

    def verdict(self, obj, entry):
        verdict = norm_verdict(obj.get("verdict"))
        if not verdict:
            self.reject(entry, "bad verdict value", BAD_VERDICT)
            return False
        entry["verdict"] = verdict
        step, _ = propose(self.case, self.alert, obj, verdict, self.turn, self.verifier)
        if step == "close" and self.config.citation_gate:
            self.gate_citations(obj)
        return True

    def gate_citations(self, obj):
        state = self.case["verification"]
        claims = f"{obj.get('reason') or ''} {json.dumps(obj.get('citations') or '')}"
        state["citations"] = verify_citations(claims, self.case["evidence"])
        if not state["citations"]["passed"]:
            self.verifier.veto(state, "citations", state["citations"]["reason"])


def new_lean_case(alert, alert_time, as_of, config):
    case = new_case(alert, alert_time, as_of, "autonomous")
    case.update(file_reads=0, file_read_errors=0)
    if config.citation_gate:
        case["evidence"] = []
    return case


def lean_investigate(alert, adapter, client, system, docs, config):
    try:
        return LeanRun(alert, adapter, client, system, docs, config).run()
    except Exception as error:
        alert_time, as_of = as_of_for(alert, WINDOW)
        case = new_lean_case(alert, alert_time, as_of, config)
        case.update(error=f"{type(error).__name__}: {error}", error_kind="harness_error", investigator_seconds=0.0,
                    final_verdict="unknown", outcome="escalated")
        return case


def write_cases(path, cases):
    with open(path, "w", encoding="utf-8") as handle:
        for case in cases:
            handle.write(json.dumps(case, default=str) + "\n")


def run_metadata(adapter, client, docs, system, contract_path, config, workers, count):
    prompt = "\n\n".join(text for name, text in docs.items() if name != CONTRACT_DOC)
    return {
        "harness_version": __version__, "harness_commit": git_commit(ROOT), "engine": f"lean-{config.mode}",
        "model": public_spec(client.spec), "adapter": type(adapter).__name__,
        "prompt": {"path": DOCS_DIR, "sha256": sha256_text(prompt)},
        "contract": {"path": contract_path, "sha256": sha256_text(read_text(contract_path))},
        "system_sha256": sha256_text(system),
        "verification": {**Verifier().describe(), "citation_gate": config.citation_gate},
        "lean": {"mode": config.mode, "include_epistemic": config.include_epistemic, "citation_gate": config.citation_gate,
                 "file_reads_use_turns": True, "docs": {name: sha256_text(text) for name, text in docs.items()}},
        "max_turns": config.max_turns, "as_of_window": WINDOW, "workers": workers, "alerts": count, "python": platform.python_version(),
    }


def replay_lean(alerts, adapter, client, contract_path, out_dir, config, workers=4, meta_extra=None, progress=None):
    docs = load_docs(contract_path, config.include_epistemic, doc_paths=config.doc_paths)
    system = build_lean_system(docs, config)
    os.makedirs(out_dir, exist_ok=True)
    started = time.time()
    meta = {**run_metadata(adapter, client, docs, system, contract_path, config, workers, len(alerts)),
            "started": iso(datetime.now(timezone.utc)), **(meta_extra or {})}
    cases, path = [], os.path.join(out_dir, "cases.jsonl")
    with open(path, "w", encoding="utf-8") as handle, futures.ThreadPoolExecutor(workers) as pool:
        jobs = [pool.submit(lean_investigate, alert, adapter, client, system, docs, config) for alert in alerts]
        for job in futures.as_completed(jobs):
            case = job.result()
            cases.append(case)
            handle.write(json.dumps(case, default=str) + "\n")
            handle.flush()
            if progress:
                progress(case, len(cases), len(alerts))
    cases.sort(key=lambda case: str(case["alert_id"]))
    write_cases(path, cases)
    meta.update(finished=iso(datetime.now(timezone.utc)), wall_seconds=round(time.time() - started, 2))
    with open(os.path.join(out_dir, "run_meta.json"), "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=1, default=str)
    return cases, meta


def select_alerts(alerts, ids, limit):
    if ids:
        wanted = {name.strip() for name in ids.split(",") if name.strip()}
        missing = wanted - {str(alert["alert_id"]) for alert in alerts}
        if missing:
            raise UsageError(f"--ids: not in the alerts file: {', '.join(sorted(missing))}")
        alerts = [alert for alert in alerts if str(alert["alert_id"]) in wanted]
    alerts = alerts[:limit] if limit else alerts
    if not alerts:
        raise UsageError("no alerts selected")
    return alerts


def show_progress(case, done, total):
    veto = f" veto:{case['verification']['veto_by']}" if case["verification"]["vetoed"] else ""
    error = f" ({case['error_kind']})" if case["error_kind"] else ""
    print(f"[{done}/{total}] {case['alert_id']}: model={case['model_verdict']} -> {case['outcome']}{veto}{error}", file=sys.stderr)


def print_score(cases, truth_path, out_dir):
    summary = {**scorer.score(cases, scorer.load_truth(truth_path)), "_label": os.path.basename(os.path.normpath(out_dir))}
    print(scorer.render([summary], "text"))


def positive(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return value


def build_parser():
    parser = argparse.ArgumentParser(description="Lean markdown-files triage runner, scored by the same scorer as the full harness.")
    parser.add_argument("--mode", choices=MODES, default="files", help="files: the model reads the markdown on demand; inline: it is all in the system prompt")
    parser.add_argument("--alerts", required=True)
    parser.add_argument("--truth")
    parser.add_argument("--adapter", required=True)
    parser.add_argument("--adapter-opt", action="append", help="key=value passed to the adapter constructor (repeatable)")
    parser.add_argument("--contract", default=DEFAULT_CONTRACT)
    parser.add_argument("--model", default="mock")
    parser.add_argument("--models", default=DEFAULT_MODELS)
    parser.add_argument("--base-url")
    parser.add_argument("--max-tokens", type=positive)
    parser.add_argument("--include-epistemic", action="store_true", help=f"add {EPISTEMIC_DOC}")
    parser.add_argument("--doc", action="append", default=[], help="explicit markdown doc path(s) to serve instead of lean_docs/ (repeatable)")
    parser.add_argument("--citation-gate", action="store_true", help="number every row and refuse a close that cites none, or one never shown")
    parser.add_argument("--max-turns", type=positive, default=24, help="replies per alert, file reads and verdict included (default 24)")
    parser.add_argument("--workers", type=positive, default=4)
    parser.add_argument("--limit", type=positive)
    parser.add_argument("--ids", help="comma-separated alert ids")
    parser.add_argument("--out")
    parser.add_argument("--force", action="store_true")
    return parser


def run(args):
    make_adapters_importable()
    require_contract(args.contract)
    alerts, stripped = load_alerts(args.alerts)
    alerts = select_alerts(alerts, args.ids, args.limit)
    config = LeanConfig(args.mode, args.include_epistemic, args.citation_gate, args.max_turns, args.max_tokens, tuple(args.doc or ()))
    spec = resolve_spec(args.model, args.models, {"base_url": args.base_url, "max_tokens": args.max_tokens})
    client = make_client(lean_spec(spec, args.mode))
    adapter = load_adapter(args.adapter, options_from(args.adapter_opt))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out or os.path.join("runs", f"{stamp}-lean-{args.mode}-{slug(spec['name'])}")
    if os.path.exists(os.path.join(out_dir, "cases.jsonl")) and not args.force:
        raise UsageError(f"{out_dir} already has a run; pass --force or another --out")
    meta_extra = {"alerts_path": os.path.abspath(args.alerts), "truth_path": os.path.abspath(args.truth) if args.truth else None,
                  "adapter_spec": args.adapter, "split": "all", "stripped_fields": stripped, "command": " ".join(sys.argv)}
    cases, _ = replay_lean(alerts, adapter, client, args.contract, out_dir, config, args.workers, meta_extra, show_progress)
    print(f"run written to {out_dir}")
    if args.truth:
        print_score(cases, args.truth, out_dir)
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except (UsageError, BackendError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
