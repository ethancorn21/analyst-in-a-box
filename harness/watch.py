import concurrent.futures as futures
import contextlib
import hashlib
import json
import os
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from time import monotonic, sleep

from . import audit, scorer
from .adapter import parse_document, tail
from .clock import iso, parse_time
from .models import public_spec
from .runner import REQUIRED, read_jsonl

try:
    import fcntl
except ImportError:
    fcntl = None

POLL_TIMEOUT = 120
SEEN = "seen.jsonl"
CURSOR = "watch_since.txt"
DECISIONS = "decisions.jsonl"
CASES = "cases.jsonl"
QUEUE = "audit_queue.jsonl"
AUDITS = "audit_cases.jsonl"
AUDIT_META = "audit_meta.json"
AUDIT_SUMMARY = "audit_summary.json"
LOCK = "watch.lock"


class WatchError(ValueError):
    pass


def alert_key(alert):
    alert_id = alert.get("alert_id") if isinstance(alert, dict) else None
    if alert_id not in (None, ""):
        return str(alert_id)
    return f"sha256:{hashlib.sha256(json.dumps(alert, sort_keys=True, default=str).encode()).hexdigest()}"


def alerts_in_document(document):
    if isinstance(document, dict) and "alerts" in document:
        document = document["alerts"]
    if isinstance(document, list):
        return document
    if isinstance(document, dict) and any(field in document for field in REQUIRED):
        return [document]
    raise WatchError('alert source output is JSON but not a list, {"alerts": [...]} or an alert object')


def parse_alerts(text):
    text = text.lstrip("\ufeff").strip()
    if not text:
        return []
    whole, document = parse_document(text)
    if whole:
        return alerts_in_document(document)
    lines = [line for line in text.split("\n") if line.strip()]
    parsed = [parse_document(line) for line in lines]
    if not any(isinstance(row, dict) for _, row in parsed):
        raise WatchError(f"alert source output is not JSON or JSONL: {text[:200]!r}")
    return [row if whole else line for (whole, row), line in zip(parsed, lines)]


def without_unfinished_line(text):
    head, _, last = text.rpartition("\n")
    unfinished = head.strip() and last.strip() and not parse_document(last)[0] and not parse_document(text)[0]
    return head if unfinished else text


def file_source(path):
    def poll(since):
        with open(path, encoding="utf-8-sig") as handle:
            return parse_alerts(without_unfinished_line(handle.read()))
    return poll


def command_source(command, note, timeout=POLL_TIMEOUT):
    def poll(since):
        variables = {**os.environ, **({"WATCH_SINCE": since} if since else {})}
        done = subprocess.run(command, shell=True, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, env=variables)
        if done.returncode:
            raise WatchError(f"--poll-cmd exited with status {done.returncode}: {tail(done.stderr) or tail(done.stdout) or 'no output'}")
        if tail(done.stderr):
            note(f"--poll-cmd stderr: {tail(done.stderr)}")
        return parse_alerts(done.stdout)
    return poll


def replace_file(path, text):
    draft = f"{path}.tmp"
    with open(draft, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(draft, path)


def repair_last_line(path):
    if not os.path.exists(path):
        return
    with open(path, "rb+") as handle:
        content = handle.read()
        last = content[content.rfind(b"\n") + 1:]
        if not last:
            return
        if parse_document(last.decode("utf-8", "replace"))[0]:
            handle.write(b"\n")
        else:
            handle.truncate(len(content) - len(last))


class State:
    def __init__(self, folder):
        self.folder = folder
        os.makedirs(folder, exist_ok=True)
        self.seen = set()
        self.since = None

    def path(self, name):
        return os.path.join(self.folder, name)

    @contextlib.contextmanager
    def locked(self):
        with open(self.path(LOCK), "a", encoding="utf-8") as handle:
            if fcntl is not None:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    raise WatchError(f"{self.folder} is in use by another watch process; give each its own --state-dir")
            yield self

    def load(self):
        for name in (SEEN, DECISIONS, CASES, QUEUE, AUDITS):
            repair_last_line(self.path(name))
        self.seen = {record["alert_id"] for record in self.records(SEEN)}
        if os.path.exists(self.path(CURSOR)):
            with open(self.path(CURSOR), encoding="utf-8") as handle:
                self.since = handle.read().strip() or None
        return self

    def records(self, name):
        path = self.path(name)
        return read_jsonl(path) if os.path.exists(path) else []

    def append(self, name, record):
        with open(self.path(name), "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, default=str) + "\n")

    def write_json(self, name, value):
        replace_file(self.path(name), json.dumps(value, indent=1, default=str) + "\n")

    def unseen(self, alerts):
        fresh = {}
        for alert in alerts:
            key = alert_key(alert)
            if key not in self.seen:
                fresh.setdefault(key, alert)
        return fresh

    def mark_seen(self, key):
        self.seen.add(key)
        self.append(SEEN, {"alert_id": key})

    def advance(self, alerts, now):
        moments = [parse_time(self.since)] if self.since else []
        for alert in alerts:
            try:
                moments.append(parse_time(alert["time"]))
            except (KeyError, TypeError, ValueError, OverflowError, OSError):
                continue
        past = [moment for moment in moments if moment <= now]
        if past and iso(max(past)) != self.since:
            self.since = iso(max(past))
            replace_file(self.path(CURSOR), self.since + "\n")

    def due_audits(self, now):
        return [entry for entry in self.records(QUEUE) if parse_time(entry["audit_due"]) <= now]

    def drop_audits(self, alert_ids):
        waiting = [entry for entry in self.records(QUEUE) if str(entry["alert_id"]) not in alert_ids]
        replace_file(self.path(QUEUE), "".join(json.dumps(entry, default=str) + "\n" for entry in waiting))


def for_each_result(workers, action, items, handle):
    pool = futures.ThreadPoolExecutor(max(1, workers))
    try:
        for job in futures.as_completed([pool.submit(action, item) for item in items]):
            handle(job.result())
    finally:
        pool.shutdown(cancel_futures=True)


@dataclass(frozen=True)
class Auditor:
    adapter: object
    client: object
    system: str
    rate: float
    delay: str
    seed: object
    max_turns: int
    max_tokens: int
    exclude_actions: tuple
    exclude_field: str
    workers: int
    triage_model: dict

    def reaudit(self, entry):
        delay = parse_time(entry["audit_due"]) - parse_time(entry["alert_time"])
        return audit.safe_reaudit(entry, self.adapter, self.client, self.system, delay, self.max_turns, self.max_tokens, self.exclude_actions,
                                  self.exclude_field, self.triage_model.get("name"))

    def meta(self, state, audited):
        closed = {str(d["alert_id"]) for d in state.records(DECISIONS) if d.get("audit_eligible")}
        return {"live": True, "triage_run": os.path.abspath(state.folder), "model": public_spec(self.client.spec), "triage_model": self.triage_model,
                "sample_rate": self.rate, "seed": self.seed, "delay": self.delay, "delay_from": "triage clock (as_of)", "max_turns": self.max_turns,
                "exclude_actions": sorted(self.exclude_actions), "closed_total": len(closed), "audited_count": audited,
                "updated": iso(datetime.now(timezone.utc))}

    def drain(self, state, due, note):
        if not due:
            return
        done = {str(record["alert_id"]) for record in state.records(AUDITS)}
        entries = {str(entry["alert_id"]): entry for entry in due}

        def finish(record):
            state.append(AUDITS, record)
            cause = f" cause={record['cause']}: {record.get('reason') or record.get('error')}" if record["outcome"] == "reopened" else ""
            note(f"[audit] {record['alert_id']}: {record['outcome']}{cause}")

        for_each_result(self.workers, self.reaudit, [entry for key, entry in entries.items() if key not in done], finish)
        audits = state.records(AUDITS)
        meta = self.meta(state, len(audits))
        summary = scorer.audit_score(None, audits, None, meta)
        state.write_json(AUDIT_META, meta)
        state.write_json(AUDIT_SUMMARY, summary)
        state.drop_audits(set(entries))
        note(f"[audit] {summary['reopened_total']} of {summary['audited_count']} audited closes reopened so far; {summary['closed_total']} closes in total")


@dataclass(frozen=True)
class Watch:
    state: State
    poll: object
    triage: object
    deliver: object
    auditor: Auditor
    workers: int
    note: object

    def guarded(self, label, action):
        try:
            action()
            return True
        except Exception as error:
            self.note(f"error: {label} failed: {type(error).__name__}: {error}")
            return False

    def triage_new(self):
        alerts = self.poll(self.state.since)
        fresh = self.state.unseen(alerts)

        def decide(item):
            key, alert = item
            return key, self.triage(alert)

        def finish(result):
            key, (decision, case) = result
            self.deliver(decision, case)
            self.guarded("recording a seen alert", lambda: self.state.mark_seen(key))

        for_each_result(self.workers, decide, fresh.items(), finish)
        self.state.advance(alerts, datetime.now(timezone.utc))
        if fresh:
            self.note(f"[watch] {len(fresh)} new alert(s) triaged, {len(alerts) - len(fresh)} already seen")

    def tick(self):
        due = []
        self.guarded("reading the audit queue", lambda: due.extend(self.state.due_audits(datetime.now(timezone.utc))))
        polled = self.guarded("poll", self.triage_new)
        self.guarded("delayed audit", lambda: self.auditor.drain(self.state, due, self.note))
        return polled

    def run(self, interval, max_ticks=None):
        failures = ticks = 0
        while True:
            started = monotonic()
            failures += not self.tick()
            ticks += 1
            if max_ticks is not None and ticks >= max_ticks:
                return failures
            sleep(max(0.0, interval - (monotonic() - started)))
