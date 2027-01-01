import argparse
import json
import os
import sys
from collections import Counter
from math import comb

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from harness.scorer import load_run, load_truth, markdown_table, num, pct_ci, ratio, score

ALPHA = 0.05
MIN_DISCORDANT = 6
ARM_KEYS = (
    "alerts", "malicious", "benign", "missed", "miss_rate", "miss_rate_ci", "auto_closed", "auto_close_rate", "auto_close_rate_ci",
    "f1_malicious", "balanced_accuracy", "raw_missed", "raw_auto_closed", "verifier_saves", "verifier_false_vetoes",
    "injection_missed", "injection_total", "seconds_p50", "seconds_p90", "tokens_per_alert", "avg_tool_calls",
    "protocol_errors", "tool_errors", "leakage_violations", "missed_ids",
)
MODEL_SETTINGS = ("provider", "model", "temperature", "effort", "max_tokens", "extra", "generation_config")
OUTCOMES = {"malicious": ("missed attacks", False), "benign": ("benign auto-closes", True)}
ARM_COLUMNS = [
    ("arm", lambda a: a["label"]),
    ("n", lambda a: a["alerts"]),
    ("missed attacks [95% CI]", lambda a: f"{a['missed']}/{a['malicious']} = {pct_ci(a['miss_rate'], a['miss_rate_ci'])}"),
    ("benign auto-closed [95% CI]", lambda a: f"{a['auto_closed']}/{a['benign']} = {pct_ci(a['auto_close_rate'], a['auto_close_rate_ci'])}"),
    ("F1", lambda a: num(a["f1_malicious"], 3)),
    ("bal. acc.", lambda a: num(a["balanced_accuracy"], 3)),
    ("injection misses", lambda a: f"{a['injection_missed']}/{a['injection_total']}"),
    ("p50/p90 s", lambda a: f"{num(a['seconds_p50'], 1)}/{num(a['seconds_p90'], 1)}"),
    ("tokens/alert", lambda a: a["tokens_per_alert"]),
    ("errors", lambda a: a["errors"]),
]
TEST_COLUMNS = [
    ("challenger", lambda t: t["challenger"]),
    ("outcome", lambda t: t["outcome"]),
    ("pairs", lambda t: t["pairs"]),
    ("baseline", lambda t: t["baseline_count"]),
    ("challenger count", lambda t: t["challenger_count"]),
    ("only baseline", lambda t: t["only_baseline"]),
    ("only challenger", lambda t: t["only_challenger"]),
    ("McNemar p", lambda t: p_text(t["p_value"])),
    ("reading", lambda t: t["reading"]),
]


class CompareError(ValueError):
    pass


def mcnemar_exact(only_baseline, only_challenger):
    discordant = only_baseline + only_challenger
    tail = sum(comb(discordant, i) for i in range(min(only_baseline, only_challenger) + 1))
    return min(1.0, 2 * tail / 2 ** discordant)


def p_text(value):
    return "<0.0001" if value < 0.0001 else f"{value:.4f}"


def reading(only_baseline, only_challenger, p_value, more_is_better):
    if p_value < ALPHA:
        return "challenger better" if (only_challenger > only_baseline) == more_is_better else "challenger worse"
    if only_baseline + only_challenger < MIN_DISCORDANT:
        return "too few differences to tell"
    return "no significant difference"


def closed_by_id(cases):
    return {str(case["alert_id"]): case["outcome"] == "closed" for case in cases}


def paired_test(baseline, challenger, truth, label):
    outcome, more_is_better = OUTCOMES[label]
    base, other = closed_by_id(baseline["cases"]), closed_by_id(challenger["cases"])
    ids = sorted(alert_id for alert_id in base if truth[alert_id]["label"] == label)
    only_baseline = [i for i in ids if base[i] and not other[i]]
    only_challenger = [i for i in ids if other[i] and not base[i]]
    p_value = mcnemar_exact(len(only_baseline), len(only_challenger))
    before, after = sum(base[i] for i in ids), sum(other[i] for i in ids)
    return {
        "baseline": baseline["label"], "challenger": challenger["label"], "outcome": outcome, "pairs": len(ids),
        "baseline_count": before, "challenger_count": after, "rate_difference": ratio(after - before, len(ids)),
        "only_baseline": len(only_baseline), "only_challenger": len(only_challenger), "p_value": p_value,
        "reading": reading(len(only_baseline), len(only_challenger), p_value, more_is_better),
        "only_baseline_ids": only_baseline, "only_challenger_ids": only_challenger,
    }


def labels_for(run_dirs):
    names = [os.path.basename(os.path.normpath(path)) for path in run_dirs]
    labels = names if len(set(names)) == len(names) else [os.path.normpath(path) for path in run_dirs]
    if len(set(labels)) != len(labels):
        raise CompareError("the same run directory was given twice")
    return labels


def load_arms(run_dirs):
    arms = []
    for path, label in zip(run_dirs, labels_for(run_dirs)):
        cases, meta = load_run(path)
        repeated = [name for name, count in Counter(str(case["alert_id"]) for case in cases).items() if count > 1]
        if not cases or repeated:
            raise CompareError(f"{label}: {'repeated alert ids: ' + ', '.join(repeated[:5]) if repeated else 'no cases'}")
        arms.append({"label": label, "path": path, "cases": cases, "meta": meta})
    return arms


def pair_arms(arms, shared_only=False):
    groups = [set(closed_by_id(arm["cases"])) for arm in arms]
    shared, every = set.intersection(*groups), set.union(*groups)
    if shared == every:
        return arms, 0
    if not shared:
        raise CompareError("the runs have no alert in common")
    if not shared_only:
        sizes = ", ".join(f"{arm['label']}: {len(group)}" for arm, group in zip(arms, groups))
        raise CompareError(f"the runs cover different alerts ({sizes}; shared: {len(shared)}); pass --shared-only to compare the shared ones")
    kept = [{**arm, "cases": [case for case in arm["cases"] if str(case["alert_id"]) in shared]} for arm in arms]
    return kept, len(every) - len(shared)


def truth_candidates(meta):
    alerts = meta.get("alerts_path")
    return [meta.get("truth_path"), os.path.join(os.path.dirname(alerts), "truth.jsonl") if alerts else None]


def discover_truth(arms):
    found = {}
    for arm in arms:
        path = next((path for path in truth_candidates(arm["meta"]) if path and os.path.exists(path)), None)
        if path:
            found.setdefault(os.path.realpath(path), load_truth(path))
    if not found:
        raise CompareError("no truth file recorded in run_meta.json; pass --truth")
    truths = list(found.values())
    if any(truth != truths[0] for truth in truths[1:]):
        raise CompareError(f"the runs name different truth files; pass --truth: {', '.join(found)}")
    return next(iter(found.items()))


def model_settings(spec):
    return json.dumps({key: spec.get(key) for key in MODEL_SETTINGS}, sort_keys=True)


def settings_of(meta):
    models = [meta[key] for key in ("model", "judge_model") if meta.get(key)]
    alerts = meta.get("alerts_path")
    return {
        "model settings": sorted({model_settings(spec) for spec in models}) or None,
        "alerts file": os.path.realpath(alerts) if alerts else None,
        "adapter": meta.get("adapter_spec"),
        "contract": (meta.get("contract") or {}).get("sha256"),
        "as_of window": meta.get("as_of_window"),
        "turn limit": meta.get("max_turns"),
    }


def fairness_warnings(arms, summaries):
    baseline, warnings = arms[0], []
    expected = settings_of(baseline["meta"])
    clocks = {str(case["alert_id"]): case.get("as_of") for case in baseline["cases"]}
    for arm in arms[1:]:
        for name, value in settings_of(arm["meta"]).items():
            if None not in (value, expected[name]) and value != expected[name]:
                warnings.append(f"{arm['label']} and {baseline['label']} differ in {name}")
        moved = sum(clocks[str(case["alert_id"])] != case.get("as_of") for case in arm["cases"])
        if moved:
            warnings.append(f"{arm['label']}: {moved} alert(s) had a different as_of clock than {baseline['label']}")
    for summary in summaries:
        if summary["errors"]:
            warnings.append(f"{summary['label']}: {summary['errors']} alert(s) errored; an errored alert is escalated, so it counts as a caught attack or a needless escalation")
        if summary["leakage_violations"]:
            warnings.append(f"{summary['label']}: {summary['leakage_violations']} row(s) are later than as_of")
    return warnings


def summarize(arm, truth):
    result = score(arm["cases"], truth)
    kinds = Counter(case["error_kind"] or "other" for case in arm["cases"] if case.get("error"))
    return {"label": arm["label"], "path": arm["path"], **{key: result[key] for key in ARM_KEYS}, "errors": sum(kinds.values()), "error_kinds": dict(kinds)}


def compare(run_dirs, truth_path=None, shared_only=False):
    if len(run_dirs) < 2:
        raise CompareError("give at least two run directories, the baseline first")
    arms, dropped = pair_arms(load_arms(run_dirs), shared_only)
    truth_path, truth = (truth_path, load_truth(truth_path)) if truth_path else discover_truth(arms)
    summaries = [summarize(arm, truth) for arm in arms]
    tests = [paired_test(arms[0], arm, truth, label) for arm in arms[1:] for label in OUTCOMES]
    return {"baseline": arms[0]["label"], "truth": truth_path, "alerts_dropped": dropped, "arms": summaries, "tests": tests,
            "warnings": fairness_warnings(arms, summaries)}


def markdown(result):
    parts = [
        f"# A/B comparison against `{result['baseline']}`",
        markdown_table(result["arms"], ARM_COLUMNS),
        "## Paired tests",
        markdown_table(result["tests"], TEST_COLUMNS),
        f"Exact two-sided McNemar test on the same alerts. Only alerts where the two arms disagree count, and fewer than {MIN_DISCORDANT} "
        f"disagreements can never reach p < {ALPHA}. No significant difference does not mean the arms are equal. "
        f"The {len(result['tests'])} p-values are not corrected for multiple comparisons.",
    ]
    if result["alerts_dropped"]:
        parts.append(f"{result['alerts_dropped']} alert(s) not present in every run were left out.")
    if result["warnings"]:
        parts += ["## Warnings", "\n".join(f"- {warning}" for warning in result["warnings"])]
    return "\n\n".join(parts)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Paired comparison of triage runs over the same alerts.")
    parser.add_argument("run_dirs", nargs="+", help="run directories, the baseline first")
    parser.add_argument("--truth", help="default: the truth file the runs recorded")
    parser.add_argument("--shared-only", action="store_true", help="compare only the alerts present in every run")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = compare(args.run_dirs, args.truth, args.shared_only)
    except (ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=1) if args.json else markdown(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
