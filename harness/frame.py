import json
import re

RESULT_CHARS = 8000
FRAME_TAG = re.compile(r"<(?=/?(?:tool_result|alert|findings|investigation|proposed_close|followup)\b)", re.I)


def unframe(text):
    return FRAME_TAG.sub(r"\\u003c", text)


def render(result):
    rows = result["rows"]
    notes = [f"rows: {len(rows)}"]
    if result["truncated"]:
        total = result.get("total_hint")
        notes.append(f"TRUNCATED: more rows matched{f' (about {total})' if total else ''}; narrow the query or aggregate")
    if result["aggregated"]:
        notes.append("aggregate result")
    if result["clamped"]:
        notes.append("end clamped to as_of")
    if result.get("untimed_rows"):
        notes.append(f"{result['untimed_rows']} row(s) had no readable timestamp")
    notes.append(f"window {result['window'][0]} .. {result['window'][1]}")
    lines, used, shown = [", ".join(notes)], 0, 0
    for row in rows:
        line = unframe(json.dumps(row, separators=(",", ":"), default=str))
        if used + len(line) > RESULT_CHARS:
            lines.append(f"... {len(rows) - shown} more rows not shown (display limit); narrow the query or aggregate")
            break
        lines.append(line)
        used += len(line)
        shown += 1
    return "\n".join(lines), shown < len(rows)
