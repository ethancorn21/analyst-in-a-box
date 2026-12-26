import re
from datetime import datetime, timedelta, timezone

UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
RELATIVE = re.compile(r"([+-]?)(\d+(?:\.\d+)?)\s*([smhdw])")
FRACTION = re.compile(r"\.(\d+)(?=[+-]\d\d:?\d\d$|$)")


class TimeSpecError(ValueError):
    pass


def parse_time(value):
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        seconds = value / 1000 if value > 1e11 else value
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    text = str(value or "").strip()
    if not text:
        raise TimeSpecError("empty timestamp")
    if re.fullmatch(r"\d{9,}(\.\d+)?", text):
        return parse_time(float(text))
    text = text.replace("Z", "+00:00").replace("z", "+00:00")
    text = FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise TimeSpecError(f"cannot read timestamp {text!r}: use ISO-8601")
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def iso(moment):
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_duration(value):
    if isinstance(value, timedelta):
        return value
    if isinstance(value, (int, float)):
        return timedelta(seconds=value)
    match = RELATIVE.fullmatch(str(value).strip().lower())
    if not match:
        raise TimeSpecError(f"cannot read duration {value!r}: use 90m, 2h, 30d")
    seconds = float(match.group(2)) * UNITS[match.group(3)]
    return timedelta(seconds=-seconds if match.group(1) == "-" else seconds)


def window_end(alert_time, window, now=None):
    if str(window).strip().lower() == "now":
        return max(alert_time, now or datetime.now(timezone.utc))
    return alert_time + parse_duration(window)


def resolve(spec, alert_time, as_of):
    text = str(spec if spec is not None else "").strip().lower()
    if text in ("", "now"):
        return as_of
    match = RELATIVE.fullmatch(text)
    if match:
        return alert_time + parse_duration(text)
    try:
        return parse_time(spec)
    except TimeSpecError:
        raise TimeSpecError(f"cannot read time {spec!r}: use -24h, -30d, +30m, now, or an ISO-8601 timestamp")
