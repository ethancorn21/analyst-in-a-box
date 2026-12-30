import fnmatch
import re


class QueryError(ValueError):
    pass


DIALECT = """Query dialect (JSONL replay adapter):
  filters separated by spaces are ANDed: field=value field!=value field>n field<n field>=n field<=n
  values: "quoted strings", bare words, * wildcards (field=* means the field is present), /regex/ or /regex/i
  in(field, values=[a, b]) matches any of several values; "free text" or a bare word matches any field
  no OR. After a pipe: groupBy(f) or groupBy([f, g]) (adds _count and _first, the earliest time), count(), select([f, g]),
  head(n) (earliest), tail(n) (latest), sort(f, order=asc|desc), or more filters
  example: user.name="ava.diaz" event.action=signin | groupBy([source.ip, device.id])"""

FILTER = re.compile(
    r"""^(?:
    in\s*\(\s*(?:field\s*=\s*)?"?(?P<in_field>[@\#\w.\-]+)"?\s*,\s*values\s*=\s*\[(?P<in_values>[^\]]*)\]\s*\)
    | (?P<field>[@\#\w.\-]+)\s*(?P<op>!=|>=|<=|=|>|<)\s*(?P<value>.+)
    | (?P<free>.+)
    )$""",
    re.X | re.S,
)
STAGE = re.compile(r"^(?P<name>\w+)\s*\((?P<args>.*)\)$", re.S)
NEGATED = re.compile(r"(?i)^not\s*\((?P<inside>.*)\)$", re.S)


def flatten(event, prefix=""):
    out = {}
    for key, value in event.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(flatten(value, name + "."))
        else:
            out[name] = value
    return out


class IndexedRow(dict):
    __slots__ = ("haystack",)


def haystack(row):
    text = getattr(row, "haystack", None)
    if text is None:
        text = "\x00".join(as_text(v).lower() for v in row.values())
        if isinstance(row, IndexedRow):
            row.haystack = text
    return text


def split_outside(text, separators):
    parts, current, depth, quote = [], [], 0, None
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            current.append(char)
            if char == "\\" and index + 1 < len(text):
                current.append(text[index + 1])
                index += 1
            elif char == quote:
                quote = None
        elif char == '"' or (char == "/" and current and current[-1] in "=(<>!"):
            quote = char
            current.append(char)
        elif char in "([":
            depth += 1
            current.append(char)
        elif char in ")]":
            depth -= 1
            current.append(char)
        elif char in separators and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        index += 1
    if quote:
        raise QueryError(f"unclosed {quote} in {text!r}")
    parts.append("".join(current).strip())
    return parts


def unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1].replace('\\"', '"')
    return value


def as_text(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


def as_number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def values_of(row, field):
    value = row.get(field)
    return value if isinstance(value, list) else [value]


def value_matcher(raw):
    raw = raw.strip()
    regex = re.fullmatch(r"/(.+)/(i?)", raw, re.S)
    if regex:
        try:
            pattern = re.compile(regex.group(1), re.I if regex.group(2) else 0)
        except re.error as error:
            raise QueryError(f"bad regex {raw}: {error}")
        return lambda value: value is not None and bool(pattern.search(as_text(value)))
    text = unquote(raw)
    if text == "*":
        return lambda value: value not in (None, "", [])
    if "*" in text:
        lowered = text.lower()
        return lambda value: value is not None and fnmatch.fnmatchcase(as_text(value).lower(), lowered)
    lowered = text.lower()
    return lambda value: as_text(value).lower() == lowered


def reject_unsupported(terms):
    for term in terms:
        if term in ("OR", "AND", "NOT", "or", "||", "&&"):
            raise QueryError(f"{term} is not supported: filters are ANDed. For several values of one field use in(field, values=[a, b]); for different fields run separate queries")
        if term in ("in", "IN") or re.match(r"(?i)^in\s*\((?!.*values\s*=)", term):
            raise QueryError('write in(field, values=["a", "b"]), with the field name inside the parentheses')
        if term.startswith("("):
            raise QueryError("parentheses are not supported: filters are ANDed. For several values of one field use in(field, values=[a, b])")


def negated_terms(term):
    match = NEGATED.match(term.strip())
    if not match:
        return None
    terms = [inner for inner in split_outside(match.group("inside"), " ") if inner]
    if not terms:
        raise QueryError("not() needs at least one filter inside the parentheses")
    reject_unsupported(terms)
    return terms


def compile_filter(term):
    negated = negated_terms(term)
    if negated is not None:
        excluded = [compile_filter(inner) for inner in negated]
        return lambda row: not all(matches(row) for matches in excluded)
    match = FILTER.match(term.strip())
    if not match:
        raise QueryError(f"cannot read filter {term!r}")
    if match.group("in_field"):
        field = match.group("in_field")
        matchers = [value_matcher(v) for v in split_outside(match.group("in_values"), ",") if v]
        return lambda row: any(m(v) for v in values_of(row, field) for m in matchers)
    if match.group("field"):
        field, op, raw = match.group("field"), match.group("op"), match.group("value")
        if op in ("=", "!="):
            matcher = value_matcher(raw)
            if op == "=":
                return lambda row: any(matcher(v) for v in values_of(row, field))
            return lambda row: not any(matcher(v) for v in values_of(row, field))
        bound = as_number(unquote(raw))
        if bound is None:
            raise QueryError(f"{field}{op}{raw}: comparison needs a number; to limit time use the query window (start, end)")
        compare = {">": lambda a: a > bound, "<": lambda a: a < bound, ">=": lambda a: a >= bound, "<=": lambda a: a <= bound}[op]
        return lambda row: any(as_number(v) is not None and compare(as_number(v)) for v in values_of(row, field))
    needle = unquote(match.group("free")).lower()
    if needle.startswith("/"):
        raise QueryError(f"a regex needs a field: field=/{needle.strip('/')}/")
    return lambda row: needle in haystack(row)


def field_list(args):
    args = args.strip()
    if args.startswith("[") and args.endswith("]"):
        args = args[1:-1]
    fields = [unquote(f) for f in split_outside(args, ",") if f.strip()]
    for field in fields:
        if not re.fullmatch(r"[@\#\w.\-]+", field):
            raise QueryError(f"bad field name {field!r}")
    return fields


def run_stage(rows, stage, timestamp_field):
    match = STAGE.match(stage)
    if not match:
        terms = [t for t in split_outside(stage, " ") if t]
        reject_unsupported(terms)
        keep = [compile_filter(t) for t in terms]
        return [r for r in rows if all(f(r) for f in keep)], False
    name, args = match.group("name").lower(), match.group("args")
    if name in ("in", "not"):
        keep = compile_filter(stage)
        return [r for r in rows if keep(r)], False
    if name == "groupby":
        fields = field_list(args.split("function", 1)[0].rstrip(", "))
        if not fields:
            raise QueryError("groupBy needs at least one field")
        counts, first = {}, {}
        for row in rows:
            key = tuple(as_text(row.get(f)) if row.get(f) is not None else None for f in fields)
            counts[key] = counts.get(key, 0) + 1
            stamp = as_text(row.get(timestamp_field)) if row.get(timestamp_field) is not None else ""
            if stamp and (key not in first or stamp < first[key]):
                first[key] = stamp
        grouped = [{**dict(zip(fields, key)), "_count": n, **({"_first": first[key]} if key in first else {})} for key, n in counts.items()]
        grouped.sort(key=lambda r: -r["_count"])
        return grouped, True
    if name == "count":
        distinct = re.search(r"distinct\s*=\s*true", args, re.I)
        field = args.split(",")[0].strip()
        if distinct and field:
            return [{"_count": len({as_text(r.get(field)) for r in rows if r.get(field) is not None})}], True
        return [{"_count": len(rows)}], True
    if name in ("select", "table"):
        fields = field_list(args)
        return [{f: r.get(f) for f in fields} for r in rows], False
    if name in ("head", "tail"):
        try:
            count = int(args.strip() or 10)
        except ValueError:
            raise QueryError(f"{name}() needs a number")
        ordered = sorted(rows, key=lambda r: as_text(r.get(timestamp_field)))
        return (ordered[:count] if name == "head" else ordered[-count:]), False
    if name == "sort":
        parts = split_outside(args, ",")
        field = unquote(parts[0])
        descending = any(re.search(r"order\s*=\s*desc", p, re.I) for p in parts[1:])
        numeric = all(as_number(r.get(field)) is not None for r in rows if r.get(field) is not None)
        key = (lambda r: as_number(r.get(field)) or 0) if numeric else (lambda r: as_text(r.get(field)))
        return sorted(rows, key=key, reverse=descending), False
    raise QueryError(f"unknown function {name}(): use groupBy, count, select, head, tail, sort")


def execute(rows, expr, timestamp_field="@timestamp"):
    stages = split_outside(expr.strip(), "|")
    if not stages[0] and len(stages) == 1:
        raise QueryError("empty query")
    first = [t for t in split_outside(stages[0], " ") if t]
    reject_unsupported(first)
    keep = [compile_filter(t) for t in first]
    result = [r for r in rows if all(f(r) for f in keep)]
    aggregated = False
    for stage in stages[1:]:
        if not stage:
            raise QueryError("empty stage after |")
        result, aggregated_here = run_stage(result, stage, timestamp_field)
        aggregated = aggregated or aggregated_here
    return result, aggregated
