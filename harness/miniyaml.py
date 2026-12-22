import json
import re


class YamlError(ValueError):
    pass


def load_file(path):
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    if path.endswith(".json"):
        return json.loads(text)
    return loads(text)


def loads(text):
    lines = []
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = strip_comment(raw).rstrip()
        if not stripped.strip() or stripped.strip() == "---":
            continue
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise YamlError(f"line {number}: tabs are not allowed for indentation")
        lines.append((number, len(stripped) - len(stripped.lstrip()), stripped.strip()))
    if not lines:
        return {}
    value, position = parse_block(lines, 0, lines[0][1])
    if position != len(lines):
        raise YamlError(f"line {lines[position][0]}: unexpected indentation")
    return value


def strip_comment(line):
    quote = None
    for index, char in enumerate(line):
        if quote:
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1] in " \t"):
            return line[:index]
    return line


def parse_block(lines, position, indent):
    if lines[position][2].startswith("- ") or lines[position][2] == "-":
        return parse_list(lines, position, indent)
    return parse_map(lines, position, indent)


def parse_list(lines, position, indent):
    items = []
    while position < len(lines):
        number, current, text = lines[position]
        if current < indent:
            break
        if current > indent or not (text.startswith("- ") or text == "-"):
            raise YamlError(f"line {number}: expected a list item at indent {indent}")
        body = text[1:].strip()
        if not body:
            raise YamlError(f"line {number}: nested blocks inside list items are not supported")
        if re.match(r"^[\w.@-]+\s*:(\s|$)", body) and not body.startswith(("'", '"')):
            raise YamlError(f"line {number}: mappings inside list items are not supported")
        items.append(scalar(body, number))
        position += 1
    return items, position


def parse_map(lines, position, indent):
    result = {}
    while position < len(lines):
        number, current, text = lines[position]
        if current < indent:
            break
        if current > indent:
            raise YamlError(f"line {number}: unexpected indentation")
        match = re.match(r"^(\"[^\"]*\"|'[^']*'|[^:]+?)\s*:(?:\s+(.*))?$", text)
        if not match:
            raise YamlError(f"line {number}: expected 'key: value'")
        key = match.group(1).strip("'\"")
        if key in result:
            raise YamlError(f"line {number}: duplicate key {key!r}")
        rest = match.group(2)
        position += 1
        if rest is not None and rest.strip():
            result[key] = scalar(rest.strip(), number)
        elif position < len(lines) and lines[position][1] > indent:
            result[key], position = parse_block(lines, position, lines[position][1])
        elif position < len(lines) and lines[position][1] == indent and lines[position][2].startswith("- "):
            result[key], position = parse_list(lines, position, indent)
        else:
            result[key] = None
    return result, position


def scalar(text, number):
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [scalar(part.strip(), number) for part in split_inline(inner)] if inner else []
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        out = {}
        for part in split_inline(inner) if inner else []:
            if ":" not in part:
                raise YamlError(f"line {number}: expected key: value inside {{}}")
            key, value = part.split(":", 1)
            out[key.strip().strip("'\"")] = scalar(value.strip(), number)
        return out
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if len(text) >= 2 and text[0] == text[-1] == '"':
        try:
            return json.loads(text)
        except ValueError:
            raise YamlError(f"line {number}: bad double-quoted string {text}")
    lowered = text.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("null", "~"):
        return None
    if re.fullmatch(r"[+-]?\d+", text):
        return int(text)
    if re.fullmatch(r"[+-]?(\d+\.\d*|\.\d+)([eE][+-]?\d+)?", text):
        return float(text)
    return text


def split_inline(text):
    parts, current, depth, quote = [], [], 0, None
    for char in text:
        if quote:
            current.append(char)
            if char == quote:
                quote = None
            continue
        if char in "'\"":
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    if current:
        parts.append("".join(current).strip())
    return parts
