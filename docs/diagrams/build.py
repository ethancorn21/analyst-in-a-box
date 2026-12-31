#!/usr/bin/env python3
import ast
import pathlib
from html import escape

HERE = pathlib.Path(__file__).resolve().parent
HARNESS = HERE.parent.parent / "harness"
WIDTH = 760
LINE = 16
SKEW = 12
POINT = 14

STYLE = """
svg{--bg:#ffffff;--fg:#17191c;--line:#5b616b;--fill:#f3f4f6;font-family:system-ui,sans-serif}
@media (prefers-color-scheme:dark){svg{--bg:#15171a;--fg:#e8e9eb;--line:#a0a6b0;--fill:#23262b}}
.bg{fill:var(--bg)}
.node{fill:var(--fill);stroke:var(--line);stroke-width:1.4}
.wire{fill:none;stroke:var(--line);stroke-width:1.3}
.head{fill:var(--line)}
.frame{fill:none;stroke:var(--line);stroke-width:1.2;stroke-dasharray:5 4}
text{fill:var(--fg);font-size:12.5px}
.note{font-size:11.5px;fill:var(--line)}
"""


class Node:
    def __init__(self, kind, cx, cy, w, h):
        self.kind, self.cx, self.cy, self.w, self.h = kind, cx, cy, w, h
        self.x0, self.x1 = cx - w / 2, cx + w / 2
        self.y0, self.y1 = cy - h / 2, cy + h / 2

    def left(self, dy=0):
        inset = SKEW / 2 if self.kind == "input" else 0
        inset = POINT * abs(dy) / (self.h / 2) if self.kind == "llm" else inset
        return (self.x0 + inset, self.cy + dy)

    def right(self, dy=0):
        x, y = self.left(dy)
        return (2 * self.cx - x, y)

    def top(self, x=None):
        return (self.cx if x is None else x, self.y0)

    def bottom(self, x=None):
        return (self.cx if x is None else x, self.y1)


class Diagram:
    def __init__(self, name, title, height, legend=True):
        self.name, self.title, self.height = name, title, height
        self.nodes, self.wires, self.under, self.over = [], [], [], []
        if legend:
            self.legend()

    def legend(self):
        y = self.height - 22
        for kind, x, label in (("input", 30, "input"), ("code", 150, "software action"), ("llm", 340, "AI action")):
            self.over.append(shape(Node(kind, x + 18, y, 36, 20)))
            self.over.append(f'<text class="note" x="{x + 44}" y="{y + 4}">{label}</text>')
        self.over.append(f'<rect class="frame" x="520" y="{y - 10}" width="36" height="20"/>')
        self.over.append(f'<text class="note" x="564" y="{y + 4}">AI picks its next step</text>')

    def node(self, kind, cx, cy, w, *lines, h=None, bold=True):
        node = Node(kind, cx, cy, w, h or max(36, LINE * len(lines) + 16))
        for other in self.nodes:
            if node.x0 < other.x1 and other.x0 < node.x1 and node.y0 < other.y1 and other.y0 < node.y1:
                raise ValueError(f"{self.name}: {lines[0]!r} overlaps another node")
        self.nodes.append(node)
        self.over.append(shape(node))
        first = cy - LINE * (len(lines) - 1) / 2 + 4.5
        for index, line in enumerate(lines):
            weight = ' font-weight="600"' if bold and index == 0 and len(lines) > 1 else ""
            self.over.append(f'<text text-anchor="middle"{weight} x="{cx}" y="{first + LINE * index}">{escape(line)}</text>')
        return node

    def wire(self, *points, dashed=False, both=False, head=True):
        for (ax, ay), (bx, by) in zip(points, points[1:]):
            if abs(ax - bx) > 0.01 and abs(ay - by) > 0.01:
                raise ValueError(f"{self.name}: diagonal wire {(ax, ay)} to {(bx, by)}")
        self.wires.append(points)
        path = " ".join(f"{x},{y}" for x, y in points)
        attrs = ' stroke-dasharray="5 4"' if dashed else ""
        attrs += f' marker-end="url(#{self.name}-head)"' if head else ""
        attrs += f' marker-start="url(#{self.name}-head)"' if both else ""
        self.under.append(f'<polyline class="wire" points="{path}"{attrs}/>')

    def label(self, x, y, *lines, anchor="start"):
        for index, line in enumerate(lines):
            self.over.append(f'<text class="note" text-anchor="{anchor}" x="{x}" y="{y + 14 * index}">{escape(line)}</text>')

    def frame(self, x, y, w, h, title):
        self.under.insert(0, f'<rect class="frame" x="{x}" y="{y}" width="{w}" height="{h}" rx="6"/>')
        self.label(x + 10, y + 16, title)

    def check(self):
        for points in self.wires:
            for (ax, ay), (bx, by) in zip(points, points[1:]):
                for n in self.nodes:
                    inner_x = n.x0 + POINT + 1, n.x1 - POINT - 1
                    inner_y = n.y0 + 1, n.y1 - 1
                    if min(ax, bx) < inner_x[1] and max(ax, bx) > inner_x[0] and min(ay, by) < inner_y[1] and max(ay, by) > inner_y[0]:
                        raise ValueError(f"{self.name}: wire {(ax, ay)} to {(bx, by)} runs through a node at {(n.cx, n.cy)}")

    def svg(self):
        self.check()
        head = (f'<marker id="{self.name}-head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                f'orient="auto-start-reverse"><path class="head" d="M0 0L10 5L0 10z"/></marker>')
        body = "\n".join(self.under + self.over)
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {self.height}" width="{WIDTH}" height="{self.height}" '
                f'role="img" aria-label="{escape(self.title)}">\n<style>{STYLE}</style>\n<defs>{head}</defs>\n'
                f'<rect class="bg" width="{WIDTH}" height="{self.height}"/>\n{body}\n</svg>\n')


def shape(n):
    if n.kind == "input":
        points = [(n.x0 + SKEW, n.y0), (n.x1, n.y0), (n.x1 - SKEW, n.y1), (n.x0, n.y1)]
    elif n.kind == "llm":
        points = [(n.x0 + POINT, n.y0), (n.x1 - POINT, n.y0), (n.x1, n.cy), (n.x1 - POINT, n.y1), (n.x0 + POINT, n.y1), (n.x0, n.cy)]
    else:
        points = [(n.x0, n.y0), (n.x1, n.y0), (n.x1, n.y1), (n.x0, n.y1)]
    return f'<polygon class="node" points="{" ".join(f"{x},{y}" for x, y in points)}"/>'


def flow():
    d = Diagram("flow", "How one alert flows from start to score", 690)
    alert = d.node("input", 465, 30, 220, "one old alert")
    prepare = d.node("code", 465, 100, 240, "1. Prepare the alert", "hide how it really ended")
    guide = d.node("input", 70, 170, 130, "data guide")
    d.frame(155, 198, 445, 122, "AI picks every search")
    analyst = d.node("llm", 465, 266, 240, "2. AI analyst investigates", "writes its own searches,",
                     "up to 24 turns")
    logs = d.node("input", 70, 266, 130, "your SIEM logs", bold=False)
    connector = d.node("code", 240, 266, 140, "SIEM connector", "runs each one,", "read-only")
    checks = d.node("code", 465, 372, 240, "3. Safety checks", "did it search? within your rules?")
    reviewer = d.node("llm", 465, 450, 240, "4. Second AI reviewer", "optional, may ask a question")
    closed = d.node("code", 465, 534, 240, "Mark as closed", "no person would look")
    person = d.node("code", 675, 534, 150, "Mark for a person")
    score = d.node("code", 555, 612, 390, "Score card", "compare with what really happened")
    rules = d.node("input", 70, 372, 130, "your rules", "(optional)", bold=False)
    key = d.node("input", 70, 612, 130, "answer key")

    d.wire(alert.bottom(), prepare.top())
    d.wire(prepare.bottom(), analyst.top())
    d.wire(guide.right(), (390, 170), analyst.top(390))
    d.wire(logs.right(), connector.left())
    d.wire(connector.right(), analyst.left(), both=True)
    d.wire(analyst.bottom(), checks.top())
    d.label(473, 340, "harmless")
    d.wire(checks.bottom(), reviewer.top())
    d.wire(reviewer.bottom(), closed.top())
    d.label(473, 496, "agrees, or is off")
    d.wire(rules.right(), checks.left())
    for source in (analyst, checks, reviewer):
        d.wire(source.right(), (675, source.cy), head=False)
    d.label(606, 246, "attack or", "unsure")
    d.label(606, 366, "fails")
    d.label(606, 444, "disagrees")
    d.wire((675, 266), person.top())
    d.wire(closed.bottom(), score.top(closed.cx))
    d.wire(person.bottom(), score.top(person.cx))
    d.wire(key.right(), score.left())
    return d


def one_query():
    d = Diagram("query", "What happens to one log search", 690)
    model = d.node("llm", 300, 30, 280, "AI asks for a log search")
    resolve = d.node("code", 300, 94, 290, "Work out the time range", "for example, the last 24 hours")
    guard = d.node("code", 300, 166, 290, "Safety check", "read-only, and before the cut-off?")
    error = d.node("code", 640, 166, 190, "Tell the AI why")
    clamp = d.node("code", 300, 238, 290, "Cut off at the clock", "nothing later is visible")
    run = d.node("code", 300, 302, 290, "Run the search")
    data = d.node("input", 640, 302, 190, "your SIEM logs")
    norm = d.node("code", 300, 374, 290, "Trim the results", "at most 50 log lines")
    render = d.node("code", 300, 446, 290, "Turn into text", "says so if anything was cut")
    unframe = d.node("code", 300, 518, 290, "Disarm tricks", "log text cannot give the AI orders")
    read = d.node("llm", 300, 596, 280, "AI reads the results")

    spine = (model, resolve, guard, clamp, run, norm, render, unframe, read)
    for above, below in zip(spine, spine[1:]):
        d.wire(above.bottom(), below.top())
    d.wire(guard.right(), error.left())
    d.label(455, 160, "blocked")
    d.wire(error.bottom(), (640, 250), (740, 250), (740, 596), read.right())
    d.wire(data.left(), run.right())
    return d


def delayed_audit():
    d = Diagram("audit", "A second look at closed alerts", 610)
    closed = d.node("input", 360, 30, 230, "closed alerts")
    pick = d.node("code", 360, 96, 290, "Pick 1 in 5", "the same ones if you run it again")
    clock = d.node("code", 360, 168, 290, "Move the clock ahead", "6 hours after the alert")
    brief = d.node("code", 360, 240, 290, "Summarize the first look", "its reason and searches, not results")
    d.frame(30, 286, 490, 118, "a fresh investigation, up to 32 turns")
    model = d.node("llm", 360, 346, 220, "AI auditor", "search more, or decide")
    query = d.node("code", 125, 346, 160, "Search the logs", "results go back")
    prompt = d.node("input", 650, 346, 190, "audit instructions")
    upheld = d.node("code", 140, 500, 190, "Close stands")
    reopened = d.node("code", 360, 500, 190, "Mark for a person")
    failed = d.node("code", 610, 500, 230, "Mark for a person", "the audit did not finish")

    for above, below in ((closed, pick), (pick, clock), (clock, brief), (brief, model)):
        d.wire(above.bottom(), below.top())
    d.wire(model.left(-9), (query.x1, 337))
    d.wire(query.right(9), model.left(9))
    d.wire(prompt.left(), model.right())
    d.wire(model.bottom(), reopened.top())
    d.wire((360, 434), (140, 434), upheld.top())
    d.wire((360, 434), (610, 434), failed.top())
    d.label(148, 454, "agrees")
    d.label(368, 454, "disagrees")
    d.label(618, 454, "no answer or error")
    return d


TIERS = (
    ("what you run", (("__main__", "the commands", "you type"),)),
    ("self-check", (("doctor", "checks this", "installation"),)),
    ("ways to connect", (("mcp_server", "for agents", "with MCP"), ("http_server", "for agents", "with HTTP"))),
    ("the box", (("box_session", "one case, start", "to decision"),)),
    ("SOC engineering", (("engineer", "grades rules", "and log health"), ("artex_bridge", "imports ARTEX", "test results"))),
    ("check and heal", (("purple", "pentest findings", "against logs"), ("heal", "proves a fix,", "keeps the undo"), ("sweep", "live services", "without logs"))),
    ("SOC missions", (("soc", "incidents, hunts,", "rules, plans"), ("surface", "attack paths to", "what matters"))),
    ("world model", (("world", "your tools and", "what they allow"),)),
    ("ways to run", (("staged", "investigator", "and judge"), ("watch", "polls around", "the clock"), ("mutate", "makes new", "test alerts"))),
    ("around a run", (("dossier", "collects search", "results"), ("audit", "second look at", "closed alerts"),
                      ("scorer", "grades the", "results"), ("probe", "checks your", "connector"))),
    ("main analyst", (("runner", "the default", "AI analyst"),)),
    ("close checks", (("verify", "runs the", "close checks"),)),
    ("each check", (("gates", "eight fixed", "close gates"), ("skeptic", "second AI", "reviewer"))),
    ("building blocks", (("adapter", "connects to", "your SIEM"), ("integrity", "did the AI", "search?"), ("policy", "applies your", "rules"),
                         ("models", "talks to the", "AI provider"), ("assets", "finds the", "shipped files"))),
    ("helpers", (("clock", "times and", "cut-offs"), ("query", "searches the", "practice logs"), ("frame", "makes log text", "safe for AI"),
                 ("schema", "field names", "it looks for"), ("miniyaml", "reads settings", "files"))),
)
ASKS_A_MODEL = {"runner", "staged", "audit", "skeptic", "models"}


def imports(path):
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            names = [node.module] if node.module else [alias.name for alias in node.names]
            found |= {name for name in names if (path.parent / f"{name}.py").exists()}
    return found


def check_tiers():
    tier = {name: index for index, (_, modules) in enumerate(TIERS) for name, *_ in modules}
    present = {path.stem for path in HARNESS.glob("*.py")} - {"__init__"}
    if present != set(tier):
        raise ValueError(f"codebase map is stale: {sorted(present ^ set(tier))}")
    for name in present:
        for used in imports(HARNESS / f"{name}.py"):
            if tier[used] <= tier[name]:
                raise ValueError(f"{name} imports {used}, which is not on a lower tier")


def codebase():
    check_tiers()
    below = 56 + 74 * len(TIERS)
    d = Diagram("codebase", "Where each job lives in the code", below + 116, legend=False)
    d.wire((14, 30), (14, below - 64))
    d.label(24, 14, "each file only uses files below it")
    for row, (title, modules) in enumerate(TIERS):
        y = 56 + 74 * row
        d.label(30, y + 4, title)
        for column, (name, *purpose) in enumerate(modules):
            d.node("llm" if name in ASKS_A_MODEL else "code", 188 + 126 * column, y, 120, name, *purpose, h=60)
    d.label(30, below + 8, "inputs")
    for column, (name, purpose) in enumerate((("prompts/", "included"), ("config/", "yours to edit"),
                                              ("data guide", "yours to write"), ("your data", "alerts, answers"))):
        d.node("input", 188 + 140 * column, below + 4, 134, name, purpose, h=48)
    for x, kind, text in ((30, "input", "input"), (150, "code", "software only"), (340, "llm", "asks an AI")):
        d.over.append(shape(Node(kind, x + 18, below + 82, 36, 20)))
        d.label(x + 44, below + 86, text)
    return d


def main():
    for build in (flow, one_query, delayed_audit, codebase):
        diagram = build()
        (HERE / f"{diagram.name}.svg").write_text(diagram.svg(), encoding="utf-8")
        print(diagram.name, "ok")


if __name__ == "__main__":
    main()
