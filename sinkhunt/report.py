from html import escape
import re

from .engine import LEVELS

HEADER = ("Manual review leads only. No vulnerabilities are confirmed. "
          "No target code was executed.")


def build(leads, notes, minimum):
    selected = [x for x in leads if LEVELS.index(x["severity"]) >= LEVELS.index(minimum)]
    selected.sort(key=lambda x: (-LEVELS.index(x["severity"]), x["nearby_ok"]))
    counts = {s: sum(x["severity"] == s for x in selected) for s in reversed(LEVELS)}
    return dict(header=HEADER, minimum=minimum, counts=counts, notes=notes, leads=selected)


def markdown(data):
    rows = ["# SinkHunt", "", HEADER, "", f"Minimum priority: {data['minimum']}", "",
            "| Severity | Leads |", "|---|---:|"]
    rows.extend(f"| {key} | {count} |" for key, count in data["counts"].items())
    rows.append("")
    rows.extend(f"- <code>{escape(note)}</code>" for note in data["notes"])
    for lead in data["leads"]:
        location = lead["file"]
        if lead["line"]:
            location += f":{lead['line']}"
        snippet = lead["snippet"]
        fence = "`" * max([3] + [len(run)+1 for run in re.findall("`+", snippet)])
        rows.extend(["", f"## {lead['severity']} · {lead['title']} ({lead['id']})", "",
                     f"<code>{escape(location)}</code>", "", fence, snippet, fence, "",
                     f"**Why** {lead['why']}", "", f"**Check** {lead['check']}", "",
                     f"Nearby mitigating pattern: {lead['nearby_ok']}"])
    return "\n".join(rows) + "\n"
