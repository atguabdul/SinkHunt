from html import escape
import json
import re

from .engine import LEVELS

HEADER = ("Manual review leads only. No vulnerabilities are confirmed. "
          "No target code was executed.")


def build(leads, notes, minimum):
    selected = [x for x in leads if LEVELS.index(x["severity"]) >= LEVELS.index(minimum)]
    selected.sort(key=lambda x: (-LEVELS.index(x["severity"]), x["nearby_ok"]))
    counts = {s: sum(x["severity"] == s for x in selected) for s in reversed(LEVELS)}
    return dict(header=HEADER, minimum=minimum, counts=counts, notes=notes, leads=selected)


def sarif(data):
    levels = {"high": "error", "medium": "warning", "low": "note"}
    rules = {}
    results = []
    for lead in data["leads"]:
        rule_id, title = lead["id"], lead["title"]
        why, check = lead["why"], lead["check"]
        key = (rule_id, title, why, check)
        if key not in rules:
            description = f"{why}\n\n{check}"
            rules[key] = {
                "id": rule_id,
                "name": title,
                "shortDescription": {"text": title},
                "fullDescription": {"text": description},
                "help": {"text": description},
            }

        location = {"artifactLocation": {"uri": lead["file"]}}
        if lead["line"] is not None:
            location["region"] = {"startLine": lead["line"]}
        severity = lead["severity"]
        results.append({
            "ruleId": rule_id,
            "level": levels[severity],
            "message": {"text": f"{title} — {why}"},
            "locations": [{"physicalLocation": location}],
            "properties": {"severity": severity},
        })

    driver = {
        "name": "SinkHunt",
        "informationUri": "https://github.com/atguabdul/SinkHunt",
        "rules": list(rules.values()),
    }
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }, indent=2)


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
        rows.extend(["", f"## {escape(lead['severity'])} · {escape(lead['title'])} ({escape(lead['id'])})", "",
                     f"<code>{escape(location)}</code>", "", fence, snippet, fence, "",
                     f"**Why** {escape(lead['why'])}", "", f"**Check** {escape(lead['check'])}", "",
                     f"Nearby mitigating pattern: {lead['nearby_ok']}"])
    return "\n".join(rows) + "\n"
