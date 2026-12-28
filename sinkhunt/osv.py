import json
import math
import tomllib
from http.client import HTTPException
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .engine import local


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def query(batch):
    data = {"queries": [{"package": {"ecosystem": "crates.io", "name": name},
                         "version": version} for name, version in batch]}
    request = Request("https://api.osv.dev/v1/querybatch",
                      json.dumps(data).encode(), {"Content-Type": "application/json"})
    with build_opener(NoRedirect()).open(request, timeout=8) as response:
        return json.load(response)["results"]


def details(ids):
    """Fetch unique records sequentially. Missing records are reported by audit."""
    opener = build_opener(NoRedirect())
    records = {}
    for advisory_id in dict.fromkeys(ids):
        url = "https://api.osv.dev/v1/vulns/" + quote(advisory_id, safe="")
        try:
            with opener.open(url, timeout=8) as response:
                record = json.load(response)
            if isinstance(record, dict) and record:
                records[advisory_id] = record
        except (OSError, HTTPException, ValueError, RecursionError):
            continue
    return records


def _score(value):
    """Accept a numeric base score or calculate one from a CVSS v3 vector."""
    if isinstance(value, bool):
        return None
    try:
        if not str(value).startswith(("CVSS:3.0/", "CVSS:3.1/")):
            score = float(value)
            return score if 0 <= score <= 10 else None

        # FIRST CVSS v3.1 specification, section 7.1 (also applies to v3.0).
        metrics = dict(item.split(":") for item in value.split("/")[1:])
        changed = {"U": False, "C": True}[metrics["S"]]
        weights = {"N": 0, "L": .22, "H": .56}
        iss = 1 - math.prod(1 - weights[metrics[key]] for key in "CIA")
        impact = 6.42 * iss
        if changed:
            impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[metrics["AV"]]
        ac = {"L": .77, "H": .44}[metrics["AC"]]
        pr = {"N": .85, "L": .68 if changed else .62,
              "H": .50 if changed else .27}[metrics["PR"]]
        ui = {"N": .85, "R": .62}[metrics["UI"]]
        if impact <= 0:
            return 0
        base = (impact + 8.22 * av * ac * pr * ui) * (1.08 if changed else 1)
        return math.ceil(round(min(base, 10), 5) * 10) / 10
    except (KeyError, TypeError, ValueError, OverflowError):
        return None


def _fixed(record):
    """Fixed versions the advisory lists, in order, for the reviewer's check hint."""
    out = []
    for aff in record.get("affected", []) or []:
        if not isinstance(aff, dict):
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in (rng.get("events", []) or []) if isinstance(rng, dict) else []:
                if isinstance(ev, dict) and ev.get("fixed") and str(ev["fixed"]) not in out:
                    out.append(str(ev["fixed"]))
    return ", ".join(out)


def _severity(record):
    db = record.get("database_specific")
    db = db if isinstance(db, dict) else {}
    entries = record.get("severity")
    entries = [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []
    label = str(db.get("severity", "")).strip().lower()
    kinds = [label, db.get("type"), record.get("type"), *(e.get("type") for e in entries)]
    informational = {"informational", "unmaintained", "unsound", "notice"}
    is_info = bool(db.get("informational")) or any(
        str(k).strip().lower() in informational for k in kinds)
    scores = [_score(db.get("severity")), *(_score(e.get("score")) for e in entries)]
    score = max((s for s in scores if s is not None), default=None)
    if score is not None:
        # a real CVSS score wins, so an "unsound" advisory with a high score is not hidden
        return "high" if score >= 7 else "medium" if score >= 4 else "low"
    if is_info:
        return "low"
    return {"critical": "high", "high": "high", "low": "low"}.get(label, "medium")


def audit(root, notes):
    path = root / "Cargo.lock"
    leads = []
    if not path.is_file() or not local(path, root):
        notes.append("OSV skipped. No local Cargo.lock.")
        return leads
    try:
        packages = tomllib.loads(path.read_text(encoding="utf8")).get("package", [])
        crates = sorted({(p["name"], p["version"]) for p in packages
                         if p.get("source") in {
                             "registry+https://github.com/rust-lang/crates.io-index",
                             "sparse+https://index.crates.io/"}})
        cache = {}
        for start in range(0, len(crates), 500):
            batch = crates[start:start+500]
            results = query(batch)
            ids = dict.fromkeys(a["id"] for result in results for a in result.get("vulns", [])
                                if a["id"] not in cache)
            if ids:
                try:
                    records = details(ids)
                except (OSError, HTTPException, ValueError):
                    records = {}
                for advisory_id in ids:
                    cache[advisory_id] = records.get(advisory_id) or {}
                    if not cache[advisory_id]:
                        notes.append(f"OSV details unavailable for {advisory_id}. Using medium severity.")
            for (name, version), result in zip(batch, results, strict=True):
                if result.get("next_page_token"):
                    notes.append(f"OSV results truncated for {name} {version}.")
                for advisory in result.get("vulns", []):
                    advisory_id = advisory["id"]
                    record = cache[advisory_id]
                    if record.get("withdrawn"):
                        continue
                    summary = record.get("summary")
                    summary = " ".join(summary.split()) if isinstance(summary, str) else ""
                    fixed = _fixed(record)
                    check = ("Read the advisory; confirm the version is in range. "
                             + (f"Fixed in: {fixed}." if fixed else "No fixed version is listed."))
                    leads.append(dict(id=advisory_id, title=summary[:120] or advisory_id,
                                      file="Cargo.lock", line=None, snippet=f"{name} {version}",
                                      severity=_severity(record), nearby_ok=False, amplified=False,
                                      why=f"{advisory_id}: {summary or 'OSV lists this version.'}",
                                      check=check))
        notes.append(f"OSV checked {len(crates)} crates.io versions. Other sources excluded.")
    except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError) as error:
        notes.append(f"OSV audit incomplete: {error}")
    return leads
