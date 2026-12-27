import json
import tomllib
from http.client import HTTPException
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


def audit(root, notes):
    path = root / "Cargo.lock"
    leads = []
    if not path.is_file() or not local(path, root):
        notes.append("OSV skipped. No local Cargo.lock.")
        return leads
    try:
        packages = tomllib.loads(path.read_text(encoding="utf8"))["package"]
        crates = sorted({(p["name"], p["version"]) for p in packages
                         if p.get("source") in {
                             "registry+https://github.com/rust-lang/crates.io-index",
                             "sparse+https://index.crates.io/"}})
        for start in range(0, len(crates), 500):
            batch = crates[start:start+500]
            for (name, version), result in zip(batch, query(batch), strict=True):
                if result.get("next_page_token"):
                    notes.append(f"OSV results truncated for {name} {version}.")
                for advisory in result.get("vulns", []):
                    leads.append(dict(id=advisory["id"], title="Dependency advisory",
                                      file="Cargo.lock", line=None, snippet=f"{name} {version}",
                                      severity="medium", nearby_ok=False,
                                      why="OSV lists this version. Medium is a review priority.",
                                      check="Read the advisory and verify applicability and fixed versions."))
        notes.append(f"OSV checked {len(crates)} crates.io versions. Other sources excluded.")
    except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError) as error:
        notes.append(f"OSV audit incomplete: {error}")
    return leads
