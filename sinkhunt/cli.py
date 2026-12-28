import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess

import yaml

from . import engine
from .engine import LEVELS, local
from .osv import audit
from .report import build, markdown, sarif

URL = re.compile(r"(?i)^(?:https?://|git@|github\.com/|gitlab\.com/)")


def fetch(project):
    """Return a local folder to scan, shallow-cloning first when given a git URL."""
    if not URL.match(project):
        return Path(project).resolve()
    if not shutil.which("git"):
        raise ValueError("git is needed to clone a URL; clone it yourself and pass the folder")
    name = re.sub(r"[^A-Za-z0-9_.-]", "_",
                  project.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")) or "repo"
    dest = Path("work") / name
    if dest.exists() or dest.is_symlink():
        raise ValueError(f"{dest} already exists; remove it or pass the folder directly")
    url = project if ("://" in project or project.startswith("git@")) else "https://" + project
    dest.parent.mkdir(exist_ok=True)
    subprocess.run(["git", "clone", "--depth", "1", "--", url, str(dest)],
                   check=True, timeout=600)
    return dest.resolve()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local Rust review and dependency audit")
    parser.add_argument("project", help="path to a Rust project, or a git URL to shallow-clone")
    parser.add_argument("--out", type=Path, default=Path("sinkhunt-report.md"))
    parser.add_argument("--json", type=Path)
    parser.add_argument("--sarif", type=Path, metavar="PATH", help="write a SARIF 2.1.0 report")
    parser.add_argument("--min-severity", choices=LEVELS, default="low")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--engine", choices=("regex", "ast"), default="regex")
    args = parser.parse_args(argv)
    try:
        root = fetch(args.project)
        manifest = root / "Cargo.toml"
        if not manifest.is_file() or not local(manifest, root):
            parser.error("Expected a local project containing Cargo.toml")
        outputs = [(args.out, markdown)]
        if args.json:
            outputs.append((args.json, lambda data: json.dumps(data, indent=2)))
        if args.sarif:
            outputs.append((args.sarif, sarif))
        if len({path.resolve() for path, _ in outputs}) != len(outputs):
            parser.error("Use distinct report paths")
        for path, _ in outputs:
            if path.exists() or path.is_symlink() or path.suffix.lower() == ".rs":
                parser.error(f"Choose a new report filename: {path}")
        notes = []
        if args.engine == "ast":
            from . import ast_engine
            leads = ast_engine.scan(root, notes)
        else:
            leads = engine.scan(root, notes)
        if args.offline:
            notes.append("OSV skipped in offline mode.")
        else:
            leads.extend(audit(root, notes))
        data = build(leads, notes, args.min_severity)
        for path, render in outputs:
            body = render(data)
            with path.open("x", encoding="utf8") as report:
                report.write(body)
            print(f"Wrote {path}")
        for note in notes:
            print(note)
    except (OSError, ValueError, KeyError, TypeError, re.error, yaml.YAMLError,
            subprocess.SubprocessError) as error:
        parser.error(str(error))
