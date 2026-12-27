from pathlib import Path
import os
import re

import yaml

LEVELS = ("low", "medium", "high")


SKIP_DIRS = {".git", "target", "node_modules", "tests", "test", "examples", "benches"}
SKIP_FILES = {"build.rs"}


def rules():
    for path in sorted(Path(__file__).with_name("patterns").glob("*.yml")):
        for item in yaml.safe_load(path.read_text(encoding="utf8")):
            info = {k: item[k] for k in ("id", "title", "severity", "why", "check")}
            level = LEVELS.index(info["severity"])
            window = int(item.get("lines", 3))
            hits = list(map(re.compile, item["regexes"]))
            ok = list(map(re.compile, item.get("nearby_ok", [])))
            bad = list(map(re.compile, item.get("amplify", [])))
            if window < 0 or not hits:
                raise ValueError(f"Invalid rule in {path}")
            yield info, level, window, hits, ok, bad


def local(path, root):
    return not path.is_symlink() and path.resolve().is_relative_to(root)


def scan(root, notes):
    checks = list(rules())
    leads = []
    for base, dirs, files in os.walk(root, onerror=lambda e: notes.append(str(e))):
        folder = Path(base)
        dirs[:] = sorted(d for d in dirs if d.lower() not in SKIP_DIRS
                         and local(folder / d, root)
                         and (folder / d).resolve() == folder / d)
        for name in sorted(files):
            path = folder / name
            if not name.endswith(".rs") or name in SKIP_FILES or not local(path, root):
                continue
            try:
                lines = path.read_text(encoding="utf8").splitlines()
            except (OSError, UnicodeError) as error:
                notes.append(f"Skipped {path}: {error}")
                continue
            for i, line in enumerate(lines):
                if line.lstrip().startswith("//"):
                    continue
                for info, level, window, hits, ok, bad in checks:
                    if not any(rx.search(line) for rx in hits):
                        continue
                    span = lines[max(0, i-window):i+window+1]
                    nearby = any(rx.search(near) for rx in ok for near in span)
                    amplified = any(rx.search(near) for rx in bad for near in span)
                    rank = min(len(LEVELS)-1, max(0, level - int(nearby) + int(amplified)))
                    leads.append(dict(info, file=path.relative_to(root).as_posix(),
                                      line=i+1, snippet=line.strip(), nearby_ok=nearby,
                                      amplified=amplified, severity=LEVELS[rank]))
    return leads
