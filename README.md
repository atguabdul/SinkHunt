# SinkHunt

SinkHunt is a defensive Rust secure-coding review linter for local projects.
**All results are manual review leads. No vulnerability is confirmed.**
It reads Rust files and Cargo.lock without building or executing the project.

## Run in PowerShell

Use Python 3.11 or newer from this directory.

~~~powershell
python -m pip install -r requirements.txt
python -m sinkhunt C:\projects\example --out review.md --json review.json --min-severity low
# scan a GitHub repo directly (shallow clone into .\work):
python -m sinkhunt https://github.com/owner/repo.git --out review.md --min-severity medium
python -m unittest discover -v
~~~

Pass a local folder, or a git URL to shallow-clone into `work/` first (needs git).
Tip: `--min-severity medium` gives the focused view (hides the low-severity hygiene
leads). The project must contain Cargo.toml. Markdown defaults to sinkhunt-report.md.
Choose fresh filenames for each run. Existing files are protected. Reports include
source excerpts, so keep them private. Counts reflect the selected minimum
(low, medium, or high). Ties favor leads without a mitigating match.

By default the audit sends crates.io package names and versions from Cargo.lock
to https://api.osv.dev/v1/querybatch using HTTPS. Use --offline to prevent this.
Local, git and alternative registry dependencies are excluded. Missing lockfiles
and failed queries appear in the notes. Each advisory is graded by its OSV severity
(CVSS score or informational type: unmaintained/notice -> low), withdrawn advisories
are skipped, and the check hint lists any fixed version. The tests mock OSV.

## GUI

Run `python -m sinkhunt.gui` from this directory. Browse to a Rust project or
enter a git URL, choose the scan options, and click **Scan**. Select a lead
to inspect it or use **Save report…** to create a new Markdown, JSON, or SARIF file.
**Offline** skips OSV. Cloning a git URL still requires network access.

The Tkinter GUI can be packaged as a Windows executable with PyInstaller later.

## Rule packs

Review points the linter raises (each is a lead, not a finding):

- **outbound-http** — HTTP requests whose address may be unvalidated (SSRF-class).
- **process-exec** — spawning an external process; escalates to **high** when the
  executable sits in a user-writable dir (cache/temp/LOCALAPPDATA) — the pattern
  behind updater/installer privilege-escalation.
- **fs-access** / **path-join** — file read/write and path building from external input.
- **ffi-boundary** — FFI and raw-pointer/transmute memory operations.
- **untrusted-deserialize** — parsing external data (network/IPC/provider responses).
- **hash-without-signature** — integrity by checksum with no signature verification.
- **safety-comment** / **unfinished** — missing `// SAFETY:` notes and todo!/unimplemented!.

A `nearby_ok` match (a validation/signature/canonicalize call within the window,
above or below) lowers a lead one step; an `amplify` match (a risk amplifier such
as a writable path) raises it one step. The scanner skips `.git`, `target`,
`node_modules`, test/example/bench dirs, `build.rs`, and symlinks. Matching is
line-based: it can miss multiline expressions and match inside strings. A comment
alone cannot establish correctness — every lead needs a human to confirm it.

## Add a rule pack

Create a trusted YAML list under sinkhunt/patterns with a .yml extension.
For example, to check for leftover debugging macros use

~~~yaml
- id: debug-output
  title: Review debug output
  severity: low
  why: Temporary diagnostics can clutter logs.
  check: Confirm that this output is intentional.
  regexes: ['\bdbg!\s*\(']
~~~

Each regex uses Python re syntax. Any match produces one lead per rule per line.
Optional `nearby_ok` regexes are checked within `lines` of the match (default 3,
both above and below); a match lowers priority one step. Optional `amplify` regexes
raise priority one step when a risk amplifier is nearby. Priority is clamped to the
low–high range. Add small examples in tests/fixtures and update tests/test_rules.py.
