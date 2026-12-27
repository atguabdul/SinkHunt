# SinkHunt — TASKS

Rust secure-coding review linter (static). Flags risky coding patterns and writes a reviewer report. Defensive tool; no exploitation, no target execution.

- [x] task-1 (Codex): scaffold — CLI, YAML rule engine, OSV dep audit, Markdown/JSON report, tests, README
- [x] task-2 (Claude): 6 Rust rule packs (Codex declined the security-framed packs), fixtures, test rewrite
- [x] task-3 (Claude): precision pass — tightened process-exec/outbound-http/path-join; bidirectional nearby_ok; skip build.rs/tests
- [x] task-4 (Claude): amplify mechanism (exec-from-writable -> high); tightened deserialize; git-URL clone; README/tasks

## Verified
- unit tests 2/2; smoke-scan on Sonora 0.55.2: 1286 -> 447 leads, 2 HIGH both in updates/install.rs
