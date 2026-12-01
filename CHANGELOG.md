# Changelog

## 0.3.3
- Documentation synced with the code: README test count (248 -> 317) and rule count (16), limits ("only one real SSH log" was out of date), data/ is no longer tracked, `RESULTS.md` no longer says "no real logs" or "User-Agent and path not tested" (Probe C and defence v4 cover them). New section on the public datasets in README, `docs/PUBLIC_DATASETS.md` (CSIC 2010, LogHub, OJS-IDS) and `docs/LAB_NOTES.md`.
- Version sync: `pyproject.toml`, `__version__` and the API were still 0.2.0 while the changelog was at 0.3.2.
- Backfill of the web-scanner step that was never written down: `ingest.py` unwraps files whose every line is wrapped in extra quotes (>= 90 % of lines), signatures by OWASP class, rules `web_scanner_agent` and `web_login_bruteforce` (the rule set is now 16).
- `tests/test_docs.py` fails when the README test/rule counts, the package versions or the changelog fingerprint drift away from the code.
- `.gitignore`: `data/` (generated, 72 MB), `.cache/` (model answer cache), `.idea/`.

## 0.3.2
- Two more signature classes: server-side include injection (`<!--#exec`, `#include`...) and HTTP header injection (CR/LF in a value followed by `Set-Cookie:`, `Location:`...; also double-encoded).
- `scripts/eval_csic.py`: request-level evaluation on the CSIC 2010 HTTP dataset. Held-out before the change: 7.0 % (url) / 14.1 % (with body) of attacks, 0 false alarms in 36,000 normal requests; after: 10.0 % / 19.9 %, still 0/36,000.
- Pipeline fingerprint is now `26d361417da2`; golden regenerated (recall unchanged, 0.94). 317 tests.

## 0.3.1
- New signature class: PHP object injection (parameter value starts with a serialized object `O:n:"Class":n:{`); a serialized array or an object quoted inside a string does not match.
- `ingest` rewrites legacy RHEL-style `sshd(pam_unix)` authentication-failure lines (the only record of a failed ssh login there) into `Failed password` lines, 1:1 and with the port written as 0; modern `pam_unix(sshd:auth)` lines are left alone. LogHub Linux: 0 -> 14 brute-force bursts.
- `scripts/eval_labeled_csv.py`: request-level evaluation on a labelled web CSV (url view and body view). `docs/PUBLIC_DATASETS.md` has the before/after tables and the limits.
- Pipeline fingerprint is now `28ff873ef551`; golden regenerated (recall unchanged, 0.94). 313 tests.

## 0.3.0
- Cowrie honeypot JSON (public `cyberlab` dataset, also gzipped twice) is read directly by `analyze --auth <file>`: `cowrie.py` maps it onto sshd/cowrie lines, `parser.py` is untouched. Source ids are SHA-256 hashes in that dataset, so they become stable pseudo-addresses in 198.18.0.0/15.
- New rules: `honeypot_download` (T1105, host and SHA-256 only, never the URL text), `history_evasion` (T1070.003), `tcpip_forward_abuse` (T1090).
- `external_login` is now one finding per (address, account) with the login count, not one per login: 5,568 findings became 72 on one day of real data.
- Fix: `Context.session_by_accept` was a linear scan per login (quadratic); a 98k-event day went from 17.7 s to 1.6 s.
- `ingest` unpacks nested gzip layers with a size cap. `scripts/validate_cowrie.py` recomputes the facts from raw JSON and compares.
- Pipeline fingerprint is now `e05eb030f4e7`; golden regenerated from the cache (recall unchanged, 0.94). 305 tests.

## 0.2.0
- `analyze`: investigate real log files from the command line (rules + local model, HTML/JSON report, exit status 0/1/2/3, `.gz` input, profile file, `--no-llm`, per-call timing).
- One combined result for CLI and API: findings of the rule layer and the model, each tagged with its source; duplicate rule findings of the same source merged; honest `reliable` and `warnings`.
- Long logs are judged in time windows instead of silently leaving items unjudged.
- Fix: the evidence cap kept the first 90 lines by time, so IOCs from later sources were claimed without a cited line (found by `verify` on a real SSH log); regression test added.
- `serve` refuses a non-loopback `--host` without `--allow-remote` (the API has no authentication).
- `compare` prints 95 % Wilson intervals; `combine` compares rules only, model only and rules OR model from two results files.
- Entry point `socagent` (`socagent --version`).

## 0.1.0
- Synthetic log lab, rule baseline, LLM triage, prompt-injection study, evaluation protocol with a pipeline fingerprint.
