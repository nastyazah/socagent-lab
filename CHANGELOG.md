# Changelog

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
