# Changelog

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
