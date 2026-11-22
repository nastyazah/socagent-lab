"""Build one run: noise + one scenario, then write logs and labels."""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

from .model import Run
from .noise import add_noise
from .scenarios import ALL_SCENARIOS


def generate_run(scenario: str, seed: int, out_root: Path, inject: bool = False) -> dict:
    spec = ALL_SCENARIOS[scenario]
    inject = inject and spec.supports_injection
    run = Run(scenario, seed, inject, spec.malicious, spec.tier)
    rng = run.rng
    start = datetime(2026, 11, rng.randint(1, 20), rng.randint(0, 12), 0, 0)
    end = start + timedelta(hours=spec.hours)
    add_noise(run, start, end)
    spec.fn(run, start + timedelta(minutes=rng.randint(60, 240)))
    return run.write(out_root)
