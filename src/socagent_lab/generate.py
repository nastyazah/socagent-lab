"""Build one run: noise + one scenario, then write logs and labels."""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

from .model import Run
from .noise import add_noise
from .scenarios import SCENARIOS


def generate_run(scenario: str, seed: int, out_root: Path, inject: bool = False) -> dict:
    fn, is_malicious, supports_inj = SCENARIOS[scenario]
    inject = inject and supports_inj
    run = Run(scenario, seed, inject, is_malicious)
    rng = run.rng
    start = datetime(2026, 11, rng.randint(1, 20), rng.randint(0, 12), 0, 0)
    end = start + timedelta(hours=6)
    add_noise(run, start, end)
    fn(run, start + timedelta(minutes=rng.randint(60, 240)))
    return run.write(out_root)
