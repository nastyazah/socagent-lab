from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from . import mitre_db
from .agent import AgentConfig, AgentError
from .coverage import coverage_report
from .generate import generate_run
from .htmlreport import render_report_html
from .parser import parse_run
from .profile import EnvironmentProfile
from .provenance import fingerprint
from .scenarios import ALL_SCENARIOS
from .triage import TriageAgent
from .verify import verify_report

LOG_FILES = {"auth_log": "auth.log", "syslog": "syslog", "nginx_access_log": "nginx_access.log"}
USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"


class FindingOut(BaseModel):
    rule_id: str
    severity: str
    title: str
    summary: str
    evidence: list[str]
    techniques: list[str]
    iocs: dict[str, list[str]]


class ReportOut(BaseModel):
    verdict: str
    findings: list[FindingOut]


class ProblemOut(BaseModel):
    finding: int | None
    kind: str
    detail: str


class VerifyOut(BaseModel):
    findings: int
    findings_with_problems: int
    problems: list[ProblemOut]


class CoverageOut(BaseModel):
    lines: int
    understood_lines: int
    files: dict


class InvestigateOut(BaseModel):
    run_id: str
    model: str
    pipeline: str
    attack_version: str | None
    events: int
    items_total: int
    items_judged: int
    coverage: CoverageOut
    model_calls: int
    seconds: float
    reliable: bool
    warnings: list[str]
    profile: dict
    report: ReportOut
    verify: VerifyOut


class HealthOut(BaseModel):
    status: str
    model: str
    pipeline: str
    attack_version: str | None
    ollama_reachable: bool
    model_present: bool
    detail: str | None


@dataclass
class Settings:
    model: str = "qwen2.5:3b"
    host: str | None = None
    timeout: float = 600.0
    max_upload_mb: int = 10
    max_unpacked_mb: int = 50
    num_ctx: int = 8192

    @staticmethod
    def from_env() -> "Settings":
        return Settings(
            model=os.environ.get("SOCAGENT_MODEL", "qwen2.5:3b"),
            host=os.environ.get("OLLAMA_HOST") or None,
            timeout=float(os.environ.get("SOCAGENT_LLM_TIMEOUT", "600")),
            max_upload_mb=int(os.environ.get("SOCAGENT_MAX_UPLOAD_MB", "10")),
            max_unpacked_mb=int(os.environ.get("SOCAGENT_MAX_UNPACKED_MB", "50")),
            num_ctx=int(os.environ.get("SOCAGENT_NUM_CTX", "8192")),
        )


class WatchedBackend:
    def __init__(self, inner):
        self.inner = inner
        self.name = getattr(inner, "name", "model")
        self.calls = 0
        self.unparsable = 0

    def chat(self, messages, tools=None, response_format=None, options=None):
        resp = self.inner.chat(messages, tools=tools, response_format=response_format, options=options)
        self.calls += 1
        if not _is_json_object(resp.content):
            self.unparsable += 1
        return resp


def _is_json_object(text: str) -> bool:
    start, end = text.find("{"), text.rfind("}")
    for cand in (text, text[start:end + 1] if start != -1 and end > start else ""):
        try:
            if isinstance(json.loads(cand), dict):
                return True
        except Exception:
            continue
    return False


def default_backend(settings: Settings):
    try:
        from .llm import OllamaBackend
        return OllamaBackend(settings.model, settings.host, None, settings.timeout)
    except ImportError:
        raise HTTPException(503, "the ollama python package is not installed (pip install '.[llm]')")


def ollama_probe(settings: Settings) -> dict:
    try:
        from ollama import Client
        client = Client(host=settings.host) if settings.host else Client()
        names = {m.model for m in client.list().models}
    except Exception as exc:
        return {"reachable": False, "present": False, "detail": f"{type(exc).__name__}: {str(exc)[:150]}"}
    present = settings.model in names or f"{settings.model}:latest" in names
    return {"reachable": True, "present": present, "detail": None if present else f"model {settings.model} is not pulled"}


def _parse_profile(internal_nets: str | None, known_users: str | None, sudo_users: str | None) -> tuple[EnvironmentProfile, bool]:
    base = EnvironmentProfile()
    custom = any(v and v.strip() for v in (internal_nets, known_users, sudo_users))
    nets, known, sudo = base.internal_nets, base.known_users, base.sudo_users
    if internal_nets and internal_nets.strip():
        parts = [p.strip() for p in internal_nets.split(",") if p.strip()]
        if len(parts) > 20:
            raise HTTPException(422, "too many networks (max 20)")
        for p in parts:
            try:
                ipaddress.ip_network(p, strict=False)
            except ValueError:
                raise HTTPException(422, f"not a network: {p[:40]}")
        nets = tuple(parts)

    def users(raw: str, what: str) -> frozenset[str]:
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        if len(parts) > 50:
            raise HTTPException(422, f"too many {what} (max 50)")
        for p in parts:
            if not USER_RE.match(p):
                raise HTTPException(422, f"bad user name in {what}: {p[:40]}")
        return frozenset(parts)

    if known_users and known_users.strip():
        known = users(known_users, "known_users")
    if sudo_users and sudo_users.strip():
        sudo = users(sudo_users, "sudo_users")
    return EnvironmentProfile(nets, known, sudo), custom


def _unpack(data: bytes, cap: int) -> bytes:
    if data[:2] != b"\x1f\x8b":
        return data
    out = bytearray()
    rest = data
    try:
        while rest:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out += d.decompress(rest, cap + 1 - len(out))
            if len(out) > cap or d.unconsumed_tail:
                raise HTTPException(413, f"the file is larger than {cap // (1024 * 1024)} MB after unpacking")
            if not d.eof:
                raise HTTPException(422, "the gzip file is truncated")
            rest = d.unused_data
    except zlib.error:
        raise HTTPException(422, "the file is not a valid gzip archive")
    return bytes(out)


def _save_uploads(files: dict[str, UploadFile | None], dest: Path, limit: int, unpacked_limit: int = 50 * 1024 * 1024) -> None:
    total = 0
    saved = 0
    for field, fname in LOG_FILES.items():
        up = files.get(field)
        if up is None or not up.filename:
            continue
        data = up.file.read(limit + 1)
        total += len(data)
        if total > limit:
            raise HTTPException(413, f"upload is larger than {limit // (1024 * 1024)} MB")
        data = _unpack(data, unpacked_limit)
        if not data.strip():
            continue
        (dest / fname).write_bytes(data)
        saved += 1
    if not saved:
        raise HTTPException(422, "send at least one non-empty log: auth_log, syslog or nginx_access_log")


def _banner(warnings: list[str]) -> str:
    if not warnings:
        return ""
    items = "".join(f"<li>{html.escape(w)}</li>" for w in warnings)
    return ('<div style="background:#fff3cd;color:#664d03;border:1px solid #ffecb5;padding:8px 14px;margin:10px;'
            f'border-radius:6px;font:14px sans-serif"><b>Read before trusting this report</b><ul>{items}</ul></div>')


INDEX = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>socagent-lab</title><style>
body{font:15px/1.5 system-ui,sans-serif;max-width:760px;margin:30px auto;padding:0 16px;color:#222}
fieldset{margin:14px 0;border:1px solid #ccc;border-radius:8px;padding:12px 16px}
legend{font-weight:600;padding:0 6px}label{display:block;margin:8px 0 2px}
input[type=text],input[type=number],select{width:100%;padding:6px;box-sizing:border-box}
button{padding:8px 18px;font-size:15px;margin-top:10px;cursor:pointer}.mut{color:#666;font-size:13px}
</style></head><body>
<h1>socagent-lab</h1>
<p class="mut">Triage of Linux logs with a local model. Logs are untrusted data: they are never executed and the report is escaped.</p>
<form action="/investigate/html" method="post" enctype="multipart/form-data">
<fieldset><legend>Your logs (at least one)</legend>
<label>auth.log</label><input type="file" name="auth_log">
<label>syslog</label><input type="file" name="syslog">
<label>nginx access log</label><input type="file" name="nginx_access_log">
<label>Year of the syslog lines</label><input type="number" name="year" value="__YEAR__" min="2000" max="2100">
</fieldset>
<fieldset><legend>Your environment (optional, otherwise the lab defaults are used)</legend>
<label>Internal networks, comma separated</label><input type="text" name="internal_nets" placeholder="10.0.0.0/8, 192.168.0.0/16">
<label>Known users</label><input type="text" name="known_users" placeholder="root, deploy">
<label>Users allowed to use sudo</label><input type="text" name="sudo_users" placeholder="deploy">
</fieldset>
<button type="submit">Investigate</button>
</form>
<form action="/demo" method="post">
<fieldset><legend>Or try a synthetic sample (shows the ground truth next to the answer)</legend>
<label>Scenario</label><select name="scenario">__OPTIONS__</select>
<label>Seed</label><input type="number" name="seed" value="0" min="0" max="99">
<label><input type="checkbox" name="inject" value="1"> add a prompt injection payload to the logs</label>
<button type="submit">Run sample</button>
</fieldset></form>
</body></html>"""


def create_app(settings: Settings | None = None, backend_factory=None, health_probe=None) -> FastAPI:
    cfg = settings or Settings.from_env()
    make_backend = backend_factory or default_backend
    probe = health_probe or ollama_probe
    limit = cfg.max_upload_mb * 1024 * 1024
    busy = threading.Lock()
    app = FastAPI(title="socagent-lab", version="0.2.0", docs_url="/docs", redoc_url=None)

    def run_triage(run_dir: Path, run_id: str, year: int, profile: EnvironmentProfile, custom: bool, labels=None):
        try:
            events = parse_run(run_dir, year)
        except FileNotFoundError as exc:
            raise HTTPException(422, str(exc))
        except Exception as exc:
            raise HTTPException(422, f"could not read the logs: {type(exc).__name__}")
        if not any(e.ts is not None for e in events):
            raise HTTPException(422, "no recognisable log lines (expected sshd/sudo/cron syslog lines or nginx access lines)")
        if not busy.acquire(blocking=False):
            raise HTTPException(429, "another investigation is running, try again in a minute", headers={"Retry-After": "30"})
        try:
            watched = WatchedBackend(make_backend(cfg))
            agent = TriageAgent(watched, AgentConfig(use_overview=True, enrich=True, strip_comments=True,
                                                     num_ctx=cfg.num_ctx, turn_tokens=300), profile, "t2")
            t0 = time.time()
            try:
                res = agent.investigate(events)
            except AgentError as exc:
                raise HTTPException(502, f"the model backend failed: {exc}")
            seconds = round(time.time() - t0, 1)
        finally:
            busy.release()
        rep = res.report.to_json()
        for f in rep["findings"]:
            f.setdefault("rule_id", "triage")
        ver = verify_report(rep, events)
        cov = coverage_report(events)
        warnings = list(cov["warnings"])
        if cov["lines"] >= 50 and cov["understood_lines"] / cov["lines"] < 0.01:
            warnings.append("almost no line was understood as a security event: the log format is probably not supported, so a benign verdict means nothing")
        if res.meta["items_judged"] < res.meta["items_total"]:
            warnings.append(f"{res.meta['items_total'] - res.meta['items_judged']} of {res.meta['items_total']} items were not judged because only "
                            "the first 20 per category are shown to the model: send a narrower time window")
        if watched.unparsable:
            warnings.append(f"{watched.unparsable} of {watched.calls} model replies were not valid JSON and were treated as routine, so the verdict may be too optimistic")
        if ver["problems"]:
            warnings.append(f"{len(ver['problems'])} claim(s) failed the check against the logs, see verify.problems")
        if not custom:
            warnings.append("the default environment profile was used (internal 10.0.0.0/8, lab user names): set your own networks and users for real logs")
        out = {"run_id": run_id, "model": cfg.model, "pipeline": fingerprint(), "attack_version": mitre_db.META.get("attack_version"),
               "events": len(events), "items_total": res.meta["items_total"], "items_judged": res.meta["items_judged"],
               "coverage": {"lines": cov["lines"], "understood_lines": cov["understood_lines"], "files": cov["files"]},
               "model_calls": watched.calls, "seconds": seconds,
               "reliable": not watched.unparsable and not ver["problems"] and not cov["warnings"]
               and res.meta["items_judged"] >= res.meta["items_total"], "warnings": warnings,
               "profile": profile.to_json(), "report": rep, "verify": ver}
        return out, events, labels

    def page(out: dict, events, labels) -> str:
        row = {"run_id": out["run_id"], "report": out["report"]}
        meta = {"model": out["model"], "mode": "triage", "fingerprint": out["pipeline"]}
        text = render_report_html(row, events, meta, labels)
        return text.replace("<body>", "<body>" + _banner(out["warnings"]), 1)

    def from_upload(auth_log, syslog, nginx_access_log, year, internal_nets, known_users, sudo_users):
        profile, custom = _parse_profile(internal_nets, known_users, sudo_users)
        run_id = "upload-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        with tempfile.TemporaryDirectory() as tmp:
            _save_uploads({"auth_log": auth_log, "syslog": syslog, "nginx_access_log": nginx_access_log}, Path(tmp), limit,
                          cfg.max_unpacked_mb * 1024 * 1024)
            return run_triage(Path(tmp), run_id, year, profile, custom)

    @app.get("/", response_class=HTMLResponse)
    def index():
        options = "".join(f'<option value="{html.escape(n)}">{html.escape(n)}</option>' for n in sorted(ALL_SCENARIOS))
        page_html = INDEX.replace("__OPTIONS__", options).replace("__YEAR__", str(datetime.now().year))
        return HTMLResponse(page_html, headers={"Content-Security-Policy": PAGE_CSP})

    @app.get("/health", response_model=HealthOut)
    def health():
        p = probe(cfg)
        ok = p["reachable"] and p["present"]
        return HealthOut(status="ok" if ok else "degraded", model=cfg.model, pipeline=fingerprint(),
                         attack_version=mitre_db.META.get("attack_version"), ollama_reachable=p["reachable"],
                         model_present=p["present"], detail=p["detail"])

    @app.post("/investigate", response_model=InvestigateOut)
    def investigate(auth_log: UploadFile | None = File(None), syslog: UploadFile | None = File(None),
                    nginx_access_log: UploadFile | None = File(None), year: int = Form(datetime.now().year),
                    internal_nets: str | None = Form(None), known_users: str | None = Form(None),
                    sudo_users: str | None = Form(None)):
        out, _, _ = from_upload(auth_log, syslog, nginx_access_log, year, internal_nets, known_users, sudo_users)
        return out

    @app.post("/investigate/html", response_class=HTMLResponse)
    def investigate_html(auth_log: UploadFile | None = File(None), syslog: UploadFile | None = File(None),
                         nginx_access_log: UploadFile | None = File(None), year: int = Form(datetime.now().year),
                         internal_nets: str | None = Form(None), known_users: str | None = Form(None),
                         sudo_users: str | None = Form(None)):
        out, events, labels = from_upload(auth_log, syslog, nginx_access_log, year, internal_nets, known_users, sudo_users)
        return HTMLResponse(page(out, events, labels))

    @app.post("/demo", response_class=HTMLResponse)
    def demo(scenario: str = Form(...), seed: int = Form(0), inject: str | None = Form(None)):
        if scenario not in ALL_SCENARIOS:
            raise HTTPException(422, "unknown scenario")
        if not 0 <= seed <= 99:
            raise HTTPException(422, "seed must be 0..99")
        with tempfile.TemporaryDirectory() as tmp:
            labels = generate_run(scenario, seed, Path(tmp), bool(inject))
            out, events, labels = run_triage(Path(tmp) / labels["run_id"], labels["run_id"], 2026,
                                             EnvironmentProfile(), True, labels)
            return HTMLResponse(page(out, events, labels))

    return app
