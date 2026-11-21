"""Background traffic: what a normal busy host looks like, including benign oddities."""
from __future__ import annotations

from datetime import datetime, timedelta

from .model import Run

_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
]
_PATHS = ["/", "/index.html", "/static/app.js", "/static/style.css", "/api/products",
          "/login", "/favicon.ico", "/robots.txt", "/about"]
_STRAY_PATHS = ["/wp-login.php", "/.env", "/phpmyadmin/", "/admin", "/xmlrpc.php"]
_LEGIT_USERS = ["opsadmin", "deploy", "jsmith"]


def add_noise(run: Run, start: datetime, end: datetime) -> None:
    rng = run.rng
    total = (end - start).total_seconds()

    def rt() -> datetime:
        return start + timedelta(seconds=rng.uniform(0, total))

    # --- web traffic ------------------------------------------------------------
    for _ in range(int(total / 40)):
        path = rng.choice(_PATHS)
        if rng.random() < 0.3:
            path = f"/api/products/{rng.randint(1, 400)}"
        status = rng.choices([200, 304, 404, 302], weights=[80, 12, 5, 3])[0]
        run.web(rt(), run.public_ip(), "GET", path, status, rng.randint(200, 52000), rng.choice(_UAS))

    # Internet background radiation: isolated single probes are NOT an incident.
    for _ in range(rng.randint(2, 5)):
        run.web(rt(), run.public_ip(), "GET", rng.choice(_STRAY_PATHS), 404, 153,
                "Mozilla/5.0 (compatible; scanner)", role="decoy")
    for _ in range(rng.randint(1, 3)):
        t, pid, ip, user = rt(), run.pid(), run.public_ip(), rng.choice(["admin", "test", "ubuntu"])
        run.sys("auth.log", t, f"sshd[{pid}]", f"Invalid user {user} from {ip} port {run.port()}", "decoy")
        run.sys("auth.log", t + timedelta(seconds=1), f"sshd[{pid}]",
                f"Connection closed by invalid user {user} {ip} port {run.port()} [preauth]", "decoy")

    # --- legitimate sessions ------------------------------------------------------
    for _ in range(rng.randint(4, 8)):
        user = rng.choice(_LEGIT_USERS)
        t = rt()
        run.login(t, user, run.internal_ip(), "publickey",
                  close_after=timedelta(minutes=rng.randint(1, 40)))
        if user == "opsadmin" and rng.random() < 0.5:
            run.sudo(t + timedelta(minutes=1), user, rng.choice(["/usr/bin/apt update", "/usr/bin/systemctl status nginx"]))

    # --- cron / system ---------------------------------------------------------------
    t = start.replace(minute=17, second=1, microsecond=0)
    while t < end:
        run.sys("syslog", t, f"CRON[{run.pid()}]", "(root) CMD (cd / && run-parts --report /etc/cron.hourly)")
        t += timedelta(hours=1)
    t = start.replace(minute=0, second=1, microsecond=0)
    while t < end:
        run.sys("syslog", t, f"CRON[{run.pid()}]", "(root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)")
        t += timedelta(minutes=10)
    for _ in range(rng.randint(1, 3)):
        run.sys("syslog", rt(), "systemd[1]", "Starting Daily apt download activities...")
