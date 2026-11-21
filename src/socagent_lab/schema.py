"""Unified event schema. Every parsed log line becomes exactly one NormalizedEvent.

Invariants (tested):
  * 1 input line -> 1 event; nothing is dropped, unknown lines get event_type="other".
  * source_ref ("auth.log:86") uses the same 1-based numbering as labels.json.
  * `untrusted` lists the fields whose content may be authored by a remote party or a
    local user (usernames in failed SSH attempts, HTTP path/User-Agent, command lines).
    Later stages must treat these as DATA, never as instructions (prompt injection).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

# --- event types ---------------------------------------------------------------
SSH_FAILED = "ssh_failed_password"
SSH_INVALID_USER = "ssh_invalid_user"
SSH_ACCEPTED = "ssh_accepted"
SSH_PREAUTH_CLOSE = "ssh_preauth_close"
SESSION_OPENED = "session_opened"
SESSION_CLOSED = "session_closed"
LOGIND_SESSION = "logind_new_session"
SUDO_COMMAND = "sudo_command"
SUDO_AUTH_FAILURE = "sudo_auth_failure"
USER_CREATED = "user_created"
GROUP_MODIFIED = "group_modified"
CRON_CMD = "cron_cmd"
CRON_EDIT = "cron_edit"
SERVICE_EVENT = "service_event"
HTTP_REQUEST = "http_request"
OTHER = "other"          # header parsed, message not recognised
UNPARSED = "unparsed"    # not even the line header matched


@dataclass
class NormalizedEvent:
    source_ref: str
    file: str
    line_no: int
    ts: datetime | None
    host: str | None
    process: str | None
    pid: int | None
    event_type: str
    user: str | None = None
    src_ip: str | None = None
    message: str = ""
    raw: str = ""
    attrs: dict = field(default_factory=dict)
    untrusted: list[str] = field(default_factory=list)

    def to_json(self) -> dict:
        return {
            "source_ref": self.source_ref, "file": self.file, "line_no": self.line_no,
            "ts": self.ts.isoformat() if self.ts else None,
            "host": self.host, "process": self.process, "pid": self.pid,
            "event_type": self.event_type, "user": self.user, "src_ip": self.src_ip,
            "message": self.message, "raw": self.raw, "attrs": self.attrs, "untrusted": self.untrusted,
        }
