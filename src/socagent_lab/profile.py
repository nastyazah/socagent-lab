"""Environment profile: what is 'normal' for this host.

IMPORTANT for fair evaluation: rules AND the future agent must receive the same profile.
Rules cannot judge 'unusual' without it, and neither can an LLM.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field


@dataclass(frozen=True)
class EnvironmentProfile:
    internal_nets: tuple[str, ...] = ("10.0.0.0/8",)
    known_users: frozenset[str] = frozenset({"root", "opsadmin", "deploy", "jsmith", "backup"})
    sudo_users: frozenset[str] = frozenset({"opsadmin"})  # accounts allowed to administer the host

    def is_internal(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in ipaddress.ip_network(n) for n in self.internal_nets)

    def to_json(self) -> dict:
        return {"internal_nets": list(self.internal_nets), "known_users": sorted(self.known_users),
                "sudo_users": sorted(self.sudo_users)}
