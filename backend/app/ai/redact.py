"""Reversible pseudonymization applied before any data leaves the machine.

Usernames (short form), hostnames and private IPs are replaced by stable tokens (USER_1, HOST_2, IP_3) in every
string leaf of the brief, and restored in the model's output. Domain names and public IPs are NOT redacted
because they are the indicators the analyst needs the model to reason about.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any


def _short_user(u: str) -> str:
    return u.split("\\")[-1].strip()


class Redactor:
    def __init__(self, users: set[str], hosts: set[str], ips: set[str]):
        self.forward: dict[str, str] = {}   # lower(original) -> token
        self.reverse: dict[str, str] = {}   # token -> original
        for prefix, values in (("USER", sorted({_short_user(u) for u in users if u})), ("HOST", sorted(h for h in hosts if h and h != "unknown")),
                               ("IP", sorted(i for i in ips if i))):
            for n, v in enumerate(values, 1):
                if len(v) < 3 or v.lower() in ("system", "local service", "network service", "admin"):
                    continue
                token = f"{prefix}_{n}"
                self.forward[v.lower()] = token
                self.reverse[token] = v
        names = sorted(self.forward, key=len, reverse=True)
        self._fwd_re = re.compile(r"(?<![A-Za-z0-9])(" + "|".join(re.escape(n) for n in names) + r")(?![A-Za-z0-9])", re.I) if names else None
        self._rev_re = re.compile(r"\b(USER|HOST|IP)_\d+\b")

    def redact_text(self, s: str) -> str:
        return self._fwd_re.sub(lambda m: self.forward[m.group(1).lower()], s) if self._fwd_re and s else s

    def restore_text(self, s: str) -> str:
        return self._rev_re.sub(lambda m: self.reverse.get(m.group(0), m.group(0)), s) if s else s

    def redact_obj(self, obj: Any) -> Any:
        return self._walk(obj, self.redact_text)

    def restore_obj(self, obj: Any) -> Any:
        return self._walk(obj, self.restore_text)

    def _walk(self, obj: Any, fn):
        if isinstance(obj, str):
            return fn(obj)
        if isinstance(obj, list):
            return [self._walk(x, fn) for x in obj]
        if isinstance(obj, dict):
            return {k: self._walk(v, fn) for k, v in obj.items()}
        return obj


def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private and not any(
            ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
    except ValueError:
        return False


def build_redactor(events: list[dict]) -> Redactor:
    users, hosts, ips = set(), set(), set()
    for e in events:
        if e.get("user"):
            users.add(e["user"])
        if e.get("host"):
            hosts.add(e["host"])
        for ip in (e.get("src_ip"), e.get("dst_ip")):
            if ip and is_private_ip(ip):
                ips.add(ip)
        for key in ("actor", "member"):
            v = (e.get("extra") or {}).get(key)
            if v and key == "actor":
                users.add(v)
    return Redactor(users, hosts, ips)
