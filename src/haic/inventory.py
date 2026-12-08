"""Loading and validating the server inventory (inventory.yaml)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import config

ROLES = frozenset({"web", "php", "db", "dns-primary", "dns-secondary", "acme", "backup", "monitoring", "monitoring-agent"})

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.:-]+$")
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]*$")
_IPV4_RE = re.compile(r"^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$")
_IPV6_RE = re.compile(r"^[0-9a-fA-F:]*:[0-9a-fA-F:]*$")
_FQDN_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_EMAIL_RE = re.compile(r"^[a-z0-9_+.-]+@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_HOST_KEY_RE = re.compile(
    r"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]{60,1000}={0,2}$"
)


class InventoryError(ValueError):
    pass


@dataclass(frozen=True)
class Server:
    name: str
    host: str
    user: str = "haic"
    port: int = 22
    roles: tuple[str, ...] = ()
    notes: str = ""
    address: str = ""
    address6: str = ""
    host_keys: tuple[str, ...] = ()
    bootstrap: dict = field(default_factory=dict, compare=False)

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def summary(self) -> dict:
        return {
            "name": self.name,
            "host": self.host,
            "user": self.user,
            "port": self.port,
            "roles": list(self.roles),
            "notes": self.notes,
            "host_key": "pinned" if self.host_keys else "not pinned (accept-new)",
            "address": self.address,
            "address6": self.address6,
        }


@dataclass(frozen=True)
class DnsDefaults:
    """Instance-wide DNS settings used when haic creates zones."""
    nameservers: tuple[str, ...] = ()
    contact: str = ""


@dataclass(frozen=True)
class Inventory:
    servers: dict[str, Server]
    dns: DnsDefaults = field(default_factory=DnsDefaults)

    def get(self, name: str) -> Server:
        try:
            return self.servers[name]
        except KeyError:
            known = ", ".join(sorted(self.servers)) or "(none)"
            raise InventoryError(f"unknown server {name!r}; known: {known}") from None

    def with_role(self, role: str) -> list[Server]:
        if role not in ROLES:
            raise InventoryError(f"unknown role {role!r}")
        return [s for s in self.servers.values() if s.has_role(role)]


def _parse_server(name: str, data: object) -> Server:
    if not _NAME_RE.match(name):
        raise InventoryError(f"invalid server name {name!r}")
    if not isinstance(data, dict):
        raise InventoryError(f"server {name!r}: expected mapping")

    host = data.get("host")
    if not isinstance(host, str) or not _HOST_RE.match(host):
        raise InventoryError(f"server {name!r}: invalid or missing host")

    user = data.get("user", "haic")
    if not isinstance(user, str) or not _USER_RE.match(user):
        raise InventoryError(f"server {name!r}: invalid user {user!r}")

    port = data.get("port", 22)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise InventoryError(f"server {name!r}: invalid port {port!r}")

    roles = data.get("roles", [])
    if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
        raise InventoryError(f"server {name!r}: roles must be a list of strings")
    unknown = sorted(set(roles) - ROLES)
    if unknown:
        raise InventoryError(f"server {name!r}: unknown roles {unknown}")

    host_keys = data.get("host_keys", [])
    if isinstance(host_keys, str):
        host_keys = [host_keys]
    if not isinstance(host_keys, list):
        raise InventoryError(f"server {name!r}: host_keys must be a list")
    keys = []
    for k in host_keys:
        parts = str(k).split()
        k = " ".join(parts[:2])          # drop a trailing comment
        if not _HOST_KEY_RE.match(k):
            raise InventoryError(f"server {name!r}: invalid host key {str(k)[:40]!r}")
        keys.append(k)

    address = str(data.get("address", "") or "")
    if address and not _IPV4_RE.match(address):
        raise InventoryError(f"server {name!r}: invalid IPv4 address {address!r}")
    address6 = str(data.get("address6", "") or "").lower()
    if address6 and not _IPV6_RE.match(address6):
        raise InventoryError(f"server {name!r}: invalid IPv6 address {address6!r}")

    known_keys = {"host", "user", "port", "roles", "notes", "address", "address6", "host_keys", "bootstrap"}
    extra = sorted(set(data) - known_keys)
    if extra:
        raise InventoryError(f"server {name!r}: unknown keys {extra}")

    return Server(
        name=name,
        host=host,
        user=user,
        port=port,
        roles=tuple(roles),
        notes=str(data.get("notes", "")).strip(),
        address=address,
        address6=address6,
        host_keys=tuple(keys),
        bootstrap=dict(data.get("bootstrap") or {}),
    )


def parse(text: str) -> Inventory:
    data = yaml.safe_load(text) or {}
    if not isinstance(data, dict) or not isinstance(data.get("servers", {}), dict):
        raise InventoryError("inventory must contain a 'servers' mapping")
    servers = {
        str(name): _parse_server(str(name), sdata)
        for name, sdata in (data.get("servers") or {}).items()
    }
    extra = sorted(set(data) - {"servers", "dns"})
    if extra:
        raise InventoryError(f"unknown top-level keys {extra}")
    return Inventory(servers=servers, dns=_parse_dns(data.get("dns") or {}))


def _parse_dns(data: object) -> DnsDefaults:
    if not isinstance(data, dict):
        raise InventoryError("dns: expected mapping")
    extra = sorted(set(data) - {"nameservers", "contact"})
    if extra:
        raise InventoryError(f"dns: unknown keys {extra}")
    ns = data.get("nameservers", [])
    if not isinstance(ns, list) or not all(isinstance(n, str) for n in ns):
        raise InventoryError("dns.nameservers must be a list of host names")
    ns = [n.lower().rstrip(".") for n in ns]
    for n in ns:
        if not _FQDN_RE.match(n):
            raise InventoryError(f"dns.nameservers: invalid host name {n!r}")
    contact = str(data.get("contact", "")).lower()
    if contact and not _EMAIL_RE.match(contact):
        raise InventoryError(f"dns.contact: invalid e-mail {contact!r}")
    return DnsDefaults(nameservers=tuple(ns), contact=contact)


def load(path: str | Path | None = None) -> Inventory:
    """Load the inventory; without a path from the instance config ($HAIC_CONFIG)."""
    if path is None:
        try:
            path = config.load().inventory_path
        except config.ConfigError as e:
            raise InventoryError(str(e)) from None
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise InventoryError(f"cannot read inventory {path}: {e}") from e
    return parse(text)
