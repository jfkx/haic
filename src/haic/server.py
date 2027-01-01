"""haic MCP server – tools for managing webhosting servers.

Every operation on a server runs through the helper scripts
/usr/local/sbin/haic-* (see server/sbin/), which validate their inputs
themselves. This server only picks the target from the inventory and passes
the arguments on.
"""

from __future__ import annotations

import asyncio
import re

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from . import accounts, audit, config, health, inventory, release, remote

BASE_INSTRUCTIONS = """\
Management of webhosting servers (nginx, PHP-FPM, bind9, MariaDB, certbot) on Debian 13.
Servers and their roles are in the inventory – start with list_servers.
Services: nginx, named, mariadb, phpX.Y-fpm (e.g. php8.4-fpm).
Write tools: helpers_update, package_install, auto_updates_set, housekeeping_setup, server_reboot, service_restart, firewall_*, dns_setup, dns_zone_add/delete,
dns_zone_dnssec, dns_record_add/delete, dns_secondary_setup/add/delete, cert_setup/link/issue/delete, web_setup,
site_add/tls/subdomains/waf/waf_exclude/delete/php_limits/purge, proxy_set/delete,
sftp_setup, sftp_key_add/delete, site_db_tunnel, db_setup/add/delete/password_rotate/backup/restore,
guard_setup/unban/trust/untrust, account_create/delete, alerts_set/route/telegram_chat/remove/test/summary,
backup_setup/run/restore/disable, backup_server_setup, backup_link,
backup_server_client_delete, backup_server_remove,
monitoring_setup/link/unlink/admin_reset/remove, logs_setup/link/unlink;
all others are read-only.
"""


def _instructions() -> str:
    """General instructions + instance name and notes (notes.md from HAIC_CONFIG)."""
    try:
        settings = config.load()
    except config.ConfigError as e:
        return BASE_INSTRUCTIONS + f"\nWARNING: instance configuration missing: {e}\n"
    text = BASE_INSTRUCTIONS + f"\nInstance: {settings.instance} (config {settings.config_dir})\n"
    notes = settings.notes()
    if notes:
        text += f"\n## Instance notes\n\n{notes}\n"
    return text


READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)

mcp = MCPServer("haic", instructions=_instructions())


def _server(name: str) -> inventory.Server:
    try:
        return inventory.load().get(name)
    except inventory.InventoryError as e:
        raise ToolError(str(e)) from None


async def _helper(
    server: str, helper: str, *args: str, timeout: float = 60, input: bytes | None = None
) -> remote.Result:
    srv = _server(server)
    try:
        return await remote.helper(srv, helper, *args, timeout=timeout, input=input)
    except remote.RemoteError as e:
        raise ToolError(str(e)) from None


def _error(res: remote.Result) -> ToolError:
    msg = res.stderr.strip() or res.stdout.strip() or "no output"
    if "sudo: a password is required" in msg:
        msg += (" (helper not deployed on the server or not in sudoers –"
                " bootstrap the server, then helpers_update)")
    return ToolError(f"exit code {res.rc}: {msg}")


def _kv(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip()
    return out


def _text(res: remote.Result) -> str:
    """Output for text tools; a helper failure is a tool error."""
    if not res.ok:
        raise _error(res)
    out = res.stdout
    if res.stderr.strip():
        out += f"\n[stderr]\n{res.stderr}"
    return out


@mcp.tool(annotations=READ_ONLY)
def list_servers(role: str | None = None) -> list[dict]:
    """Servers from the inventory, optionally only those with a role
    (web, php, db, dns-primary, dns-secondary, acme)."""
    try:
        inv = inventory.load()
        servers = inv.with_role(role) if role else list(inv.servers.values())
    except inventory.InventoryError as e:
        raise ToolError(str(e)) from None
    return [s.summary() for s in servers]


@mcp.tool(annotations=READ_ONLY)
async def server_info(server: str) -> dict:
    """Server overview: OS, load, memory, disk, versions of key packages,
    service states and the deployed haic-* helpers version."""
    res = await _helper(server, "haic-info")
    if not res.ok:
        raise _error(res)
    return remote.parse_kv(res.stdout)


@mcp.tool(annotations=READ_ONLY)
async def overview(role: str | None = None) -> dict:
    """server_info for all servers (or those with a role) at once.
    An unreachable server returns an 'error' key instead of data."""
    servers = list_servers(role)

    async def one(name: str) -> dict:
        try:
            return await server_info(name)
        except ToolError as e:
            return {"error": str(e)}

    results = await asyncio.gather(*(one(s["name"]) for s in servers))
    return {s["name"]: r for s, r in zip(servers, results)}


@mcp.tool(annotations=READ_ONLY)
async def service_status(server: str, service: str) -> str:
    """State of a systemd service (nginx, named, mariadb, phpX.Y-fpm)."""
    return _text(await _helper(server, "haic-service", "status", service))


@mcp.tool(annotations=READ_ONLY)
async def config_test(server: str, service: str) -> str:
    """Configuration test of a service without reloading (nginx -t,
    named-checkconf -z, php-fpmX.Y -t). An invalid configuration returns an
    error with the output."""
    return _text(await _helper(server, "haic-service", "check", service))


@mcp.tool(annotations=READ_ONLY)
async def read_file(server: str, path: str) -> str:
    """Content of a configuration file. Allowed paths: /etc/nginx, /etc/php,
    /etc/bind, /etc/mysql, /etc/letsencrypt/renewal, /var/lib/bind,
    /var/cache/bind, /etc/nftables.conf, /etc/nftables.d, /etc/ufw,
    /var/backups/haic/dns. Key files are never returned; passwords and TSIG
    secrets are replaced with <redacted>."""
    return _text(await _helper(server, "haic-read", "cat", path))


@mcp.tool(annotations=READ_ONLY)
async def list_dir(server: str, path: str) -> str:
    """Directory listing within the allowed paths (see read_file). Columns:
    type, mode, owner:group, size, mtime, name."""
    return _text(await _helper(server, "haic-read", "ls", path))


@mcp.tool(annotations=READ_ONLY)
async def tail_log(server: str, source: str, lines: int = 100) -> str:
    """Last N lines of a log (max 2000). Sources:
    journal:<service> (nginx, named, mariadb, certbot, phpX.Y-fpm),
    nginx:<file.log> (e.g. nginx:error.log, <site>.access.log, <site>.error.log),
    php-fpm:<X.Y>, letsencrypt, site-php:<site> (PHP error log of a site),
    haic (audit trail of the helpers), fail2ban (bans), backup (off-site
    backup runs: results, files restic could not read, backend retries)."""
    return _text(await _helper(server, "haic-logs", source, str(lines)))


@mcp.tool(annotations=READ_ONLY)
async def package_status(server: str) -> str:
    """Installed packages of the managed services (name version)."""
    return _text(await _helper(server, "haic-pkg", "status"))


@mcp.tool(annotations=READ_ONLY)
async def package_updates(server: str) -> str:
    """Available package updates (apt-get -s upgrade, installs nothing)."""
    return _text(await _helper(server, "haic-pkg", "updates", timeout=180))


@mcp.tool(annotations=READ_ONLY)
async def auto_updates_status(server: str) -> str:
    """Automatic security updates (key=value): on/off, origins (only
    Debian-Security), next run, last run, last installed packages, errors
    of the last run."""
    return _text(await _helper(server, "haic-pkg", "auto-updates-status"))


@mcp.tool(annotations=READ_ONLY)
async def listening_ports(server: str) -> str:
    """Listening TCP/UDP sockets and processes (ss -tulpn). Columns: protocol,
    state, recv-q, send-q, local address:port, peer address, process."""
    return _text(await _helper(server, "haic-net", "listen"))


@mcp.tool(annotations=READ_ONLY)
async def firewall_rules(server: str) -> str:
    """Firewall rules: ufw status verbose, nftables.service state,
    nft list ruleset (including Docker rules) and legacy iptables rules if
    any. Saved configuration: read_file /etc/nftables.conf, /etc/ufw/."""
    return _text(await _helper(server, "haic-net", "firewall"))


WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)
DESTRUCTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False)


def _instance() -> str:
    try:
        return config.load().instance
    except config.ConfigError:
        return "unknown"


def write_tool(annotations: ToolAnnotations):
    """Register a tool that changes a server; every call goes to the audit log."""
    def deco(fn):
        return mcp.tool(annotations=annotations)(audit.audited(_instance)(fn))
    return deco


@write_tool(WRITE)
async def firewall_allow(server: str, service: str, source: str | None = None) -> str:
    """Allow incoming traffic in ufw for a service: http (80/tcp),
    https (443/tcp), dns (53/tcp+udp, on a dns-secondary also its extra
    port from dns_secondary_setup). Optionally only from a source
    address/prefix (e.g. the secondary DNS IP). Never changes SSH or the
    default policy and never enables ufw (the admin does, after allowing
    SSH). Install ufw with package_install if firewall_rules says it is
    missing."""
    args = ["allow", service] + (["from", source] if source else [])
    return _text(await _helper(server, "haic-firewall", *args))


@write_tool(DESTRUCTIVE)
async def firewall_remove(server: str, service: str, source: str | None = None) -> str:
    """Remove a ufw rule added by firewall_allow (same service and source).
    The service is then no longer reachable from outside."""
    args = ["remove", service] + (["from", source] if source else [])
    return _text(await _helper(server, "haic-firewall", *args))


@write_tool(WRITE)
async def package_install(server: str, packages: list[str]) -> str:
    """Install packages from the allowlist (nginx, php8.4-*, bind9*,
    mariadb-*, certbot, python3-certbot-dns-rfc2136, …) via apt. Debian starts
    installed services right away – they are unreachable from outside until
    a port is opened (firewall_allow)."""
    if not packages:
        raise ToolError("no packages given")
    return _text(await _helper(server, "haic-pkg", "install", *packages, timeout=900))


@write_tool(WRITE)
async def service_restart(server: str, service: str, mode: str = "restart") -> str:
    """Restart or reload a service (nginx, named, mariadb, phpX.Y-fpm, e.g.
    php8.4-fpm) – when the user asks for it, or after asking (e.g. a service
    haic-health lists under "restart" after a library update). The
    configuration is tested first; if the test fails nothing happens.
    mode="reload" is graceful (running requests finish; new config, fresh
    PHP workers and OPcache) – enough for nginx and php-fpm in most cases.
    mode="restart" stops and starts the service (a few seconds of
    interruption; for mariadb all connections drop) – for a hung or failed
    service, after a library update, or when reload did not help. On failure
    the service status with its last log lines is returned."""
    if mode not in ("restart", "reload"):
        raise ToolError("mode must be restart or reload")
    res = await _helper(server, "haic-service", mode, service, timeout=180)
    if res.ok:
        return _text(res)
    if res.rc == 2:
        raise _error(res)
    status = await _helper(server, "haic-service", "status", service)
    raise ToolError(f"{mode} of {service} failed: {_error(res)}\n\n{status.stdout}")


@mcp.tool(annotations=READ_ONLY)
async def server_reboot_status(server: str) -> str:
    """Whether a server needs a reboot (key=value): reboot_needed (reason or
    no), blockers (work that must not be cut off: backup, database dump,
    package installation, certificate renewal; or uptime under 10 minutes),
    scheduled reboot, boot_id, uptime."""
    return _text(await _helper(server, "haic-power", "status"))


@write_tool(DESTRUCTIVE)
async def server_reboot(server: str, force: bool = False, wait: bool = True) -> str:
    """Reboot a server – ONLY when the user asked for it in this conversation.
    Refused unless a reboot is needed (pending kernel / reboot-required) –
    force=True only if the user explicitly wants a reboot anyway – and
    always while a backup, database dump, package installation or
    certificate renewal runs, or within 10 minutes after boot. The reboot
    starts 60 seconds later. wait=True waits until the server is back
    (new boot id, up to 10 minutes) and returns its health check. If this
    controller runs on that server, it restarts too – then report after
    the restart instead (wait=False)."""
    before = _kv(_text(await _helper(server, "haic-power", "status")))
    args = ["reboot"] + (["--force"] if force else [])
    out = _text(await _helper(server, "haic-power", *args))
    if not wait:
        return out
    await asyncio.sleep(75)
    deadline = asyncio.get_running_loop().time() + 600
    after: dict[str, str] = {}
    while asyncio.get_running_loop().time() < deadline:
        try:
            res = await _helper(server, "haic-power", "status", timeout=20)
            if res.ok:
                after = _kv(res.stdout)
                if after.get("boot_id") and after.get("boot_id") != before.get("boot_id"):
                    break
        except ToolError:
            pass
        await asyncio.sleep(15)
    else:
        raise ToolError(f"{server} did not come back within 10 minutes after the reboot – check the console")
    health = await health_check(server)
    return (f"{out.strip()}\n{server} is back: uptime {after.get('uptime_minutes')} min, kernel {after.get('kernel')}, "
            f"reboot needed: {after.get('reboot_needed')}\nhealth check: {health}")


@write_tool(WRITE)
async def housekeeping_setup(server: str) -> str:
    """Daily cleanup of haic's own leftovers on a server: the copies haic
    makes of configuration files before each change
    (/var/backups/haic/{web,dns,guard}) older than 90 days, always keeping
    the newest 10 of each file. Never touches database dumps, archives of
    deleted zones/sites, DNSSEC keys. Shows what would go now."""
    return _text(await _helper(server, "haic-housekeeping", "setup"))


@mcp.tool(annotations=READ_ONLY)
async def housekeeping_status(server: str) -> str:
    """haic housekeeping: timer state, number and size of config copies per
    directory, how many could be removed now."""
    return _text(await _helper(server, "haic-housekeeping", "status"))


@write_tool(WRITE)
async def auto_updates_set(server: str, enabled: bool, time: str = "04:30") -> str:
    """Automatic security updates on/off (unattended-upgrades, installed if
    missing): Debian security updates only, daily at time (HH:MM, server
    time; package lists an hour before), Docker packages never (an upgrade
    restarts all containers), no automatic reboot – haic-health reports
    "reboot required". Upgraded services restart briefly; errors are mailed
    to root and show in the daily summary."""
    args = ["auto-updates", "on", time] if enabled else ["auto-updates", "off"]
    return _text(await _helper(server, "haic-pkg", *args, timeout=900))


@write_tool(WRITE)
async def dns_setup(server: str) -> str:
    """One-time (idempotent) setup of bind9 as an authoritative server on a
    dns-primary server: disables recursion, generates TSIG keys (haic-ddns,
    haic-acme, haic-xfr – never printed), creates the catalog zone. The
    original named.conf.options is backed up to /var/backups/haic/dns."""
    return _text(await _helper(server, "haic-dns", "setup"))


@mcp.tool(annotations=READ_ONLY)
async def dns_zone_list(server: str) -> str:
    """Zones managed by haic on the server (name and current serial)."""
    return _text(await _helper(server, "haic-dns", "zone-list"))


@mcp.tool(annotations=READ_ONLY)
async def dns_zone_show(server: str, zone: str) -> str:
    """Current zone content including dynamic updates (named-compilezone)."""
    return _text(await _helper(server, "haic-dns", "zone-show", zone))


@write_tool(WRITE)
async def dns_zone_add(
    server: str, zone: str, primary_ns: str, contact: str, ns_addresses: list[str] | None = None,
    dnssec: bool = True,
) -> str:
    """Create a primary zone: SOA + NS, named-checkzone/named-checkconf,
    load and add to the catalog zone (rolled back on failure). contact =
    SOA e-mail. ns_addresses: IPv4/IPv6 of the primary NS, only if it lies
    inside the new zone (glue). Add further records with dns_record_add.
    dnssec (default on): the zone is signed automatically; the DS reaches
    the parent via CDNSKEY (.cz) or the registrar – see dns_dnssec_status.
    On a dns-secondary (dns_secondary_setup) this creates an INTERNAL zone
    instead (e.g. "home" – a single label is allowed there): served only to
    the internal view, never transferred, unsigned; records as usual with
    dns_record_add on that server."""
    args = ["zone-add", zone, primary_ns, contact, *(ns_addresses or [])]
    if not dnssec:
        args.append("--no-dnssec")
    return _text(await _helper(server, "haic-dns", *args))


@write_tool(WRITE)
async def dns_zone_dnssec(server: str, zone: str, enabled: bool) -> str:
    """DNSSEC of a zone on/off. On: signing starts at once (risk-free until
    the parent has a DS); bind publishes CDS/CDNSKEY, .cz adds the DS by
    itself after its acceptance period, other TLDs need the DS from
    dns_dnssec_status at the registrar. Off is a transition, not a switch:
    the DS delete is published and the zone stays signed until the parent
    removed the DS (days) – turning it off any other way would break the
    domain. Ask before turning it off."""
    return _text(await _helper(server, "haic-dns", "zone-dnssec", zone, "on" if enabled else "off"))


@mcp.tool(annotations=READ_ONLY)
async def dns_dnssec_status(server: str, zone: str) -> str:
    """DNSSEC state of a zone (key=value): policy (haic = signed, insecure =
    being turned off, none), bind's view of the DS per key, the published
    CDNSKEY, the DS at the parent (key tags; none / ? = unknown), ds_record
    to give a registrar (non-.cz), validation through a public resolver and
    the signature expiry."""
    return _text(await _helper(server, "haic-dns", "zone-dnssec-status", zone))


@write_tool(DESTRUCTIVE)
async def dns_zone_delete(server: str, zone: str) -> str:
    """Remove a zone from the server and the catalog zone – it stops being
    served. Data and DNSSEC keys are not deleted but archived to
    /var/backups/haic/dns. A signed zone whose DS is still at the parent
    should be turned off with dns_zone_dnssec first (check dns_dnssec_status)."""
    return _text(await _helper(server, "haic-dns", "zone-del", zone))


@write_tool(WRITE)
async def dns_record_add(
    server: str, zone: str, name: str, type: str, values: list[str], ttl: int = 3600
) -> str:
    """Add a record (nsupdate; bind bumps the serial). name: "@", a relative
    name (www, _dmarc, *.dev) or an FQDN with a trailing dot inside the zone.
    values by type: A ["ip"], AAAA ["ip6"], CNAME/NS ["host"],
    MX ["10", "host"], TXT ["text"], SRV ["prio", "weight", "port", "host"],
    CAA ["0", "issue", "letsencrypt.org"]. TTL 60–604800. An in-zone target
    of MX/NS/SRV needs an address record first."""
    args = ["record-add", zone, name, type, str(ttl), *values]
    return _text(await _helper(server, "haic-dns", *args))


@write_tool(DESTRUCTIVE)
async def dns_record_delete(
    server: str, zone: str, name: str, type: str, values: list[str] | None = None
) -> str:
    """Delete records. Without values deletes all records of the name and
    type, with values only that one (values format as in dns_record_add)."""
    args = ["record-del", zone, name, type, *(values or [])]
    return _text(await _helper(server, "haic-dns", *args))


@write_tool(WRITE)
async def cert_setup(server: str, email: str, dns_primary: str | None = None) -> str:
    """One-time setup of certbot on an acme server: credentials for the
    haic-acme TSIG key (never printed), contact email for Let's Encrypt,
    deploy hook that reloads nginx, renewal timer. Certificates belong where
    nginx runs. On the dns-primary itself: no dns_primary (requires
    dns_setup). On another server: dns_primary = the inventory name of the
    dns-primary – run cert_link first; certbot then sends its updates to the
    primary's address over the network."""
    args = ["setup", email]
    if dns_primary:
        primary = _server(dns_primary)
        if not primary.has_role("dns-primary"):
            raise ToolError(f"{dns_primary} has no dns-primary role")
        addr = primary.address or primary.host
        if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", addr):
            raise ToolError(f"set 'address' (IPv4) for {dns_primary} in the inventory – certbot needs an IP")
        args.append(addr)
    return _text(await _helper(server, "haic-cert", *args))


@write_tool(WRITE)
async def cert_link(acme_server: str, dns_primary: str) -> str:
    """Let an acme server that is not the dns-primary validate certificates
    for the primary's zones: the primary's haic-acme TSIG key (it may only
    write TXT _acme-challenge.<zone>) is sealed for the acme server's
    transport key and handed over without being shown. Then cert_setup with
    dns_primary."""
    pub = await _helper(acme_server, "haic-secret", "pubkey")
    if not pub.ok:
        raise _error(pub)
    sealed = await _helper(dns_primary, "haic-dns", "acme-key-export", pub.stdout.strip())
    if not sealed.ok:
        raise _error(sealed)
    return _text(await _helper(acme_server, "haic-cert", "key-import", input=sealed.stdout.encode()))


@mcp.tool(annotations=READ_ONLY)
async def cert_status(server: str) -> str:
    """certbot setup of a server: contact email, where ACME updates go (local
    bind or the remote dns-primary's address), renewal timer."""
    return _text(await _helper(server, "haic-cert", "status"))


@mcp.tool(annotations=READ_ONLY)
async def cert_list(server: str) -> str:
    """Certificates on the server (certbot certificates): names, domains,
    expiry, paths."""
    return _text(await _helper(server, "haic-cert", "list"))


@write_tool(WRITE)
async def cert_issue(server: str, name: str, domains: list[str], staging: bool = True) -> str:
    """Issue (or keep, if not due) a Let's Encrypt certificate via DNS-01.
    domains: only a zone apex and/or its wildcard of zones managed by haic-dns
    on this server, e.g. ["example.cz", "*.example.cz"] – hosts like www are
    covered by the wildcard. staging=True uses the Let's Encrypt staging CA
    (untrusted, no rate limits). One certificate per set of names: names
    covered by another certificate are refused – test on staging, delete the
    staging certificate (cert_delete), then issue with staging=False.
    Renewal is automatic on the server."""
    env = "staging" if staging else "production"
    return _text(await _helper(server, "haic-cert", "issue", name, env, *domains, timeout=300))


@mcp.tool(annotations=READ_ONLY)
async def cert_renew_test(server: str, name: str | None = None) -> str:
    """Dry run of certificate renewal (certbot renew --dry-run against the
    staging CA) for one certificate or all – checks that automatic renewal
    will work."""
    args = ["renew-test"] + ([name] if name else [])
    return _text(await _helper(server, "haic-cert", *args, timeout=600))


@write_tool(DESTRUCTIVE)
async def cert_delete(server: str, name: str) -> str:
    """Delete a certificate (certbot delete). Refused while a site uses it."""
    return _text(await _helper(server, "haic-cert", "delete", name))


@write_tool(WRITE)
async def web_setup(server: str) -> str:
    """Idempotent nginx setup on a web server: disables the Debian default
    site, drops requests for unknown hosts (HTTP 444, TLS handshake
    rejected), TLS session settings, the timer that applies site users' own
    nginx configs (web/<name>/conf/nginx.conf, validated). Also brings
    existing sites up to date with what newer versions add – run it after
    helpers_update."""
    return _text(await _helper(server, "haic-web", "setup"))


@mcp.tool(annotations=READ_ONLY)
async def site_list(server: str) -> str:
    """Sites managed by haic-web (name, PHP version, certificate, aliases)."""
    return _text(await _helper(server, "haic-web", "site-list"))


@mcp.tool(annotations=READ_ONLY)
async def site_show(server: str, site: str) -> str:
    """Site details: state, rendered nginx vhost, PHP-FPM pool, directory."""
    return _text(await _helper(server, "haic-web", "site-show", site))


@write_tool(WRITE)
async def site_add(
    server: str,
    site: str,
    php: str,
    aliases: list[str] | None = None,
    cert: str | None = None,
    memory_mb: int | None = None,
    upload_mb: int | None = None,
    workers: int | None = None,
    subdomains: bool = True,
) -> str:
    """Create a site: own system user and PHP-FPM pool (open_basedir),
    /srv/www/<site>/{web,tmp,logs,private}, nginx vhost; checked with nginx -t /
    php-fpm -t and rolled back on failure. php: installed version ("8.4") or
    "none" for a static site. The site and its aliases (www.example.cz) are
    served from web/www/public. subdomains (default on): the site user
    creates web/<name>/public over SFTP and <name>.<site> is served at once –
    needs DNS for *.<site> and, with HTTPS, a certificate with *.<site>; an
    alias *.<site> is not allowed then (subdomains=False for a catch-all).
    cert: certificate name (must cover all names) to enable HTTPS with a
    redirect from HTTP; can be added later with site_tls.
    PHP limits (default 256 MB memory, 64 MB upload, 10 workers) can be set
    here or later with site_php_limits."""
    args = ["site-add", site, php]
    if cert:
        args += ["--cert", cert]
    if not subdomains:
        args += ["--no-subdomains"]
    for flag, value in (("--memory", memory_mb), ("--upload", upload_mb), ("--workers", workers)):
        if value is not None:
            args += [flag, str(value)]
    args += aliases or []
    return _text(await _helper(server, "haic-web", *args))


@write_tool(WRITE)
async def site_subdomains(server: str, site: str, enabled: bool) -> str:
    """Self-service subdomains of a site on/off: a folder web/<name>/public
    (created by the site user over SFTP) serves <name>.<site> right away;
    all subdomains share the site's PHP pool, limits and logs. Needs DNS for
    *.<site> and, with HTTPS, a certificate with *.<site>. On a site of the
    old layout (files in public/) this first moves public/ to web/www/public
    – absolute paths in the application may need fixing; ask first. A
    separate site <name>.<site> always wins over a folder."""
    return _text(await _helper(server, "haic-web", "site-subdomains", site, "on" if enabled else "off"))


@write_tool(WRITE)
async def site_waf(server: str, site: str, mode: str) -> str:
    """Web application firewall of a site (ModSecurity + OWASP Core Rule Set):
    "detect" logs what would be blocked, "block" refuses it with 403, "off".
    Needs the packages libnginx-mod-http-modsecurity and modsecurity-crs
    (package_install; ask first). Start with detect, look at
    site_waf_report after real use, exclude rules that hit legitimate
    requests (site_waf_exclude), and switch to block only with the user's
    OK. Applies to the site, its aliases and subdomains."""
    return _text(await _helper(server, "haic-web", "site-waf", site, mode))


@write_tool(WRITE)
async def site_waf_exclude(server: str, site: str, rule_id: str, remove: bool = False) -> str:
    """Exclude a WAF rule (six-digit id from site_waf_report, e.g. 942100)
    for a site whose legitimate requests trigger it; remove=True takes the
    exclusion back. Exclude only after checking that the matches are
    legitimate (the user's own requests, a known application feature)."""
    return _text(await _helper(server, "haic-web", "site-waf-exclude", site, "del" if remove else "add", rule_id))


@mcp.tool(annotations=READ_ONLY)
async def site_waf_report(server: str, site: str) -> str:
    """WAF matches of a site (current log, about a week): mode, exclusions,
    how many requests matched and how many crossed the blocking threshold,
    rules with the fields they matched in, paths (without query strings),
    clients, latest entries. Never shows the matched values."""
    return _text(await _helper(server, "haic-web", "site-waf-report", site))


@write_tool(WRITE)
async def proxy_set(
    server: str,
    hostname: str,
    upstream: str,
    cert: str | None = None,
    allow: list[str] | None = None,
    max_body_mb: int = 64,
    timeout: int = 60,
    http2: bool = True,
) -> str:
    """Create or replace a proxy site: nginx forwards hostname to a local
    service (Grafana, rest-server, log ingest …). upstream: 127.0.0.1:<port>,
    [::1]:<port> or a private address (a container), optional path. cert:
    certificate covering hostname (HTTPS with redirect), else HTTP only.
    allow: client networks (CIDR); empty = everyone – the server itself is
    always allowed. max_body_mb: request size (default 64; 256 for a
    rest-server – restic packs are at most 128 MiB; 0 = unlimited only as a
    deliberate exception).
    timeout: upstream read timeout in seconds. http2=False: HTTP/1.1 only –
    required for the log ingest (systemd-journal-upload aborts over HTTP/2
    with "Buffer space is too small to write entry"). Streams requests,
    passes WebSockets, sends the security headers; checked with nginx -t."""
    args = ["proxy-set", hostname, upstream]
    if cert:
        args += ["--cert", cert]
    for a in allow or []:
        args += ["--allow", a]
    args += ["--max-body", str(max_body_mb), "--timeout", str(timeout)]
    if not http2:
        args.append("--http1")
    return _text(await _helper(server, "haic-web", *args))


@mcp.tool(annotations=READ_ONLY)
async def proxy_list(server: str) -> str:
    """Proxy sites: hostname, upstream, certificate, allowed networks, limits."""
    return _text(await _helper(server, "haic-web", "proxy-list"))


@write_tool(DESTRUCTIVE)
async def proxy_delete(server: str, hostname: str) -> str:
    """Remove a proxy site (the service behind it is not touched)."""
    return _text(await _helper(server, "haic-web", "proxy-del", hostname))


@write_tool(WRITE)
async def site_tls(server: str, site: str, cert: str) -> str:
    """Enable HTTPS for a site with a certificate (must cover the site and all
    aliases; HTTP then redirects to HTTPS), or cert="off" to serve HTTP only."""
    return _text(await _helper(server, "haic-web", "site-tls", site, cert))


@write_tool(DESTRUCTIVE)
async def site_delete(server: str, site: str) -> str:
    """Remove a site from nginx and PHP-FPM – it stops being served. SFTP
    access goes first (keys, groups, open sessions). The configuration is
    checked without the site before anything is reloaded (a failed check
    restores it; SFTP stays revoked); if a reload fails, the state is kept –
    fix the service and run site_delete again. Files in /srv/www/<site>, the
    site user and databases are kept; configs are backed up."""
    return _text(await _helper(server, "haic-web", "site-del", site))


@write_tool(WRITE)
async def sftp_setup(server: str) -> str:
    """One-time (idempotent) SFTP setup on a web server: group haic-sftp and
    an sshd drop-in (checked with sshd -t before reload) giving site users
    key-only, SFTP-only access chrooted to /srv/www/<site>, starting in
    web/. Other SSH users are not affected. Run it again after
    helpers_update to apply changes of the drop-in."""
    return _text(await _helper(server, "haic-web", "sftp-setup"))


@mcp.tool(annotations=READ_ONLY)
async def sftp_key_list(server: str, site: str) -> str:
    """SFTP user name of a site and fingerprints of its authorized keys."""
    return _text(await _helper(server, "haic-web", "sftp-key-list", site))


@write_tool(WRITE)
async def sftp_key_add(server: str, site: str, public_key: str) -> str:
    """Allow SFTP access to a site with an SSH public key (one line, e.g.
    "ssh-ed25519 AAAA... user@host"; comment optional, letters/digits/@._+-).
    Enables SFTP for the site user; returns the user name to connect as."""
    parts = public_key.strip().split()
    if len(parts) not in (2, 3):
        raise ToolError("public_key must be '<type> <base64> [comment]'")
    return _text(await _helper(server, "haic-web", "sftp-key-add", site, *parts))


@write_tool(DESTRUCTIVE)
async def sftp_key_delete(server: str, site: str, fingerprint: str) -> str:
    """Remove an SFTP key of a site by its fingerprint (SHA256:..., see
    sftp_key_list). Removing the last key disables SFTP for the site."""
    return _text(await _helper(server, "haic-web", "sftp-key-del", site, fingerprint))


@write_tool(WRITE)
async def dns_secondary_setup(
    server: str, primary: str, internal_networks: list[str] | None = None, extra_port: int | None = None
) -> str:
    """Make a server a dns-secondary of the haic primary (inventory name),
    with two views: internal (loopback, Docker 172.16.0.0/12 and
    internal_networks, e.g. ["10.0.0.0/8"]) = validating recursive resolver
    + the primary's zones + this server's own internal zones; external
    (everyone else) = authoritative only for the primary's zones (catalog,
    rate limiting). The primary's haic-xfr key travels sealed. extra_port:
    an additional listening port (e.g. 1053 when a router forwards 53
    there). Afterwards on the primary: dns_secondary_add <this server's
    public address>. Internal zones (e.g. "home"): dns_zone_add on this
    server."""
    prim = _server(primary)
    if not prim.has_role("dns-primary"):
        raise ToolError(f"{primary} has no dns-primary role")
    addr = prim.address or prim.host
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", addr):
        raise ToolError(f"set 'address' (IPv4) for {primary} in the inventory")
    pub = await _helper(server, "haic-secret", "pubkey")
    if not pub.ok:
        raise _error(pub)
    sealed = await _helper(primary, "haic-dns", "xfr-key-export", pub.stdout.strip())
    if not sealed.ok:
        raise _error(sealed)
    imported = await _helper(server, "haic-dns", "xfr-key-import", input=sealed.stdout.encode())
    if not imported.ok:
        raise _error(imported)
    args = ["secondary-setup", addr]
    for n in internal_networks or []:
        args += ["--internal", n]
    if extra_port:
        args += ["--port", str(extra_port)]
    return _text(await _helper(server, "haic-dns", *args, timeout=180))


@mcp.tool(annotations=READ_ONLY)
async def dns_secondary_list(server: str) -> str:
    """Addresses of the secondary DNS servers known to a dns-primary (they get
    NOTIFY for every change)."""
    return _text(await _helper(server, "haic-dns", "secondary-list"))


@write_tool(WRITE)
async def dns_secondary_add(server: str, address: str) -> str:
    """Register a secondary DNS server (IPv4/IPv6) on a dns-primary: it gets
    NOTIFY (also-notify, signed with haic-xfr) for the catalog zone and all
    zones. The secondary itself must be configured once to follow the catalog
    zone catalog.haic (see docs/dns-secondary.md) – haic needs no access to it."""
    return _text(await _helper(server, "haic-dns", "secondary-add", address))


@write_tool(DESTRUCTIVE)
async def dns_secondary_delete(server: str, address: str) -> str:
    """Stop sending NOTIFY to a secondary. Its zone transfers keep working
    until its configuration or the zones' NS records are changed."""
    return _text(await _helper(server, "haic-dns", "secondary-del", address))


@mcp.tool(annotations=READ_ONLY)
async def dns_secondary_status(server: str) -> str:
    """Compare the SOA serial of the catalog zone and every zone on the primary
    with each registered secondary: ok / behind / missing."""
    return _text(await _helper(server, "haic-dns", "secondary-status", timeout=120))


@write_tool(WRITE)
async def db_setup(server: str) -> str:
    """One-time (idempotent) MariaDB setup on a db server: checks it listens on
    localhost only, removes anonymous users and the test database, installs
    the nightly backup timer (haic-db-backup.timer, dumps kept 14 days)."""
    return _text(await _helper(server, "haic-db", "setup"))


@mcp.tool(annotations=READ_ONLY)
async def db_list(server: str) -> str:
    """Databases with their site, size in MB and whether haic manages them."""
    return _text(await _helper(server, "haic-db", "list"))


@write_tool(WRITE)
async def db_add(server: str, site: str, name: str) -> str:
    """Create a database for a site (same server as the site): database and
    user <name>@localhost with all privileges on it, utf8mb4. The password is
    generated on the server and never shown – it is written to
    /srv/www/<site>/private/db-<name>.env (site user only; reachable over SFTP,
    readable by the site's PHP). name: a-z, 0-9, _ (2–32, starts with a letter)."""
    return _text(await _helper(server, "haic-db", "add", site, name, timeout=120))


@write_tool(DESTRUCTIVE)
async def db_delete(server: str, name: str) -> str:
    """Drop a database and its user. A dump is made to /var/backups/haic/db
    first; if it fails, nothing is dropped. The credentials file is removed."""
    return _text(await _helper(server, "haic-db", "del", name, timeout=900))


@write_tool(WRITE)
async def db_password_rotate(server: str, name: str) -> str:
    """New password for a database user; the credentials file in the site's
    private/ directory is rewritten (the application config must be updated –
    ideally it reads that file)."""
    return _text(await _helper(server, "haic-db", "password", name))


@mcp.tool(annotations=READ_ONLY)
async def db_check(server: str, name: str) -> str:
    """Check that the database user can log in with the stored credentials."""
    return _text(await _helper(server, "haic-db", "check", name))


@write_tool(WRITE)
async def db_backup(server: str, name: str) -> str:
    """Dump a database now (gzip, /var/backups/haic/db, root only)."""
    return _text(await _helper(server, "haic-db", "backup", name, timeout=900))


@mcp.tool(annotations=READ_ONLY)
async def db_backups(server: str, name: str | None = None) -> str:
    """Existing database dumps (all or of one database) and the state of the
    nightly backup timer."""
    args = ["backups"] + ([name] if name else [])
    return _text(await _helper(server, "haic-db", *args))


@write_tool(DESTRUCTIVE)
async def db_restore(server: str, name: str, backup: str) -> str:
    """Restore a database from one of its dumps (file name from db_backups,
    e.g. "shop-20261203-031500.sql.gz"). The current state is dumped first;
    the database is then recreated from the backup – changes made after the
    backup are lost (but kept in that safety dump). Only after explicit
    confirmation."""
    return _text(await _helper(server, "haic-db", "restore", name, backup, timeout=1800))


@write_tool(WRITE)
async def site_php_limits(
    server: str, site: str, memory_mb: int | None = None, upload_mb: int | None = None,
    workers: int | None = None, php_version: str | None = None,
) -> str:
    """Change PHP settings of a site: php_version (an installed PHP-FPM version
    like "8.4", or "none" for a static site – the site's pool moves to that
    version), memory_mb (memory_limit, 32–4096), upload_mb (max upload,
    1–4096; POST body and nginx limit get 8 MB more), workers (max PHP
    processes of the site's pool, 1–200). Checked with nginx -t / php-fpm -t
    and rolled back on failure; the pool is reloaded. A version change can
    break an application – only with the user's OK."""
    args = ["site-php", site]
    if php_version:
        args.append(f"version={php_version}")
    for key, value in (("memory", memory_mb), ("upload", upload_mb), ("workers", workers)):
        if value is not None:
            args.append(f"{key}={value}")
    if len(args) == 2:
        raise ToolError("give at least one of php_version, memory_mb, upload_mb, workers")
    return _text(await _helper(server, "haic-web", *args))


@write_tool(WRITE)
async def guard_setup(server: str, trusted: list[str] | None = None) -> str:
    """(Re)install the haic fail2ban jails for the services on the server:
    nginx-forbidden, nginx-botsearch, nginx-bad-request, haic-scanner (403/404
    on paths only scanners request: .env*, .git, .aws, /config.json, /env.js,
    backups, phpunit … – 4 in 10 min → 1 day), haic-unknown-host (requests for
    the bare IP or unknown host names – 3 in 1 h → 1 day), nginx-limit-req
    (clients that keep hitting the sites' PHP rate limit), haic-named-axfr
    (refused zone transfers, TCP only), recidive. Repeat offenders get
    doubling bans up to 4 weeks. Private networks are never banned. Refused
    DNS queries are not banned on purpose (UDP sources can be forged) – bind
    uses rate limiting. Run web_setup first so the PHP rate limit exists.
    trusted: the admins' own addresses (IPv4/IPv6, optional prefix), never
    banned in any jail (sshd and recidive included) – kept on the server
    until changed; omit to keep the current list, [] to clear it. Ask the
    user before adding an address; a pen tester's address must not be
    trusted, or the test cannot see the bans."""
    args = ["setup"]
    if trusted is not None:
        args += ["--trusted", ",".join(trusted) if trusted else "none"]
    return _text(await _helper(server, "haic-guard", *args))


@write_tool(WRITE)
async def guard_trust(server: str, address: str) -> str:
    """Add an address (IPv4/IPv6, optional prefix) to the server's trusted
    list – never banned in any jail, sshd and recidive included – and lift
    its current bans. For the admins' own IPs, when the user asks; never a
    pen tester's address. guard_status shows the list."""
    return _text(await _helper(server, "haic-guard", "trust", address))


@write_tool(WRITE)
async def guard_untrust(server: str, address: str) -> str:
    """Remove an address from the server's trusted list (it can be banned
    again)."""
    return _text(await _helper(server, "haic-guard", "untrust", address))


@mcp.tool(annotations=READ_ONLY)
async def guard_status(server: str) -> str:
    """fail2ban jails with current/total failures and bans, and banned IPs.
    Details of bans: tail_log source "fail2ban"."""
    return _text(await _helper(server, "haic-guard", "status"))


@write_tool(WRITE)
async def guard_unban(server: str, ip: str) -> str:
    """Lift a fail2ban ban of an IP address in all jails."""
    return _text(await _helper(server, "haic-guard", "unban", ip))


@write_tool(WRITE)
async def site_db_tunnel(server: str, site: str, enabled: bool) -> str:
    """Allow (enabled=True) or forbid the site user an SSH tunnel to the local
    MariaDB (127.0.0.1:3306 only – no other forwarding). Requires SFTP with a
    key for the site. The user then connects e.g. with DBeaver/HeidiSQL "via
    SSH" (SFTP key) to 127.0.0.1:3306 with the credentials from
    private/db-<name>.env. After a helpers update, run sftp_setup once so sshd
    gets the tunnel block."""
    return _text(await _helper(server, "haic-web", "sftp-db-tunnel", site, "on" if enabled else "off"))


@mcp.tool(annotations=READ_ONLY)
async def site_leftovers(server: str) -> str:
    """Directories in /srv/www of sites that were deleted (site_delete keeps
    files and the site user): name, size, user."""
    return _text(await _helper(server, "haic-web", "site-leftovers"))


@write_tool(DESTRUCTIVE)
async def site_purge(server: str, site: str) -> str:
    """Finally remove the leftovers of a deleted site: its files are archived
    to /var/backups/haic/web/<site>-files-<time>.tar.gz (verified), then the
    directory and the site user are removed. Refused while the site exists or
    has databases. Only after explicit confirmation."""
    return _text(await _helper(server, "haic-web", "site-purge", site, timeout=900))


@mcp.tool(annotations=READ_ONLY)
async def health_check(server: str | None = None, verbose: bool = False) -> dict:
    """Health of all servers (or one): system (disk, RAM, load, pending
    reboot), services and config tests, certificates (expiry, renewal timer),
    sites (HTTPS answer and the certificate nginx actually serves), DNS
    (secondaries in sync, delegation), database dumps (age, timer), fail2ban,
    and whether the haic helpers are up to date. Status per check: ok / warn /
    crit; problems first. verbose=True lists every check.

    server_checks counts the checks haic-health ran on the server – the same
    number its alerts and daily summary report; controller_checks names the
    ones added here (helpers: installed bundle vs the signed release). Report
    counts that way, e.g. "33 server checks ok, helpers up to date"."""
    names = [server] if server else [s["name"] for s in list_servers()]
    try:
        rel = await _release()
    except ToolError as e:
        rel = None
        rel_error = str(e)

    async def one(name: str) -> dict:
        try:
            res = await _helper(name, "haic-health", "check", timeout=180)
        except ToolError as e:
            return health.summarize([health.Check("crit", "reachable", str(e))], verbose)
        if not res.ok and not res.stdout.strip():
            return health.summarize([health.Check("crit", "haic-health", str(_error(res)))], verbose)
        checks = health.parse(res.stdout)
        if rel is None:
            checks.append(health.Check("warn", "helpers", f"cannot fetch the signed release: {rel_error}",
                                       "controller"))
        else:
            st = await _helper(name, "haic-update", "status")
            installed = release.parse_manifest(st.stdout).get("version", "")
            if installed == rel.version:
                checks.append(health.Check("ok", "helpers", f"up to date ({installed[:7]})", "controller"))
            else:
                checks.append(health.Check("warn", "helpers",
                                           f"installed {installed[:7] or 'none'}, latest {rel.version[:7]} – helpers_update",
                                           "controller"))
        return health.summarize(checks, verbose)

    results = await asyncio.gather(*(one(n) for n in names))
    servers = dict(zip(names, results))
    return {"status": health.worst(r["status"] for r in servers.values()), "servers": servers}


@mcp.tool(annotations=READ_ONLY)
async def alerts_status(server: str) -> str:
    """Alert channels of a server (masked), their routes, the Telegram chats,
    hourly timer, daily summary, known problems."""
    return _text(await _helper(server, "haic-health", "alerts-status"))


@write_tool(WRITE)
async def alerts_set(server: str, channel: str, url: str | None = None, token: str | None = None) -> str:
    """Configure an alert channel on a server and start the hourly health
    timer: channel "ntfy" (url = https://<ntfy server>/<topic>, token =
    optional access token tk_… for a protected topic), "discord" (url = the
    channel's webhook URL) or "telegram" (token = the bot token from
    @BotFather; then alerts_chats and alerts_telegram_chat). The timer runs
    the health check and notifies only about changes. Two kinds of messages:
    alerts (a new or worse problem) and reports (daily summary, resolved
    problems, info: haic actions and reboots since the last run). url and
    token are secrets: stored root-only on the server, masked in all output
    and in the audit log – never repeat them back to the user."""
    if channel in ("ntfy", "discord"):
        if not url:
            raise ToolError(f"{channel} needs url")
        args = ["alerts-set", channel, url] + ([token] if token else [])
    elif channel == "telegram":
        if not token or url:
            raise ToolError("telegram needs token (the bot token) and no url")
        args = ["alerts-set", "telegram", token]
    else:
        raise ToolError("channel must be ntfy, discord or telegram")
    return _text(await _helper(server, "haic-health", *args))


@mcp.tool(annotations=READ_ONLY)
async def alerts_chats(server: str) -> str:
    """Telegram chats the alert bot has seen in the last 24 hours (chat id,
    type, title). The user adds the bot to a group (or as an admin to a
    channel) and posts a message there first; then pick the ids for
    alerts_telegram_chat."""
    return _text(await _helper(server, "haic-health", "alerts-chats"))


@write_tool(WRITE)
async def alerts_telegram_chat(server: str, kind: str, chat: str) -> str:
    """Set the Telegram chat for kind "alerts" (new or worse problems – with
    sound) or "reports" (daily summary, resolved problems, info – the user
    mutes this chat in Telegram). chat: id from alerts_chats (-100…) or
    @channelname; "-" removes the reports chat – reports then go to the
    alerts chat as silent messages. Nothing is sent to Telegram without an
    alerts chat."""
    return _text(await _helper(server, "haic-health", "alerts-set", "telegram-chat", kind, chat))


@write_tool(WRITE)
async def alerts_route(server: str, channel: str, route: str) -> str:
    """Which messages an ntfy or Discord channel gets: "all" (default),
    "alerts", "reports" or "off" (stays configured, sends nothing – e.g. a
    dormant Discord webhook). Reports go to ntfy with low priority and to
    Discord as silent messages. Telegram is routed by its two chats."""
    return _text(await _helper(server, "haic-health", "alerts-route", channel, route))


@write_tool(WRITE)
async def alerts_remove(server: str, channel: str) -> str:
    """Remove an alert channel (ntfy, discord or telegram – the bot token and
    both chats); with no channel left the hourly timer is stopped."""
    return _text(await _helper(server, "haic-health", "alerts-remove", channel))


@write_tool(WRITE)
async def backup_setup(server: str, url: str, user: str | None = None, time: str = "03:45") -> str:
    """Set up encrypted off-site backups (restic) of a server to a rest-server
    in append-only mode (the server can add snapshots, never delete them).
    url: https://backup-host[/prefix]; user: rest-server user (default: the
    server's short hostname); time: daily HH:MM (after the 03:15 database
    dump). Generates the rest-server and repository passwords on the server
    (/etc/haic/backup.conf, root only), or keeps the existing ones on a
    re-run (e.g. a new backup host URL) – they are never shown. With a haic
    backup host, backup_link hands them over sealed; for another
    rest-server the admin copies them by hand (docs/backup-server.md).
    RESTIC_PASSWORD belongs in a password manager. Then backup_run creates
    the repository (or continues an existing one)."""
    args = ["setup", url, user or "-", time]
    return _text(await _helper(server, "haic-backup", *args, timeout=600))


@write_tool(WRITE)
async def backup_run(server: str) -> str:
    """Run a backup now (also initializes the repository on the first run)."""
    return _text(await _helper(server, "haic-backup", "run", timeout=3600))


@mcp.tool(annotations=READ_ONLY)
async def backup_status(server: str) -> str:
    """Backup configuration and the last run (key=value): repository, user,
    schedule, last success, last snapshot, files, data added, last error.
    Never shows credentials."""
    return _text(await _helper(server, "haic-backup", "status"))


@mcp.tool(annotations=READ_ONLY)
async def backup_snapshots(server: str) -> str:
    """The last 30 snapshots in the backup repository."""
    return _text(await _helper(server, "haic-backup", "snapshots", timeout=300))


@write_tool(WRITE)
async def backup_restore(server: str, snapshot: str, path: str) -> str:
    """Restore a path from a snapshot ("latest" or an id from
    backup_snapshots) – never in place: into /var/backups/haic/restore/<time>/
    on the server. path: absolute, inside the backed-up set (e.g.
    /srv/www/<site>/web, /var/backups/haic/db/<dump>.sql.gz). Then put it back
    with the right tool (e.g. db_restore for a dump) – ask first."""
    return _text(await _helper(server, "haic-backup", "restore", snapshot, path, timeout=3600))


@write_tool(WRITE)
async def backup_server_setup(
    server: str, data_dir: str, listen: str = "127.0.0.1:8000", quota_gb: int | None = None, keep: str = "7/4/6"
) -> str:
    """Make a server a backup host (role backup): Debian's restic-rest-server
    with --append-only --private-repos on listen (local; put a proxy site
    with TLS and an allowlist in front: proxy_set … max_body_mb=256), data
    in data_dir (below /srv, /mnt, /media, /data, /backup or
    /var/backups), optional quota, retention keep = daily/weekly/monthly
    (prune daily 12:00, check weekly – both here, as the rest-server user).
    Then link clients with backup_link."""
    args = ["setup", data_dir, "--listen", listen, "--keep", keep]
    if quota_gb:
        args += ["--quota", str(quota_gb)]
    return _text(await _helper(server, "haic-backuphost", *args, timeout=600))


@write_tool(WRITE)
async def backup_link(client: str, backup_server: str) -> str:
    """Give a backup client (configured with backup_setup) its login on a
    backup host (backup_server_setup) in one step: the client's credentials
    are sealed for the backup host's transport key and handed over without
    ever being shown – the backup host adds the rest-server login and keeps
    the repository password for retention and checks. Then backup_run on
    the client."""
    pub = await _helper(backup_server, "haic-secret", "pubkey")
    if not pub.ok:
        raise _error(pub)
    sealed = await _helper(client, "haic-backup", "export", pub.stdout.strip())
    if not sealed.ok:
        raise _error(sealed)
    return _text(await _helper(backup_server, "haic-backuphost", "client-add",
                               input=sealed.stdout.encode(), timeout=120))


@mcp.tool(annotations=READ_ONLY)
async def backup_server_status(server: str) -> str:
    """Backup host: data directory, listen address, quota, retention, rest-server
    state, free disk, and per client size, last snapshot, last prune/check."""
    status = _text(await _helper(server, "haic-backuphost", "status"))
    clients = _text(await _helper(server, "haic-backuphost", "client-list"))
    return status + "\n--- clients\n" + (clients or "none")


@write_tool(DESTRUCTIVE)
async def backup_server_remove(server: str) -> str:
    """Stop a backup host: rest-server stopped and disabled, all logins,
    stored passwords and prune/check timers removed. The backup data and
    the packages stay (delete the data by hand if it is not needed). Ask
    first – clients can no longer back up."""
    return _text(await _helper(server, "haic-backuphost", "remove"))


@write_tool(DESTRUCTIVE)
async def backup_server_client_delete(server: str, user: str) -> str:
    """Remove a client's login, timers and stored password from a backup host
    – it cannot back up any more; its data stays on disk."""
    return _text(await _helper(server, "haic-backuphost", "client-del", user))


@write_tool(WRITE)
async def backup_disable(server: str) -> str:
    """Stop the daily backup timer (configuration and credentials are kept)."""
    return _text(await _helper(server, "haic-backup", "disable"))


def _ipv4(srv: inventory.Server, what: str) -> str:
    addr = srv.address or srv.host
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", addr):
        raise ToolError(f"set 'address' (IPv4) for {srv.name} in the inventory ({what})")
    return addr


@write_tool(WRITE)
async def monitoring_setup(server: str, url: str | None = None, retention_days: int = 90) -> str:
    """Make a server the monitoring collector (role monitoring):
    VictoriaMetrics (127.0.0.1:8428, retention) scrapes the agents, Grafana
    (from Grafana's apt repository, signing key pinned; 127.0.0.1:3000)
    shows them with a provisioned haic dashboard. url: the public Grafana
    address (https://grafana.example.net/) – then proxy_set that hostname to
    127.0.0.1:3000 with HTTPS and an allowlist. The Grafana admin password
    is generated into /etc/grafana/haic-admin-password (root only) and never
    shown – the user reads it there. Then monitoring_link for each server."""
    args = ["setup", "--retention", str(retention_days)]
    if url:
        args += ["--url", url]
    return _text(await _helper(server, "haic-monitor", *args, timeout=900))


@write_tool(WRITE)
async def monitoring_link(agent: str, collector: str, collector_ip: str | None = None) -> str:
    """Monitor a server: sets up the agent there (node-exporter with TLS and
    basic auth), opens port 9100 on it only for the collector's address
    (collector_ip, default: the collector's inventory address – the address
    its traffic comes from), and hands the agent's credentials to the
    collector sealed. The collector itself is scraped over 127.0.0.1."""
    agent_srv, coll_srv = _server(agent), _server(collector)
    out = [_text(await _helper(agent, "haic-agent", "setup", timeout=600))]
    if agent_srv.name == coll_srv.name:
        address = "127.0.0.1"
    else:
        address = _ipv4(agent_srv, "the collector scrapes it there")
        source = collector_ip or _ipv4(coll_srv, "the agent's firewall allows it")
        if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", source):
            raise ToolError(f"invalid collector_ip: {source}")
        out.append(_text(await _helper(agent, "haic-firewall", "allow", "metrics", "from", source)))
    pub = await _helper(collector, "haic-secret", "pubkey")
    if not pub.ok:
        raise _error(pub)
    sealed = await _helper(agent, "haic-agent", "export", pub.stdout.strip())
    if not sealed.ok:
        raise _error(sealed)
    out.append(_text(await _helper(collector, "haic-monitor", "target-add", agent_srv.name, address,
                                   input=sealed.stdout.encode())))
    return "\n".join(o.strip() for o in out if o.strip())


@mcp.tool(annotations=READ_ONLY)
async def monitoring_status(server: str) -> str:
    """Monitoring collector: VictoriaMetrics/Grafana state, retention, data
    size, and every monitored server with its scrape state (up/down)."""
    status = _text(await _helper(server, "haic-monitor", "status"))
    targets = _text(await _helper(server, "haic-monitor", "target-list"))
    return status + "\n--- monitored servers\n" + (targets or "none")


@write_tool(DESTRUCTIVE)
async def monitoring_unlink(agent: str, collector: str, collector_ip: str | None = None) -> str:
    """Stop monitoring a server: remove it from the collector, remove the
    agent there (node-exporter stopped, credentials deleted) and its
    firewall rule. Collected data stays until the retention ends."""
    agent_srv, coll_srv = _server(agent), _server(collector)
    out = [_text(await _helper(collector, "haic-monitor", "target-del", agent_srv.name))]
    out.append(_text(await _helper(agent, "haic-agent", "remove")))
    if agent_srv.name != coll_srv.name:
        source = collector_ip or _ipv4(coll_srv, "the agent's firewall rule")
        out.append(_text(await _helper(agent, "haic-firewall", "remove", "metrics", "from", source)))
    return "\n".join(o.strip() for o in out if o.strip())


@write_tool(WRITE)
async def monitoring_admin_reset(server: str, new_password: bool = False) -> str:
    """Grafana admin login does not work: set the admin password in Grafana's
    database from /etc/grafana/haic-admin-password (root only) and verify
    the login – the password is never shown; the user reads it in that file.
    new_password=True generates a new one first."""
    args = ["admin-reset"] + (["--new"] if new_password else [])
    return _text(await _helper(server, "haic-monitor", *args, timeout=120))


@write_tool(WRITE)
async def logs_setup(server: str, url: str, retention_days: int = 30) -> str:
    """Add central logs to the monitoring collector: VictoriaLogs (official
    release, version and SHA-256 pinned; 127.0.0.1:9428, password required)
    and its Grafana data source. url: the address the servers send their
    journal to (https://logs.example.net/) – then proxy_set that hostname to
    127.0.0.1:9428 with HTTPS, http2=False (systemd-journal-upload fails over
    HTTP/2) and an allowlist of the servers' addresses (a collector behind
    NAT reaches its own hostname from its public address – allow it too).
    Then logs_link for each server. Requires monitoring_setup first."""
    args = ["logs-setup", "--url", url, "--retention", str(retention_days)]
    return _text(await _helper(server, "haic-monitor", *args, timeout=900))


@write_tool(WRITE)
async def logs_link(agent: str, collector: str) -> str:
    """Send a server's journal (all services, haic included) to the collector:
    systemd-journal-upload over HTTPS, starting now (not the whole history);
    the ingest URL with its credentials travels sealed. The server must be
    on the allowlist of the collector's logs proxy site."""
    pub = await _helper(agent, "haic-secret", "pubkey")
    if not pub.ok:
        raise _error(pub)
    sealed = await _helper(collector, "haic-monitor", "logs-export", pub.stdout.strip())
    if not sealed.ok:
        raise _error(sealed)
    return _text(await _helper(agent, "haic-agent", "logs-setup", input=sealed.stdout.encode(), timeout=600))


@write_tool(DESTRUCTIVE)
async def logs_unlink(agent: str) -> str:
    """Stop sending a server's journal to the collector (upload stopped,
    ingest credentials deleted). Logs already sent stay until retention."""
    return _text(await _helper(agent, "haic-agent", "logs-remove"))


@write_tool(DESTRUCTIVE)
async def monitoring_remove(server: str) -> str:
    """Stop the monitoring collector: VictoriaMetrics and Grafana stopped and
    disabled, haic configuration and agent credentials deleted. Data and
    packages stay. Unlink the agents first (monitoring_unlink)."""
    return _text(await _helper(server, "haic-monitor", "remove"))


@write_tool(WRITE)
async def alerts_summary(server: str, enabled: bool, time: str = "07:30") -> str:
    """Daily summary from a server to its alert channels, sent every day even
    when all is fine (enabled=True; time HH:MM in the server's time zone):
    check counts and problems; counts of certificates (with the nearest
    expiry), sites, DNS zones and database dumps (individual names only when
    they have a problem); system
    (disk, RAM, load, uptime, pending/security updates, reboot), fail2ban bans
    in 24 h, haic changes in 24 h. Needs an alert channel (alerts_set)."""
    args = ["alerts-summary", "on", time] if enabled else ["alerts-summary", "off"]
    return _text(await _helper(server, "haic-health", *args))


@write_tool(WRITE)
async def alerts_test(server: str) -> str:
    """Send a test notification to all configured channels of a server."""
    return _text(await _helper(server, "haic-health", "alerts-test"))


# ------------------------------------------------------------- accounts

async def _account_call(server: inventory.Server, helper: str, *args: str, timeout: float = 60) -> remote.Result:
    try:
        return await remote.helper(server, helper, *args, timeout=timeout)
    except remote.RemoteError as e:
        return remote.Result(rc=255, stdout="", stderr=str(e))


def _account_topology(domain: str, php: str, database: str | None, server: str | None) -> accounts.Topology:
    try:
        return accounts.resolve(inventory.load(), domain, php=php, database=bool(database), server=server)
    except (accounts.AccountError, inventory.InventoryError) as e:
        raise ToolError(str(e)) from None


def _account_db(domain: str, database: str | None) -> str | None:
    if database == "auto":
        return accounts.db_name_for(accounts.norm_domain(domain))
    return database or None


@mcp.tool(annotations=READ_ONLY)
async def account_plan(
    domain: str, php: str = "8.4", database: str | None = None, sftp_key: str | None = None,
    db_tunnel: bool = False, server: str | None = None,
) -> dict:
    """What account_create would do for a domain – servers, nameservers,
    addresses and each step as skipped (already done) or planned. Changes
    nothing. Show it to the user before account_create."""
    db = _account_db(domain, database)
    topo = _account_topology(domain, php, db, server)
    steps = await accounts.create(_account_call, topo, php=php, database=db, sftp_key=sftp_key,
                                  db_tunnel=db_tunnel, execute=False)
    return {"servers": topo.describe(), "database": db, "steps": accounts.as_dicts(steps)}


@write_tool(WRITE)
async def account_create(
    domain: str, php: str = "8.4", database: str | None = None, sftp_key: str | None = None,
    db_tunnel: bool = False, server: str | None = None, staging: bool = False,
) -> dict:
    """Create or complete a hosting account in one go: firewall (dns/http/https),
    DNS zone (instance nameservers, @/www → web server), wait for secondaries,
    check delegation, Let's Encrypt certificate for domain + *.domain (only if
    delegated), site with HTTPS (HTTP until the certificate exists), optional
    database (name, or "auto" = derived from the domain), SFTP key (public key
    line) and database tunnel. Resumable: finished steps are skipped, nothing
    is deleted on failure – run it again after fixing the cause or after the
    domain is delegated. Run account_plan first and get the user's OK."""
    db = _account_db(domain, database)
    topo = _account_topology(domain, php, db, server)
    steps = await accounts.create(_account_call, topo, php=php, database=db, sftp_key=sftp_key,
                                  db_tunnel=db_tunnel, staging=staging, execute=True)
    return {"servers": topo.describe(), "database": db, "steps": accounts.as_dicts(steps)}


@mcp.tool(annotations=READ_ONLY)
async def account_status(domain: str, server: str | None = None) -> dict:
    """State of an account: zone, delegation, secondaries, certificate (expiry),
    site, databases, SFTP keys."""
    topo = _account_topology(domain, "none", None, server)
    return await accounts.status(_account_call, topo)


@write_tool(DESTRUCTIVE)
async def account_delete(domain: str, keep_zone: bool = False, server: str | None = None) -> dict:
    """Remove an account: site (stops serving; files and user stay on disk),
    its databases (each dumped first), certificate, DNS zone (archived; kept
    with keep_zone=True). Show account_status first and get explicit
    confirmation."""
    topo = _account_topology(domain, "none", None, server)
    steps = await accounts.delete(_account_call, topo, keep_zone=keep_zone)
    return {"servers": topo.describe(), "steps": accounts.as_dicts(steps)}


async def _release() -> release.Release:
    try:
        return await release.fetch()
    except (release.ReleaseError, TimeoutError) as e:
        raise ToolError(f"cannot fetch signed helpers ({release.BRANCH}): {e}") from None


@mcp.tool(annotations=READ_ONLY)
async def helpers_status(role: str | None = None) -> dict:
    """Versions of the haic-* helpers: the latest signed version on the
    helpers-release branch and the version installed on each server."""
    rel = await _release()
    servers = list_servers(role)

    async def one(name: str) -> dict:
        try:
            res = await _helper(name, "haic-update", "status")
        except ToolError as e:
            return {"error": str(e)}
        if not res.ok:
            return {"error": str(_error(res))}
        installed = release.parse_manifest(res.stdout)
        return {**installed, "up_to_date": installed.get("version") == rel.version}

    results = await asyncio.gather(*(one(s["name"]) for s in servers))
    return {"available": rel.manifest, "servers": {s["name"]: r for s, r in zip(servers, results)}}


@write_tool(ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False))
async def helpers_update(server: str) -> str:
    """Install the latest signed haic-* helpers from the helpers-release
    branch on a server. The server verifies the signature itself and refuses
    a version older than the installed one. Repeating it with the same
    version changes nothing."""
    rel = await _release()
    return _text(await _helper(server, "haic-update", "install", input=rel.payload(), timeout=120))


@mcp.tool(annotations=READ_ONLY)
def audit_log(limit: int = 50, server: str | None = None, tool: str | None = None) -> list[dict]:
    """What this controller changed, newest first: time, tool, arguments,
    result (ok / error and an output excerpt), duration. Every write tool is
    recorded automatically – use this as the history of past work instead of
    keeping a changelog in the instance notes. Filter by server or tool name."""
    return audit.read(limit=max(1, min(limit, 500)), server=server, tool=tool)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
