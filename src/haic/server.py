"""MCP server haic – čtecí nástroje pro správu webhostingových serverů (fáze 1).

Všechny operace na serverech běží přes pomocné skripty /usr/local/sbin/haic-*
(viz server/sbin/), které samy validují vstupy. Tento server jen vybírá cíl
z inventáře a předává argumenty.
"""

from __future__ import annotations

import asyncio

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from . import config, inventory, release, remote

BASE_INSTRUCTIONS = """\
Správa webhostingových serverů (nginx, PHP-FPM, bind9, MariaDB, certbot) na Debianu 13.
Servery a jejich role jsou v inventáři – začni nástrojem list_servers.
Služby: nginx, named, mariadb, phpX.Y-fpm (např. php8.4-fpm).
Zápisové nástroje: helpers_update, package_install, firewall_*, dns_setup,
dns_zone_add/delete, dns_record_add/delete; ostatní jsou jen pro čtení.
"""


def _instructions() -> str:
    """Obecné pokyny + název a poznámky instance (notes.md z HAIC_CONFIG)."""
    try:
        settings = config.load()
    except config.ConfigError as e:
        return BASE_INSTRUCTIONS + f"\nPOZOR: konfigurace instance chybí: {e}\n"
    text = BASE_INSTRUCTIONS + f"\nInstance: {settings.instance} (konfigurace {settings.config_dir})\n"
    notes = settings.notes()
    if notes:
        text += f"\n## Poznámky k instanci\n\n{notes}\n"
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
        msg += (" (helper není na serveru nasazený nebo není v sudoers –"
                " nasazení: scripts/deploy-helpers.sh)")
    return ToolError(f"exit code {res.rc}: {msg}")


def _text(res: remote.Result) -> str:
    """Výstup pro nástroje vracející text; chyba skriptu = chyba nástroje."""
    if not res.ok:
        raise _error(res)
    out = res.stdout
    if res.stderr.strip():
        out += f"\n[stderr]\n{res.stderr}"
    return out


@mcp.tool(annotations=READ_ONLY)
def list_servers(role: str | None = None) -> list[dict]:
    """Seznam serverů z inventáře, volitelně jen s danou rolí
    (web, php, db, dns-primary, dns-secondary, acme)."""
    try:
        inv = inventory.load()
        servers = inv.with_role(role) if role else list(inv.servers.values())
    except inventory.InventoryError as e:
        raise ToolError(str(e)) from None
    return [s.summary() for s in servers]


@mcp.tool(annotations=READ_ONLY)
async def server_info(server: str) -> dict:
    """Přehled serveru: OS, zátěž, paměť, disk, verze klíčových balíčků,
    stav služeb a verze nasazených skriptů haic-*."""
    res = await _helper(server, "haic-info")
    if not res.ok:
        raise _error(res)
    return remote.parse_kv(res.stdout)


@mcp.tool(annotations=READ_ONLY)
async def overview(role: str | None = None) -> dict:
    """server_info pro všechny servery (nebo servery s rolí) najednou.
    Nedostupný server vrátí místo údajů klíč 'error'."""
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
    """Stav systemd služby (nginx, named, mariadb, phpX.Y-fpm)."""
    return _text(await _helper(server, "haic-service", "status", service))


@mcp.tool(annotations=READ_ONLY)
async def config_test(server: str, service: str) -> str:
    """Kontrola konfigurace služby bez reloadu (nginx -t, named-checkconf -z,
    php-fpmX.Y -t). Při chybné konfiguraci vrátí chybu s výpisem."""
    return _text(await _helper(server, "haic-service", "check", service))


@mcp.tool(annotations=READ_ONLY)
async def read_file(server: str, path: str) -> str:
    """Obsah konfiguračního souboru. Povolené adresáře: /etc/nginx, /etc/php,
    /etc/bind, /etc/mysql, /etc/letsencrypt/renewal, /var/lib/bind,
    /var/cache/bind. Soubory s klíči se nevydávají, hesla a TSIG secrety
    jsou nahrazené <redacted>."""
    return _text(await _helper(server, "haic-read", "cat", path))


@mcp.tool(annotations=READ_ONLY)
async def list_dir(server: str, path: str) -> str:
    """Výpis adresáře v povolených cestách (viz read_file). Sloupce: typ,
    práva, vlastník:skupina, velikost, čas změny, jméno."""
    return _text(await _helper(server, "haic-read", "ls", path))


@mcp.tool(annotations=READ_ONLY)
async def tail_log(server: str, source: str, lines: int = 100) -> str:
    """Posledních N řádků logu (max 2000). Zdroje:
    journal:<služba> (nginx, named, mariadb, certbot, phpX.Y-fpm),
    nginx:<soubor.log> (např. nginx:error.log), php-fpm:<X.Y>, letsencrypt."""
    return _text(await _helper(server, "haic-logs", source, str(lines)))


@mcp.tool(annotations=READ_ONLY)
async def package_status(server: str) -> str:
    """Nainstalované balíčky spravovaných služeb (jméno verze)."""
    return _text(await _helper(server, "haic-pkg", "status"))


@mcp.tool(annotations=READ_ONLY)
async def package_updates(server: str) -> str:
    """Dostupné aktualizace balíčků (apt-get -s upgrade, nic neinstaluje)."""
    return _text(await _helper(server, "haic-pkg", "updates", timeout=180))


@mcp.tool(annotations=READ_ONLY)
async def listening_ports(server: str) -> str:
    """Naslouchající TCP/UDP sockety a procesy (ss -tulpn). Sloupce: protokol,
    stav, recv-q, send-q, lokální adresa:port, vzdálená adresa, proces."""
    return _text(await _helper(server, "haic-net", "listen"))


@mcp.tool(annotations=READ_ONLY)
async def firewall_rules(server: str) -> str:
    """Pravidla firewallu: ufw status verbose, stav nftables.service,
    nft list ruleset (včetně pravidel Dockeru) a případná legacy iptables
    pravidla. Uložená konfigurace: read_file /etc/nftables.conf, /etc/ufw/."""
    return _text(await _helper(server, "haic-net", "firewall"))


WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)
DESTRUCTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False)


@mcp.tool(annotations=WRITE)
async def firewall_allow(server: str, service: str, source: str | None = None) -> str:
    """Povolí ve ufw příchozí provoz pro službu: http (80/tcp), https (443/tcp),
    dns (53/tcp+udp). Volitelně jen ze zdrojové adresy/prefixu (např. IP
    secondary DNS). SSH a výchozí politiku tento nástroj nemění."""
    args = ["allow", service] + (["from", source] if source else [])
    return _text(await _helper(server, "haic-firewall", *args))


@mcp.tool(annotations=DESTRUCTIVE)
async def firewall_remove(server: str, service: str, source: str | None = None) -> str:
    """Odebere pravidlo ufw přidané přes firewall_allow (stejná služba a zdroj).
    Služba pak přestane být zvenku dostupná."""
    args = ["remove", service] + (["from", source] if source else [])
    return _text(await _helper(server, "haic-firewall", *args))


@mcp.tool(annotations=WRITE)
async def package_install(server: str, packages: list[str]) -> str:
    """Nainstaluje balíčky z povoleného seznamu (nginx, php8.4-*, bind9*,
    mariadb-*, certbot, python3-certbot-dns-rfc2136, …) přes apt. Debian
    nainstalované služby rovnou spustí – před otevřením portů (firewall_allow)
    jsou zvenku nedostupné."""
    if not packages:
        raise ToolError("no packages given")
    return _text(await _helper(server, "haic-pkg", "install", *packages, timeout=900))


@mcp.tool(annotations=WRITE)
async def dns_setup(server: str) -> str:
    """Jednorázové (idempotentní) nastavení bind9 jako autoritativního serveru
    na serveru s rolí dns-primary: vypne rekurzi, vygeneruje TSIG klíče
    (haic-ddns, haic-acme, haic-xfr – nikdy se nevypisují), založí catalog
    zone. Původní named.conf.options zálohuje do /var/backups/haic/dns."""
    return _text(await _helper(server, "haic-dns", "setup"))


@mcp.tool(annotations=READ_ONLY)
async def dns_zone_list(server: str) -> str:
    """Zóny spravované haic na serveru (jméno a aktuální sériové číslo)."""
    return _text(await _helper(server, "haic-dns", "zone-list"))


@mcp.tool(annotations=READ_ONLY)
async def dns_zone_show(server: str, zone: str) -> str:
    """Aktuální obsah zóny včetně dynamických změn (named-compilezone)."""
    return _text(await _helper(server, "haic-dns", "zone-show", zone))


@mcp.tool(annotations=WRITE)
async def dns_zone_add(
    server: str, zone: str, primary_ns: str, contact: str, ns_addresses: list[str] | None = None
) -> str:
    """Založí primární zónu: SOA + NS, kontrola named-checkzone/named-checkconf,
    načtení a zápis do catalog zone (při chybě vrátí stav). contact = e-mail
    do SOA. ns_addresses: IPv4/IPv6 primárního NS, jen pokud leží uvnitř
    zakládané zóny (glue). Další záznamy přidej přes dns_record_add."""
    args = ["zone-add", zone, primary_ns, contact, *(ns_addresses or [])]
    return _text(await _helper(server, "haic-dns", *args))


@mcp.tool(annotations=DESTRUCTIVE)
async def dns_zone_delete(server: str, zone: str) -> str:
    """Vyřadí zónu ze serveru a z catalog zone – přestane být obsluhována.
    Data se nemažou, archivují se do /var/backups/haic/dns."""
    return _text(await _helper(server, "haic-dns", "zone-del", zone))


@mcp.tool(annotations=WRITE)
async def dns_record_add(
    server: str, zone: str, name: str, type: str, values: list[str], ttl: int = 3600
) -> str:
    """Přidá záznam (nsupdate, sériové číslo zvedne bind). name: "@" nebo
    relativní jméno (www, _dmarc, *.dev) nebo FQDN s tečkou uvnitř zóny.
    values podle typu: A ["ip"], AAAA ["ip6"], CNAME/NS ["host"],
    MX ["10", "host"], TXT ["text"], SRV ["prio", "weight", "port", "host"],
    CAA ["0", "issue", "letsencrypt.org"]. TTL 60–604800."""
    args = ["record-add", zone, name, type, str(ttl), *values]
    return _text(await _helper(server, "haic-dns", *args))


@mcp.tool(annotations=DESTRUCTIVE)
async def dns_record_delete(
    server: str, zone: str, name: str, type: str, values: list[str] | None = None
) -> str:
    """Smaže záznam. Bez values smaže všechny záznamy daného jména a typu,
    s values jen ten konkrétní (formát values jako u dns_record_add)."""
    args = ["record-del", zone, name, type, *(values or [])]
    return _text(await _helper(server, "haic-dns", *args))


async def _release() -> release.Release:
    try:
        return await release.fetch()
    except (release.ReleaseError, TimeoutError) as e:
        raise ToolError(f"cannot fetch signed helpers ({release.BRANCH}): {e}") from None


@mcp.tool(annotations=READ_ONLY)
async def helpers_status(role: str | None = None) -> dict:
    """Verze pomocných skriptů haic-*: poslední podepsaná verze z větve
    helpers-release a verze nainstalovaná na jednotlivých serverech."""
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


@mcp.tool(annotations=ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False))
async def helpers_update(server: str) -> str:
    """Nainstaluje na server poslední podepsanou verzi skriptů haic-* z větve
    helpers-release. Server sám ověří podpis a odmítne starší verzi než
    nainstalovanou. Opakované volání se stejnou verzí nic nezmění."""
    rel = await _release()
    return _text(await _helper(server, "haic-update", "install", input=rel.payload(), timeout=120))


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
