# CLAUDE.md

Tento soubor poskytuje kontext pro Claude Code při **vývoji** haic. Pokyny
pro provozní instanci (správa serverů) jsou v `controller/CLAUDE.md`.

## O projektu

**haic** – *Hosting AI Controller*. Projekt pro vzdálenou správu webhostingových
serverů pomocí Claude Code, který běží v Docker kontejneru.

Spravované služby na cílových serverech:

- **nginx** – webový server / reverse proxy (virtual hosty, TLS certifikáty)
- **PHP** (PHP-FPM) – běhové prostředí pro webové aplikace (pooly, verze, limity)
- **bind9** – autoritativní DNS (zóny, záznamy, sériová čísla)
- **MariaDB** – databázový server (databáze, uživatelé, oprávnění, zálohy)

## Prostředí

- **Vývojový kontejner** (tady): vývoj haic (a dalších projektů), PR, testy.
  Smí přistupovat jen na **testovací** servery (pro vyzkoušení helperů a
  nástrojů); produkční servery spravuje výhradně provozní kontejner.
- **Provozní kontejner = ovládací instance** (`docker/Dockerfile`, vzor
  nasazení `examples/controller/`): Claude Code + MCP server haic, pracovní
  adresář `controller/`. Každá instance (prostředí / projekt) má vlastní
  konfiguraci a SSH klíč; kód je společný (tento veřejný repozitář) a
  v obrazu jen pro čtení – aktualizace = nový build.
- Git repozitář: `git@github.com:jfkx/haic.git`, hlavní větev `main`.
  **Repozitář je veřejný** – nesmí obsahovat nic specifického pro instanci
  (hostname, IP, uživatele, poznámky k serverům) ani tajné údaje.
- SSH klíč instance (`~/.ssh/id_ed25519`) vygeneruje provozní kontejner při
  prvním startu; na servery se dostane bootstrapem.
- Spojení se navazuje **pouze z kontejneru na servery** – kontejner není ze
  serverů dosažitelný. Nic na serverech nesmí záviset na běžícím kontejneru
  (např. obnova certifikátů musí běžet samostatně na serveru).

## Konfigurace instance

Mimo git, cesta přes proměnné prostředí (Docker `--env-file`) nebo soubor
`.env` v kořeni repozitáře (gitignored, vzor `examples/haic.env`):

| Proměnná | Význam |
|----------|--------|
| `HAIC_INSTANCE` | název instance |
| `HAIC_CONFIG` | adresář s konfigurací instance |
| `HAIC_ENV_FILE` | jiný env soubor místo `<repo>/.env` |
| `HAIC_RELEASE_URL` | odkud stahovat `helpers-release` (výchozí veřejný GitHub) |

`$HAIC_CONFIG` obsahuje `inventory.yaml` (servery a role, vzor
`examples/config/`) a `notes.md` (pokyny k instanci – MCP server je přidává
do svých instrukcí). **Na začátku práce si přečti `$HAIC_CONFIG/notes.md`**
(cestu najdeš v `.env`) – jsou tam věci jako „na tomto serveru běží i
kontejner s Claude Code, nesahej na Docker“.

## Spravované servery

Všechny servery běží na **Debian 13 (trixie)**. Cílové verze balíčků:
nginx 1.26, PHP 8.4 (FPM), bind9 9.20, MariaDB 11.8.

Role (definované v inventáři instance, jeden server může mít víc rolí):

| Role | Služba |
|------|--------|
| `web` | nginx |
| `php` | PHP-FPM |
| `db` | MariaDB |
| `dns-primary` | bind9 primary (dynamic update pro ACME, zdroj replikace) |
| `dns-secondary` | bind9 secondary – samostatný server, zóny přes AXFR/IXFR s TSIG |
| `acme` | certbot (Let's Encrypt, DNS-01 přes RFC2136) |

Kód nesmí předpokládat, že všechny služby běží na jednom stroji – vždy
pracuj přes role z inventáře, ne přes pevně daný hostname.

## Architektura

```
[Docker: Claude Code] --stdio--> [MCP server haic (Python)]
                                        | SSH (OpenSSH, ControlMaster)
                          +-------------+-------------+
                 [web,php,db,dns-primary,acme]  [dns-secondary]
          uživatel haic, sudo jen na /usr/local/sbin/haic-*
```

- **MCP server** (Python, oficiální MCP SDK 2.x – `MCPServer`, systémové `ssh`) poskytuje
  typované nástroje (vhost, PHP pool, DNS záznam, DB, certifikát, stav, logy).
  Každá zápisová operace dělá: záloha → změna → kontrola → reload, a při
  selhání kontroly vrací původní stav.
- **Inventář** serverů a jejich rolí v konfiguraci instance (mimo git).
- **Na serverech:** dedikovaný uživatel `haic`, přihlášení klíčem, root přes
  SSH zakázán; `sudoers` povoluje jen pomocné skripty `/usr/local/sbin/haic-*`.
- **Šablony konfigurací** (nginx vhost, FPM pool, zóna) v Jinja2 v repozitáři.
- Tajné údaje (SSH klíče, TSIG klíče, hesla k DB) nikdy v repozitáři.

### DNS
- bind9 na serveru s rolí `dns-primary` je primary, samostatný server s rolí
  `dns-secondary` je secondary.
- Primary může být veřejně dostupný (v NS záznamech) nebo hidden primary –
  návrh musí počítat s obojím (NS záznamy a firewall nastavovat z
  inventáře, ne natvrdo).
- Přenos zón (AXFR/IXFR) a NOTIFY jsou podepsané TSIG klíčem.
- Doporučené: **catalog zones** (bind 9.20) – nová zóna přidaná na primary
  se na secondary objeví automaticky, bez zásahu na secondary.

### TLS certifikáty
- Let's Encrypt, včetně **wildcard** certifikátů → vyžaduje DNS-01 challenge.
- Na serveru s rolí `acme` `certbot` + plugin `python3-certbot-dns-rfc2136`;
  TXT záznamy `_acme-challenge` zapisuje přes dynamic update (TSIG) do bind9.
- TSIG klíč pro ACME má v `update-policy` povolené jen TXT záznamy
  `_acme-challenge.*` – nesmí měnit nic jiného.
- Obnova běží systemd timerem certbotu přímo na serveru, deploy hook dělá
  `systemctl reload nginx`.

## Stav projektu

1. **Fáze 1 (hotovo v kódu):** inventář, SSH přístup, čtecí nástroje.
2. Zápisové operace se zálohou, kontrolou a rollbackem.
3. Složené operace (založení hostingového účtu: vhost + FPM pool + DB + DNS +
   certifikát), audit log.

## Struktura repozitáře

```
examples/                   vzory: env, konfigurace instance, nasazení kontejneru
docker/                     obraz provozního kontejneru (Dockerfile, entrypoint)
controller/                 CLAUDE.md a .mcp.json provozní instance (entrypoint je
                            kopíruje do ~/controller – pracovní adresář ve volume)
docker/managed-settings.json  zákazy pro Claude Code v provozním kontejneru (ssh, ~/.ssh)
docker/claude-wrapper.sh    `claude` spuštěný z ~ se přepne do ~/controller
src/haic/config.py          konfigurace instance (HAIC_CONFIG, .env)
src/haic/inventory.py       načtení a validace inventáře
src/haic/remote.py          spouštění helperů přes ssh (+ parse klíč=hodnota)
src/haic/release.py         podepsaný balík helperů (helpers-release, cache v ~/.cache/haic)
src/haic/server.py          MCP server – nástroje (entry point `haic-mcp`)
server/sbin/haic-*          pomocné skripty pro server, běží jako root přes sudo
server/sbin/haic-update     instalace podepsaného balíku helperů (bez rootu)
server/bootstrap.sh         jednorázová příprava serveru (root)
server/allowed_signers      veřejný klíč pro ověření podpisu balíků
scripts/build-bundle.sh     sestavení balíku helperů (používá CI)
scripts/bootstrap-*.sh      bootstrap existujícího serveru přes SSH
scripts/cloud-init.sh       user-data pro bootstrap nového serveru
.github/workflows/          testy, build obrazu, podepisování balíku helperů
tests/                      pytest
.mcp.json                   registrace MCP serveru pro Claude Code
```

## Git a pull requesty

- **Nikdy nepushuj do `main`.** Každá změna jde do vlastní větve
  (`feature/…`, `fix/…`) a přes PR. PR schvaluje a merguje jen uživatel;
  Claude PR nikdy nemerguje.
- `git push -u origin <větev>`, PR vytvoř přes REST API:
  `gh api repos/jfkx/haic/pulls -X POST -f title=… -f head=<větev> -f base=main -F body=@soubor`.
  `gh pr …` a jiné příkazy používající GraphQL nefungují – jen `gh api` (REST).
- Token pro `gh` má jen *Pull requests: write*, *Contents/Actions: read* –
  mergovat nejde (a nemá se). Výsledky CI:
  `gh api repos/jfkx/haic/commits/<sha>/check-runs`.
- Commity a PR v angličtině, krátký předmět, tělo vysvětluje proč.

## Aktualizace helperů (podepsané balíky)

```
PR se změnou server/sbin → uživatel mergne do main
  → CI (sign-helpers.yml, Environment helpers-release) sestaví a podepíše balík
  → větev helpers-release (bundle.tar, bundle.tar.sig, MANIFEST)
  → MCP nástroj helpers_update → `sudo haic-update install` na serveru
     ověří podpis (allowed_signers), odmítne starší verzi, nainstaluje atomicky
```

- Soukromý podpisový klíč je jen v GitHub secretu `HAIC_SIGNING_KEY`
  (Environment `helpers-release`, povolená jen větev `main`). **Nikdy ho
  nevytvářej ani neukládej v kontejneru** – kdo má klíč, má root na serverech.
- `allowed_signers` na serveru mění jen bootstrap, nikdy `haic-update`.
- Verze balíku = poslední commit měnící `server/sbin`.
- `helpers_status` ukáže dostupnou a nainstalované verze.

## Nový server

1. Přidat ho do `$HAIC_CONFIG/inventory.yaml` (konfigurace instance, ne git).
2. Bootstrap (root, spouští uživatel):
   - nový server: `scripts/cloud-init.sh > user-data.yaml` → user-data při
     zakládání VPS,
   - existující server: `scripts/bootstrap-server.sh <ssh-cíl> [sudo|root|docker:<image>] [klíče]`
     – `klíče` = soubor s veřejnými klíči ovládacích instancí (nahradí
     `authorized_keys` uživatele haic; u testovacího serveru i klíč
     vývojového kontejneru); údaje pro bootstrap bývají v inventáři v
     klíči `bootstrap`.
3. Ověřit `server_info` / `helpers_status`.

## Konvence

- **Veškerý přístup na server jde přes helpery `haic-*`.** MCP server nikdy
  nespouští libovolné příkazy; nová schopnost = nový/rozšířený helper.
- Helpery jsou bash (`set -euo pipefail`, `LC_ALL=C`, pevná `PATH`), validují
  **všechny** vstupy proti allowlistu dřív, než sáhnou na systém. Chybný
  vstup = exit 2, provozní chyba = exit 1. Strojově čitelný výstup jako
  `klíč=hodnota` (tečka = vnoření).
- Helpery nikdy nevydávají tajné údaje (klíče, hesla, TSIG secrety).
- Změna helperů se na server dostane jen podepsaným balíkem (viz výše).
  Nasazená verze je vidět v `server_info` → `helpers_version`.
- Python 3.13, závislosti přes `uv` (`uv sync`, `uv add`), lock v `uv.lock`.
- Kód, komentáře a dokumentace česky; identifikátory anglicky.

## Testování

- `uv run pytest` – inventář, quotování ssh argumentů, validace vstupů helperů
  (helpery se lokálně spouštějí s neplatnými vstupy, musí skončit exit 2),
  podpisový řetězec `haic-update` (dočasný klíč, `HAIC_TEST_ROOT`).
- CI spouští testy na každém PR (`.github/workflows/tests.yml`) a při změně
  kódu nebo `docker/` ověří build obrazu (`docker.yml`). Lokálně Docker
  v kontejneru není.
- Změny v `controller/` (pokyny a nastavení provozní instance) jdou také
  přes PR; do instance se dostanou novým buildem obrazu.
- Každé rozšíření helperu = nové testy odmítnutých vstupů v
  `tests/test_helpers.py`.

## Zásady pro práci se servery

- Před změnou konfigurace si vždy přečti aktuální stav a udělej zálohu
  původního souboru.
- Konfiguraci ověř před reloadem služby:
  - nginx: `nginx -t`
  - PHP-FPM: `php-fpm<verze> -t`
  - bind9: `named-checkconf`, `named-checkzone <zóna> <soubor>`
    (a nezapomeň zvýšit sériové číslo zóny)
  - MariaDB: změny oprávnění a schémat nejdřív zkontroluj, destruktivní
    operace (`DROP`, `DELETE`, `TRUNCATE`) jen po výslovném potvrzení.
- Preferuj `reload` před `restart`, aby nedošlo k výpadku.
- Firewall (ufw) měň jen přes `haic-firewall` (`firewall_allow` /
  `firewall_remove`) – jen pro služby http, https, dns. SSH, výchozí
  politiku a zapnutí/vypnutí ufw nikdy neměň. Port otevři až po
  nakonfigurování služby.
- Nevratné nebo rizikové akce (mazání dat, restart produkčních služeb,
  změny firewallu, DNS změny s dopadem na provoz) proveď až po potvrzení
  uživatelem.
- Do repozitáře nikdy neukládej hesla, privátní klíče ani jiné tajné údaje,
  ani nic specifického pro instanci (repozitář je veřejný).
