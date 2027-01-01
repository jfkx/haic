# Backup host (rest-server, append-only)

haic servers push encrypted restic backups to a **rest-server in
append-only mode**: a server can add snapshots but never delete or change
them, so a compromised server cannot destroy older backups. The backup host
does the retention (forget/prune) itself. haic does not manage the backup
host; this guide sets it up once.

## With haic (role `backup`) – recommended

If the backup host is a haic server, haic sets everything up. Everything is
native: Debian's `restic-rest-server` with its hardened systemd unit, and
haic's nginx in front.

1. `backup_server_setup <host> /mnt/…/restic-backup` (optional `quota_gb`,
   `keep` = `7/4/6`). This sets up rest-server with `--append-only
   --private-repos` on `127.0.0.1:8000`.
2. `proxy_set <host> backup.example.net 127.0.0.1:8000 cert=… allow=[<IPs of
   the haic servers>] max_body_mb=256 timeout=600`.
3. On each client: `backup_setup <client> https://backup.example.net/`, then
   `backup_link <client> <host>`, then `backup_run <client>`.

`backup_link` hands the client's credentials over **sealed** for the backup
host's transport key (`haic-secret`), so nobody copies passwords by hand.
The backup host prunes (daily 12:00) and checks (Sundays) every client
itself, as the rest-server user. `backup_server_status` shows each client's
size, last snapshot and last prune/check, and haic-health alerts on stale
snapshots, a failed check or a full disk. Keep each client's
`RESTIC_PASSWORD` in a password manager anyway, for disaster recovery.

The rest of this guide covers a backup host that haic does not manage (e.g.
a container).

## 1. rest-server

Example with Docker. Pin a current version of the image.

```yaml
# compose.yaml
services:
  rest-server:
    image: restic/rest-server:0.13.0
    container_name: rest-server
    restart: unless-stopped
    environment:
      # private repos: user "web1" may only use /web1/...; quota for all repos
      OPTIONS: "--append-only --private-repos --max-size 1099511627776"
    volumes:
      - /backup/restic:/data
    ports:
      - "127.0.0.1:8000:8000"    # only the local reverse proxy reaches it
```

Put a reverse proxy in front with TLS (e.g. `https://backup.example.net/`
→ `http://127.0.0.1:8000`):
- **Allowlist:** only the IP addresses of the haic servers.
- **Uploads:** `client_max_body_size 256m;` (restic uploads packs of at
  most 128 MiB, 16 MiB by default; no need for unlimited) and
  `proxy_request_buffering off;`. With haic's nginx: `proxy_set … max_body_mb=256`.
- **Timeouts:** generous (`proxy_read_timeout 600s;`).

## 2. A user per haic server

On the haic server:
1. Run `backup_setup` (controller) or `haic-backup setup https://backup.example.net/`.
2. As root, read the generated values in `/etc/haic/backup.conf`, but don't
   paste them into a chat:
   - `REST_USER`, `REST_PASSWORD`: the login to the rest-server;
   - `RESTIC_PASSWORD`: the encryption key of the repository. **Store it in
     a password manager.** Without it the backups cannot be read, not even
     by you.

On the backup host:
```sh
docker exec -it rest-server create_user <REST_USER> <REST_PASSWORD>
```

Then run `backup_run` (controller) or `haic-backup run` on the haic server.
The first run creates the repository `/backup/restic/<user>/haic`.

## 3. Retention and checks (on the backup host)

Retention needs delete rights, which the haic server does not have. It runs
here, directly on the repository directory, with the official restic image.
The container runs the `restic` command itself. Use the same restic version
as the haic servers (Debian 13: 0.18.0).

**Run restic as the owner of the repository files, never as root.** restic
working directly on a repository directory writes its files read-only for
their owner (mode 0400). The official restic image runs as root, so a
prune or check would leave files `root:root 0400` (a new index after every
prune, lock files during a check) that rest-server cannot read. The next
backup then fails with `500 Internal Server Error` on that file, again
after every prune. Find the owner rest-server uses, and pass it to every
`docker run` below as `--user`:

```sh
stat -c '%u:%g' /backup/restic/web1      # e.g. 1000:1000 – the REST_UID:REST_GID below
```

```sh
# RESTIC_PASSWORD of the haic server (from its /etc/haic/backup.conf),
# readable by that user only:
install -d -m 700 -o REST_UID -g REST_GID /etc/restic
install -m 400 -o REST_UID -g REST_GID /dev/null /etc/restic/web1.pass && $EDITOR /etc/restic/web1.pass

# try it by hand
docker run --rm --user REST_UID:REST_GID -v /backup/restic:/data -v /etc/restic/web1.pass:/pass:ro \
  -e RESTIC_REPOSITORY=/data/web1/haic -e RESTIC_PASSWORD_FILE=/pass \
  restic/restic:0.18.0 --no-cache snapshots
```

Daily retention and a weekly check as systemd units on the backup host. The
repository is locked while they run, so keep them away from the backup time
of the haic servers (03:45 by default):

```ini
# /etc/systemd/system/restic-web1-prune.service
[Unit]
Description=restic retention of the web1 repository
[Service]
Type=oneshot
ExecStart=/usr/bin/docker run --rm --user REST_UID:REST_GID -v /backup/restic:/data -v /etc/restic/web1.pass:/pass:ro \
  -e RESTIC_REPOSITORY=/data/web1/haic -e RESTIC_PASSWORD_FILE=/pass \
  restic/restic:0.18.0 --no-cache forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune
```

```ini
# /etc/systemd/system/restic-web1-prune.timer
[Timer]
OnCalendar=*-*-* 12:00
[Install]
WantedBy=timers.target
```

```ini
# /etc/systemd/system/restic-web1-check.service   (5%% = 5 % of the data, systemd escaping)
[Unit]
Description=restic check of the web1 repository
[Service]
Type=oneshot
ExecStart=/usr/bin/docker run --rm --user REST_UID:REST_GID -v /backup/restic:/data -v /etc/restic/web1.pass:/pass:ro \
  -e RESTIC_REPOSITORY=/data/web1/haic -e RESTIC_PASSWORD_FILE=/pass \
  restic/restic:0.18.0 --no-cache check --read-data-subset=5%%
```

```ini
# /etc/systemd/system/restic-web1-check.timer
[Timer]
OnCalendar=Sun *-*-* 13:00
[Install]
WantedBy=timers.target
```

```sh
systemctl daemon-reload
systemctl enable --now restic-web1-prune.timer restic-web1-check.timer
systemctl start restic-web1-prune.service && journalctl -u restic-web1-prune.service -n 20
find /backup/restic/web1 ! -user REST_UID     # must print nothing
```

**Already hit by root-owned files** (backups fail with a 500 on an
`index/…`, `locks/…` or `snapshots/…` file): add `--user` to the units as
above, then `chown -R REST_UID:REST_GID /backup/restic/web1` once. haic-health
on the haic server reports a failed backup run right away (warn).

For a second haic server, repeat with its user and password file. The
append-only guarantee holds only as long as nobody on the haic servers can
reach this host with delete rights: prune runs here, never there.

## 4. Restore

- **Single files or a database dump:** run `backup_restore <snapshot|latest>
  <path>` on the haic server. It restores into
  `/var/backups/haic/restore/<time>/` (never in place), and the controller
  puts the data back with the right tool (e.g. `db_restore`).
- **Lost server:**
  1. Bootstrap a new server.
  2. Install restic.
  3. Restore what is needed with the credentials from the password manager:
     ```sh
     export RESTIC_REPOSITORY=rest:https://backup.example.net/<user>/haic \
            RESTIC_REST_USERNAME=<user> RESTIC_REST_PASSWORD=... RESTIC_PASSWORD=...
     restic restore latest --target /restore --include /srv/www --include /var/lib/haic \
            --include /var/lib/bind/haic --include /etc/bind --include /etc/letsencrypt \
            --include /var/backups/haic
     ```
  4. Put the files back.
  5. Run the haic setup tools.
  6. Restore the databases from the dumps.

  The DNSSEC keys are in `/var/lib/bind/haic/keys` and
  `/var/backups/haic/dns/keys`. With them, signed zones keep their key and
  the DS at the parent stays valid.
