# Backup host (rest-server, append-only)

haic servers push encrypted restic backups to a **rest-server in
append-only mode**: a server can add snapshots but never delete or change
them, so a compromised server cannot destroy older backups. The backup host
does the retention (forget/prune) itself. haic does not manage the backup
host; this guide sets it up once.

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
      # private repos: user "owl" may only use /owl/...; quota for all repos
      OPTIONS: "--append-only --private-repos --max-size 1099511627776"
    volumes:
      - /backup/restic:/data
    ports:
      - "127.0.0.1:8000:8000"    # only the local reverse proxy reaches it
```

Put a reverse proxy in front with TLS (e.g. `https://backup.example.net/`
→ `http://127.0.0.1:8000`):
- **Allowlist:** only the IP addresses of the haic servers.
- **Uploads:** `client_max_body_size 0;` (restic uploads packs of up to
  128 MiB) and `proxy_request_buffering off;`.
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
here, directly on the repository directory:

```sh
# /root/restic-<user>.pass contains RESTIC_PASSWORD (chmod 600)
export RESTIC_REPOSITORY=/backup/restic/<user>/haic RESTIC_PASSWORD_FILE=/root/restic-<user>.pass
restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune
restic check --read-data-subset=5%
```

Run it daily from a timer, outside the backup time of the haic servers
(they back up at 03:45 by default), e.g. at 12:00. Run `check` weekly.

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
