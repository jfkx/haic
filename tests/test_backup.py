"""haic-backup: input validation and dry run (HAIC_BACKUP_DRY_RUN=1)."""

import os
import subprocess
from pathlib import Path

import pytest

B = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-backup"


def run(*args, dry=True):
    env = {**os.environ, "HAIC_BACKUP_DRY_RUN": "1" if dry else "0"}
    return subprocess.run([str(B), *args], capture_output=True, text=True, env=env)


def test_setup_dry_run():
    res = run("setup", "https://backup.example.net/", "web1", "03:45")
    assert res.returncode == 0, res.stderr
    out = res.stdout
    assert "repository=rest:https://backup.example.net/web1/haic" in out
    assert "OnCalendar=*-*-* 03:45:00" in out and "ExecStart=/usr/local/sbin/haic-backup run" in out
    paths = out.split("--- backup\n", 1)[1].splitlines()
    for p in ("/srv/www", "/var/backups/haic", "/var/lib/bind/haic", "/etc/letsencrypt", "/var/lib/haic"):
        assert p in paths
    assert "--exclude=/srv/www/*/tmp" in paths and "--exclude=/etc/haic/backup.conf" in paths
    assert "/var/lib/mysql" not in paths


def test_default_user_and_prefix():
    out = run("setup", "https://backup.example.net:8443/restic", "-").stdout
    assert out.startswith("repository=rest:https://backup.example.net:8443/restic/")
    assert out.splitlines()[0].endswith("/haic")


@pytest.mark.parametrize(
    "args",
    [
        ("setup",),
        ("setup", "http://backup.example.net/"),
        ("setup", "https://user:pw@backup.example.net/"),
        ("setup", "https://backup.example.net/a b"),
        ("setup", "https://backup.example.net/;id"),
        ("setup", "https://backup.example.net/", "Owl"),
        ("setup", "https://backup.example.net/", "../x"),
        ("setup", "https://backup.example.net/", "web1", "25:00"),
        ("setup", "https://backup.example.net/", "web1", "03:45", "x"),
        ("run", "x"),
        ("status", "x"),
        ("snapshots", "x"),
        ("restore", "latest"),
        ("restore", "latest", "/etc/shadow"),
        ("restore", "latest", "/srv/www/../etc/shadow"),
        ("restore", "latest", "srv/www"),
        ("restore", "abc", "/srv/www"),
        ("restore", "latest;id", "/srv/www"),
        ("restore", "latest", "/srv/wwwx"),
        ("disable", "x"),
        ("export",),
        ("export", "age1short"),
        ("export", "AGE1" + "q" * 58),
        ("export", "age1" + "b" * 58),                     # b is not in the bech32 alphabet
        ("export", "age1" + "q" * 58, "x"),
        ("exec", "id"),
        (),
    ],
)
def test_rejects(args):
    res = run(*args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


# ---------------------------------------------------------------- backup host

BS = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-backuphost"
SECRET = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-secret"


def bs(*args):
    return subprocess.run([str(BS), *args], capture_output=True, text=True,
                          env={**os.environ, "HAIC_BACKUPHOST_DRY_RUN": "1"})


def test_backup_server_dropin():
    res = bs("setup", "/mnt/media/volumes/restic-backup/", "--quota", "1000", "--listen", "127.0.0.1:8001")
    assert res.returncode == 0, res.stderr
    start = [l for l in res.stdout.splitlines() if l.startswith("ExecStart=/")][0]
    assert "--path /mnt/media/volumes/restic-backup " in start and "--listen 127.0.0.1:8001" in start
    assert "--append-only --private-repos" in start and f"--max-size {1000 * 1024 ** 3}" in start
    assert "ReadWritePaths=/mnt/media/volumes/restic-backup" in res.stdout and "keep=7/4/6" in res.stdout


@pytest.mark.parametrize(
    "args",
    [
        ("setup",),
        ("setup", "/etc/x"),
        ("setup", "/"),
        ("setup", "/mnt"),
        ("setup", "/mnt/a/../../etc"),
        ("setup", "/mnt/a b"),
        ("setup", "/mnt/x", "--listen", "0.0.0.0:8000"),
        ("setup", "/mnt/x", "--listen", "8.8.8.8:8000"),
        ("setup", "/mnt/x", "--listen", "127.0.0.1:99999"),
        ("setup", "/mnt/x", "--quota", "0"),
        ("setup", "/mnt/x", "--quota", "1T"),
        ("setup", "/mnt/x", "--keep", "7"),
        ("setup", "/mnt/x", "--keep", "7/4/6;id"),
        ("setup", "/mnt/x", "--append-only=false"),
        ("client-add", "x"),
        ("client-list", "x"),
        ("client-del",),
        ("client-del", "../x"),
        ("prune", "../x"),
        ("check",),
        ("status", "x"),
        ("exec", "id"),
        (),
    ],
)
def test_backup_server_rejects(args):
    res = bs(*args)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


@pytest.mark.parametrize("args", [(), ("pubkey", "x"), ("decrypt",), ("export",)])
def test_secret_rejects(args):
    res = subprocess.run([str(SECRET), *args], capture_output=True, text=True)
    assert res.returncode == 2, (args, res.stdout, res.stderr)


def test_backup_link_hands_over_only_ciphertext(monkeypatch, tmp_path):
    import asyncio
    from haic import audit, remote, server

    monkeypatch.setenv("HAIC_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    audit._logger = None
    calls = []
    sealed = "-----BEGIN AGE ENCRYPTED FILE-----\nSEALED\n-----END AGE ENCRYPTED FILE-----\n"

    async def fake(srv, helper, *args, timeout=60, input=None):
        calls.append((srv, helper, args, input))
        if helper == "haic-secret":
            return remote.Result(0, "age1" + "q" * 58 + "\n", "")
        if helper == "haic-backup":
            return remote.Result(0, sealed, "")
        return remote.Result(0, "client web1: login added", "")

    monkeypatch.setattr(server, "_helper", fake)
    out = asyncio.run(server.backup_link(client="web1", backup_server="srv2"))
    assert out == "client web1: login added"
    assert calls[0][:3] == ("srv2", "haic-secret", ("pubkey",))
    assert calls[1][:3] == ("web1", "haic-backup", ("export", "age1" + "q" * 58))
    assert calls[2][:3] == ("srv2", "haic-backuphost", ("client-add",)) and calls[2][3] == sealed.encode()
    assert "SEALED" not in (tmp_path / "audit.jsonl").read_text()       # never logged
    audit._logger = None


def test_cert_link_hands_over_only_ciphertext(monkeypatch, tmp_path):
    import asyncio
    from haic import audit, remote, server

    monkeypatch.setenv("HAIC_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    audit._logger = None
    calls = []
    sealed = "-----BEGIN AGE ENCRYPTED FILE-----\nACMEKEY\n-----END AGE ENCRYPTED FILE-----\n"

    async def fake(srv, helper, *args, timeout=60, input=None):
        calls.append((srv, helper, args, input))
        if helper == "haic-secret":
            return remote.Result(0, "age1" + "q" * 58 + "\n", "")
        if helper == "haic-dns":
            return remote.Result(0, sealed, "")
        return remote.Result(0, "haic-acme key of the dns-primary stored", "")

    monkeypatch.setattr(server, "_helper", fake)
    out = asyncio.run(server.cert_link(acme_server="srv2", dns_primary="dns1"))
    assert out == "haic-acme key of the dns-primary stored"
    assert calls[1][:3] == ("dns1", "haic-dns", ("acme-key-export", "age1" + "q" * 58))
    assert calls[2][:3] == ("srv2", "haic-cert", ("key-import",)) and calls[2][3] == sealed.encode()
    assert "ACMEKEY" not in (tmp_path / "audit.jsonl").read_text()
    audit._logger = None


def test_dns_secondary_setup_hands_over_only_ciphertext(monkeypatch, tmp_path):
    import asyncio
    from haic import audit, remote, server

    monkeypatch.setenv("HAIC_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    audit._logger = None
    inv = tmp_path / "inventory.yaml"
    inv.write_text("servers:\n  dns1: {host: dns1.example.net, address: 192.0.2.53, roles: [dns-primary]}\n"
                   "  srv2: {host: srv2.example.net, roles: [dns-secondary]}\n")
    monkeypatch.setenv("HAIC_CONFIG", str(tmp_path))
    monkeypatch.setenv("HAIC_ENV_FILE", "/dev/null")
    calls = []
    sealed = "-----BEGIN AGE ENCRYPTED FILE-----\nXFRKEY\n-----END AGE ENCRYPTED FILE-----\n"

    async def fake(srv, helper, *args, timeout=60, input=None):
        calls.append((srv, helper, args, input))
        if helper == "haic-secret":
            return remote.Result(0, "age1" + "q" * 58 + "\n", "")
        if args[:1] == ("xfr-key-export",):
            return remote.Result(0, sealed, "")
        return remote.Result(0, "ok", "")

    monkeypatch.setattr(server, "_helper", fake)
    out = asyncio.run(server.dns_secondary_setup(server="srv2", primary="dns1",
                                                 internal_networks=["10.0.0.0/8"], extra_port=1053))
    assert out == "ok"
    assert calls[1][:3] == ("dns1", "haic-dns", ("xfr-key-export", "age1" + "q" * 58))
    assert calls[2][:3] == ("srv2", "haic-dns", ("xfr-key-import",)) and calls[2][3] == sealed.encode()
    assert calls[3][2] == ("secondary-setup", "192.0.2.53", "--internal", "10.0.0.0/8", "--port", "1053")
    assert "XFRKEY" not in (tmp_path / "audit.jsonl").read_text()
    audit._logger = None


def run_issues(text):
    fn = subprocess.run(["sed", "-n", "/^run_issues() {/,/^}/p", str(B)], capture_output=True, text=True).stdout
    assert fn
    res = subprocess.run(["bash", "-c", f"set -euo pipefail; {fn}\nrun_issues"], input=text,
                         capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    return res.stdout.splitlines()


def test_run_issues():
    out = "\n".join([
        '{"message_type":"status","percent_done":0.5}',
        '{"message_type":"error","error":{"message":"open /srv/www/x/web/a.php: permission\\ndenied"},'
        '"during":"archival","item":"/srv/www/x/web/a.php"}',
        "Load(<index/73462d94db>, 0, 0) returned error, retrying after 1.2s: unexpected HTTP response (500)",
        '{"message_type":"summary","snapshot_id":"e7c20704aa"}',
        "",
        "not json {",
        '{"message_type":"error","error":"plain string error","item":"/var/lib/haic/y"}',
    ])
    assert run_issues(out) == [
        "unreadable: /srv/www/x/web/a.php – open /srv/www/x/web/a.php: permission denied",
        "Load(<index/73462d94db>, 0, 0) returned error, retrying after 1.2s: unexpected HTTP response (500)",
        "not json {",
        "unreadable: /var/lib/haic/y – plain string error",
    ]


def test_run_issues_clean_run():
    assert run_issues('{"message_type":"status"}\n{"message_type":"summary"}\n') == []


TREE_ERR = ('{"message_type":"error","error":{"message":"/etc/apt: tree 3f2a could not be loaded; the repository '
            'could be damaged: ReadFull(<data/31b08fb6e8>): circuit breaker open for file <data/31b08fb6e8>"},'
            '"during":"archival","item":"/etc/apt"}')


def test_repository_errors_are_not_local_files():
    out = "\n".join([
        TREE_ERR,
        '{"message_type":"error","error":{"message":"open /srv/www/repository/x: permission denied"},'
        '"item":"/srv/www/repository/x"}',
    ])
    lines = run_issues(out)
    assert lines[0].startswith("repository: /etc/apt – ") and "ReadFull(<data/31b08fb6e8>)" in lines[0]
    assert lines[1].startswith("unreadable: /srv/www/repository/x – ")


def issue_summary(tmp_path, state, *args):
    (tmp_path / "state").write_text("".join(f"{k}={v}\n" for k, v in state.items()))
    fns = subprocess.run(["sed", "-n", "/^state_get() {/p;/^issue_summary() {/,/^}/p", str(B)],
                         capture_output=True, text=True).stdout
    assert "issue_summary" in fns and "state_get" in fns
    res = subprocess.run(["bash", "-c", f'set -euo pipefail; STATE_DIR="$1"; {fns}\nissue_summary "$2" "$3" "$4"',
                          "x", str(tmp_path), *args], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    return res.stdout.strip()


def test_issue_summary(tmp_path):
    st = {"last_repo_errors": "40: ReadFull(<data/31b08fb6e8>): circuit breaker open for file <data/31b08fb6e8>",
          "last_unreadable": "2: /srv/www/a /srv/www/b"}
    assert issue_summary(tmp_path, st, "0", "0", "0") == ""
    assert issue_summary(tmp_path, st, "3", "0", "0") == "some files could not be read"
    assert issue_summary(tmp_path, st, "3", "0", "40") == (
        "repository errors on the backup host (40: ReadFull(<data/31b08fb6e8>): circuit breaker open for file "
        "<data/31b08fb6e8>)")
    both = issue_summary(tmp_path, st, "3", "2", "40")
    assert both.startswith("repository errors on the backup host (40:")
    assert both.endswith("; files on this server could not be read (2: /srv/www/a /srv/www/b)")


# ---------------------------------------------------------------- setup summary

def summary(rest_kept: str, repo_kept: str) -> str:
    body = subprocess.run(["sed", "-n", "/^setup_summary() {/,/^}/p", str(B)], capture_output=True, text=True).stdout
    assert body
    res = subprocess.run(["bash", "-c", f"set -euo pipefail\nCONF=/etc/haic/backup.conf\n{body}\nsetup_summary {rest_kept} {repo_kept} web1"],
                         capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    return res.stdout


def test_setup_rerun_says_kept():
    # a new URL for an existing client keeps its passwords – the old text
    # said "credentials generated" either way
    out = summary("1", "1")
    assert "credentials: kept (existing REST_PASSWORD and RESTIC_PASSWORD)" in out
    assert "generated" not in out and "password manager" not in out
    assert "backup_link <this server> <backup host>" in out


@pytest.mark.parametrize("rest, repo, what", [
    ("0", "0", "credentials: generated in"),
    ("1", "0", "REST_PASSWORD kept, RESTIC_PASSWORD generated"),
])
def test_setup_new_repository_password_must_be_kept(rest, repo, what):
    out = summary(rest, repo)
    assert what in out
    assert "keep RESTIC_PASSWORD from /etc/haic/backup.conf in a password manager" in out
    assert "create the user 'web1' with REST_PASSWORD" in out
