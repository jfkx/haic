"""ds_told in haic-dns: what bind was last told about a key's DS.

dnssec-sync must tell bind "published" / "withdrawn" only once – a repeat
resets DSPublish / DSRemoved and bind never moves the DS to omnipresent.
"""

import subprocess
from pathlib import Path

import pytest

DNS = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-dns"


def ds_told(keys, zone="example.cz", key="12345"):
    fn = subprocess.run(["sed", "-n", "/^ds_told() {/,/^}/p", str(DNS)], capture_output=True, text=True).stdout
    assert fn
    script = f'set -euo pipefail; DNSSEC_KEYS="$1"; {fn}\nds_told "$2" "$3"'
    res = subprocess.run(["bash", "-c", script, "x", str(keys), zone, key], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    return res.stdout.strip()


def state(keys, lines, name="Kexample.cz.+013+12345.state"):
    (keys / name).write_text("; This is the state of key 12345, for example.cz.\nKSK: yes\n" + "".join(l + "\n" for l in lines))


@pytest.mark.parametrize("lines, told", [
    ([], ""),
    (["DSPublish: 20261216220355 (Wed Dec 16 23:03:55 2026)"], "published"),
    (["DSRemoved: 20261216220355 (Wed Dec 16 23:03:55 2026)"], "withdrawn"),
    (["DSPublish: 20261201000000 (x)", "DSRemoved: 20261210000000 (x)"], "withdrawn"),
    (["DSPublish: 20261220000000 (x)", "DSRemoved: 20261210000000 (x)"], "published"),
])
def test_ds_told(tmp_path, lines, told):
    state(tmp_path, lines)
    assert ds_told(tmp_path) == told


def test_no_state_file_and_padded_ids(tmp_path):
    assert ds_told(tmp_path) == ""
    state(tmp_path, ["DSPublish: 20261216220355 (x)"], name="Kexample.cz.+013+00042.state")
    assert ds_told(tmp_path, zone="example.cz", key="42") == "published"
    assert ds_told(tmp_path, zone="example.cz", key="420") == ""


def test_sync_skips_when_already_told():
    src = DNS.read_text()
    body = src[src.index("cmd_dnssec_sync() {"):]
    body = body[:body.index("\n}\n")]
    assert '[ "$told" != published ]' in body and '[ "$told" != withdrawn ]' in body
