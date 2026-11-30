"""Testy podepsaných aktualizací helperů (haic-update, build-bundle.sh, release).

haic-update běží jako neprivilegovaný uživatel s HAIC_TEST_ROOT, takže
instaluje do dočasného adresáře místo /usr/local.
"""

import io
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from haic import release

REPO = Path(__file__).resolve().parents[1]
SBIN = REPO / "server" / "sbin"
UPDATE = SBIN / "haic-update"

pytestmark = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs ssh-keygen")


def keypair(path: Path) -> tuple[Path, str]:
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(path)],
        check=True,
    )
    return path, path.with_suffix(".pub").read_text().strip()


def make_bundle(files: dict[str, bytes], version: str, timestamp: int) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        entries = {"MANIFEST": f"version={version}\ntimestamp={timestamp}\n".encode(), **files}
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def real_helpers() -> dict[str, bytes]:
    return {f"sbin/{p.name}": p.read_bytes() for p in SBIN.glob("haic-*")}


def sign(key: Path, data: bytes, tmp: Path, namespace: str = "haic-helpers") -> bytes:
    f = tmp / "to-sign.tar"
    f.write_bytes(data)
    sig = tmp / "to-sign.tar.sig"
    sig.unlink(missing_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", namespace, str(f)],
                   check=True, capture_output=True)
    return sig.read_bytes()


@pytest.fixture
def env(tmp_path):
    key, pub = keypair(tmp_path / "signing")
    root = tmp_path / "root"
    lib = root / "usr/local/lib/haic"
    lib.mkdir(parents=True)
    (lib / "allowed_signers").write_text(f'haic-release namespaces="haic-helpers" {pub}\n')
    return {"key": key, "root": root, "tmp": tmp_path}


def run_update(env, payload: bytes, action: str = "install"):
    return subprocess.run(
        [str(UPDATE), action],
        input=payload,
        capture_output=True,
        env={**os.environ, "HAIC_TEST_ROOT": str(env["root"])},
    )


def install(env, bundle: bytes, key: Path | None = None):
    sig = sign(key or env["key"], bundle, env["tmp"])
    return run_update(env, release.Release({}, bundle, sig).payload())


def installed_version(env) -> str:
    m = env["root"] / "usr/local/lib/haic/MANIFEST"
    return release.parse_manifest(m.read_text())["version"] if m.exists() else ""


def test_install_and_idempotent(env):
    bundle = make_bundle(real_helpers(), "a" * 40, 100)
    res = install(env, bundle)
    assert res.returncode == 0, res.stderr
    sbin = env["root"] / "usr/local/sbin"
    assert (sbin / "haic-update").read_bytes() == UPDATE.read_bytes()
    assert os.access(sbin / "haic-info", os.X_OK)
    assert installed_version(env) == "a" * 40

    res = install(env, bundle)
    assert res.returncode == 0
    assert b"already installed" in res.stdout

    status = run_update(env, b"", "status")
    assert b"version=" + b"a" * 40 in status.stdout


def test_removes_stale_helpers(env):
    install(env, make_bundle(real_helpers(), "a" * 40, 100))
    files = {k: v for k, v in real_helpers().items() if k != "sbin/haic-pkg"}
    res = install(env, make_bundle(files, "b" * 40, 200))
    assert res.returncode == 0, res.stderr
    assert not (env["root"] / "usr/local/sbin/haic-pkg").exists()


def test_rejects_wrong_key(env):
    other, _ = keypair(env["tmp"] / "other")
    res = install(env, make_bundle(real_helpers(), "a" * 40, 100), key=other)
    assert res.returncode == 1
    assert b"signature verification failed" in res.stderr
    assert installed_version(env) == ""


def test_rejects_wrong_namespace(env):
    bundle = make_bundle(real_helpers(), "a" * 40, 100)
    sig = sign(env["key"], bundle, env["tmp"], namespace="file")
    res = run_update(env, release.Release({}, bundle, sig).payload())
    assert res.returncode == 1
    assert b"signature verification failed" in res.stderr


def test_rejects_tampered_bundle(env):
    bundle = make_bundle(real_helpers(), "a" * 40, 100)
    sig = sign(env["key"], bundle, env["tmp"])
    evil = make_bundle({**real_helpers(), "sbin/haic-info": b"#!/bin/bash\nid\n"}, "a" * 40, 100)
    res = run_update(env, release.Release({}, evil, sig).payload())
    assert res.returncode == 1
    assert installed_version(env) == ""


def test_rejects_rollback(env):
    assert install(env, make_bundle(real_helpers(), "b" * 40, 200)).returncode == 0
    res = install(env, make_bundle(real_helpers(), "a" * 40, 100))
    assert res.returncode == 1
    assert b"older than installed" in res.stderr
    assert installed_version(env) == "b" * 40


@pytest.mark.parametrize(
    "files, msg",
    [
        ({k: v for k, v in real_helpers().items() if k != "sbin/haic-update"}, b"must contain haic-update"),
        ({**real_helpers(), "sbin/evil.sh": b"#!/bin/sh\n"}, b"unexpected file"),
        ({**real_helpers(), "etc/sudoers": b"x"}, b"unexpected entry"),
        ({**real_helpers(), "sbin/haic-bad": b"if then fi (\n"}, b"syntax error"),
    ],
)
def test_rejects_bad_content(env, files, msg):
    res = install(env, make_bundle(files, "a" * 40, 100))
    assert res.returncode == 1
    assert msg in res.stderr, res.stderr
    assert installed_version(env) == ""


def test_rejects_bad_manifest(env):
    res = install(env, make_bundle(real_helpers(), "../../x", 100))
    assert res.returncode == 1
    assert b"invalid version" in res.stderr


def test_rejects_garbage_input(env):
    res = run_update(env, b"not a tar")
    assert res.returncode == 1


def test_requires_allowed_signers(env):
    (env["root"] / "usr/local/lib/haic/allowed_signers").unlink()
    res = install(env, make_bundle(real_helpers(), "a" * 40, 100))
    assert res.returncode == 1
    assert b"not bootstrapped" in res.stderr


def test_build_bundle_output(tmp_path):
    res = subprocess.run([str(REPO / "scripts/build-bundle.sh"), str(tmp_path)],
                         capture_output=True, text=True)
    if res.returncode != 0 and "uncommitted" in res.stderr:
        pytest.skip("server/sbin has uncommitted changes")
    assert res.returncode == 0, res.stderr
    manifest = release.parse_manifest((tmp_path / "MANIFEST").read_text())
    assert len(manifest["version"]) == 40
    with tarfile.open(tmp_path / "bundle.tar") as tar:
        names = set(tar.getnames())
    assert "MANIFEST" in names
    assert {f"sbin/{p.name}" for p in SBIN.glob("haic-*")} <= names
