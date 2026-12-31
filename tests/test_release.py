import asyncio
import fcntl
import os
import subprocess

import pytest

from haic import release


def git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True)


def make_src(tmp_path, version="abc1234"):
    src = tmp_path / "src"
    src.mkdir()
    git(src, "init", "-q", "-b", "helpers-release")
    git(src, "config", "user.email", "t@example.com")
    git(src, "config", "user.name", "t")
    (src / "MANIFEST").write_text(f"version={version}\ntimestamp=1\n")
    (src / "bundle.tar").write_bytes(b"bundle")
    (src / "bundle.tar.sig").write_bytes(b"sig")
    git(src, "add", ".")
    git(src, "commit", "-q", "-m", "r1")
    return src


def test_concurrent_fetches_share_the_cache(tmp_path):
    # parallel tool calls (e.g. health_check for two servers) used to race in
    # the shallow cache: "shallow file has changed since we read it"
    src = make_src(tmp_path)
    cache = tmp_path / "cache" / "release.git"

    async def many():
        return await asyncio.gather(*(release.fetch(url=f"file://{src}", git_dir=cache) for _ in range(8)))

    for _ in range(3):
        assert {r.version for r in asyncio.run(many())} == {"abc1234"}


def test_fetch_waits_for_the_lock_and_gives_up(tmp_path, monkeypatch):
    src = make_src(tmp_path)
    cache = tmp_path / "cache" / "release.git"
    cache.parent.mkdir(parents=True)
    fd = os.open(tmp_path / "cache" / "release.git.lock", os.O_CREAT | os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)                      # another session holds it
    monkeypatch.setattr(release, "LOCK_TIMEOUT", 0.3)
    try:
        with pytest.raises(release.ReleaseError, match="busy"):
            asyncio.run(release.fetch(url=f"file://{src}", git_dir=cache))
    finally:
        os.close(fd)
    assert asyncio.run(release.fetch(url=f"file://{src}", git_dir=cache)).version == "abc1234"


def test_fetch_from_url(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    git(src, "init", "-q", "-b", "helpers-release")
    git(src, "config", "user.email", "t@example.com")
    git(src, "config", "user.name", "t")
    (src / "MANIFEST").write_text("version=abc1234\ntimestamp=1\n")
    (src / "bundle.tar").write_bytes(b"bundle")
    (src / "bundle.tar.sig").write_bytes(b"sig")
    git(src, "add", ".")
    git(src, "commit", "-q", "-m", "r1")

    cache = tmp_path / "cache" / "release.git"
    rel = asyncio.run(release.fetch(url=f"file://{src}", git_dir=cache))
    assert rel.version == "abc1234"
    assert rel.bundle == b"bundle"
    assert rel.signature == b"sig"

    # a second fetch reuses the existing cache and sees the new version
    (src / "MANIFEST").write_text("version=def5678\ntimestamp=2\n")
    git(src, "commit", "-qam", "r2")
    rel = asyncio.run(release.fetch(url=f"file://{src}", git_dir=cache))
    assert rel.version == "def5678"


def test_release_url_default_and_override():
    assert release.release_url({"HAIC_ENV_FILE": "/dev/null"}) == release.DEFAULT_URL
    env = {"HAIC_ENV_FILE": "/dev/null", "HAIC_RELEASE_URL": "https://example.com/x.git"}
    assert release.release_url(env) == "https://example.com/x.git"
