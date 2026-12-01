import asyncio
import subprocess

from haic import release


def git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True)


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
