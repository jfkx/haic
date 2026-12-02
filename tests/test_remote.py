import shlex

import pytest

from haic import remote
from haic.inventory import Server

SRV = Server(name="t", host="t.example.com", user="haic", port=2222)


def test_ssh_argv_quotes_arguments():
    argv = remote.ssh_argv(SRV, remote.helper_argv("haic-read", ["cat", "/etc/x; id"]))
    assert argv[:2] == ["ssh", "-o"]
    assert argv[argv.index("-p") + 1] == "2222"
    assert argv[argv.index("-l") + 1] == "haic"
    assert argv[-2] == "--"
    # the remote shell gets exactly these arguments
    assert shlex.split(argv[-1]) == ["sudo", "-n", "/usr/local/sbin/haic-read", "cat", "/etc/x; id"]


@pytest.mark.parametrize("name", ["bash", "haic-../x", "haic-Info", "/usr/bin/haic-x", "haic-"])
def test_helper_name_validated(name):
    with pytest.raises(remote.RemoteError):
        remote.helper_argv(name, [])


@pytest.mark.parametrize("arg", ["a\nb", "a\x00b"])
def test_helper_args_validated(arg):
    with pytest.raises(remote.RemoteError):
        remote.helper_argv("haic-read", [arg])


def test_parse_kv():
    text = "hostname=web1\nload=0.1 0.2 0.3\npkg.nginx=1.26\nsvc.php8.4-fpm=active\njunk\n"
    assert remote.parse_kv(text) == {
        "hostname": "web1",
        "load": "0.1 0.2 0.3",
        "pkg": {"nginx": "1.26"},
        "svc": {"php8.4-fpm": "active"},
    }


def test_pinned_host_keys(tmp_path):
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF5Bbnmdh8T9d+zKNvTvPLTQcU12WMaQWEB2wsP4FH3Q"
    srv = Server(name="web1", host="web1.example.com", host_keys=(key,))
    kh = remote.known_hosts_file(srv, base=tmp_path)
    assert kh.read_text() == f"haic-web1 {key}\n"
    argv = remote.ssh_argv(srv, ["true"], known_hosts=kh)
    assert "StrictHostKeyChecking=yes" in argv
    assert "StrictHostKeyChecking=accept-new" not in argv
    assert f"UserKnownHostsFile={kh}" in argv
    assert "HostKeyAlias=haic-web1" in argv


def test_unpinned_uses_accept_new():
    assert remote.known_hosts_file(SRV) is None
    assert "StrictHostKeyChecking=accept-new" in remote.ssh_argv(SRV, ["true"])


def test_control_path_depends_on_pinned_keys(tmp_path):
    k1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF5Bbnmdh8T9d+zKNvTvPLTQcU12WMaQWEB2wsP4FH3Q"
    k2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINfPB4QKQetI4UueioDKJFVTIHOHyActoZkNc/DKHuK6"
    def path(keys):
        argv = remote.ssh_argv(Server(name="web1", host="h", host_keys=keys), ["true"], ctl=tmp_path)
        return next(a for a in argv if a.startswith("ControlPath="))
    assert path((k1,)) != path((k2,)) != path(())
    assert path((k1,)) == path((k1,))
    assert len(path((k1,))) < 100
