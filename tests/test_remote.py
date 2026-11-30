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
