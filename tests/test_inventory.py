from pathlib import Path

import pytest

from haic import inventory


EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "config"


def test_example_inventory_loads():
    inv = inventory.load(EXAMPLES / "inventory.yaml")
    web1 = inv.get("web1")
    assert web1.user == "haic"
    assert web1.has_role("web")
    assert [s.name for s in inv.with_role("dns-secondary")] == ["ns2"]


def test_load_from_config(tmp_path, monkeypatch):
    (tmp_path / "inventory.yaml").write_text("servers: {a: {host: a.example.com}}")
    monkeypatch.setenv("HAIC_CONFIG", str(tmp_path))
    monkeypatch.setenv("HAIC_ENV_FILE", "/dev/null")
    assert list(inventory.load().servers) == ["a"]


def test_load_without_config(monkeypatch):
    monkeypatch.delenv("HAIC_CONFIG", raising=False)
    monkeypatch.setenv("HAIC_ENV_FILE", "/dev/null")
    with pytest.raises(inventory.InventoryError, match="HAIC_CONFIG is not set"):
        inventory.load()


def test_with_role():
    inv = inventory.parse(
        """
servers:
  a: {host: a.example.com, roles: [web, php]}
  b: {host: b.example.com, roles: [dns-secondary]}
"""
    )
    assert [s.name for s in inv.with_role("web")] == ["a"]
    assert [s.name for s in inv.with_role("dns-secondary")] == ["b"]
    with pytest.raises(inventory.InventoryError):
        inv.with_role("mail")


@pytest.mark.parametrize(
    "text",
    [
        "servers: {a: {roles: [web]}}",  # missing host
        "servers: {a: {host: 'x; rm -rf /'}}",
        "servers: {a: {host: x, roles: [mail]}}",
        "servers: {a: {host: x, port: 0}}",
        "servers: {a: {host: x, user: 'root;id'}}",
        "servers: {a: {host: x, password: secret}}",  # unknown key
        "servers: {'A b': {host: x}}",
        "servers: [a, b]",
    ],
)
def test_invalid(text):
    with pytest.raises(inventory.InventoryError):
        inventory.parse(text)


def test_unknown_server():
    inv = inventory.parse("servers: {a: {host: x}}")
    with pytest.raises(inventory.InventoryError, match="known: a"):
        inv.get("b")


KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF5Bbnmdh8T9d+zKNvTvPLTQcU12WMaQWEB2wsP4FH3Q"


def test_host_keys():
    inv = inventory.parse(f"servers: {{a: {{host: a.example.com, host_keys: ['{KEY} root@a']}}}}")
    a = inv.get("a")
    assert a.host_keys == (KEY,)            # comment dropped
    assert a.summary()["host_key"] == "pinned"
    single = inventory.parse(f"servers: {{a: {{host: x, host_keys: '{KEY}'}}}}").get("a")
    assert single.host_keys == (KEY,)
    assert inventory.parse("servers: {a: {host: x}}").get("a").summary()["host_key"].startswith("not pinned")


@pytest.mark.parametrize("key", ["ssh-dss AAAAB3NzaC1kc3MAAACBAL", "ssh-ed25519 short", "ssh-ed25519 AAAA;rm -rf", "garbage"])
def test_invalid_host_keys(key):
    with pytest.raises(inventory.InventoryError):
        inventory.parse(f"servers: {{a: {{host: x, host_keys: ['{key}']}}}}")
