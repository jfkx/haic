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
