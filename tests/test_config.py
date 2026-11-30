import pytest

from haic import config


def test_parse_env_file():
    text = """
# comment
HAIC_INSTANCE=prod
export HAIC_CONFIG="/etc/haic prod"
EMPTY=
QUOTED='a=b'
"""
    assert config.parse_env_file(text) == {
        "HAIC_INSTANCE": "prod",
        "HAIC_CONFIG": "/etc/haic prod",
        "EMPTY": "",
        "QUOTED": "a=b",
    }


@pytest.mark.parametrize("text", ["JUST_KEY", "lower=x", "=x", "A B=c"])
def test_parse_env_file_invalid(text):
    with pytest.raises(config.ConfigError):
        config.parse_env_file(text)


def test_load_from_env_file(tmp_path):
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "notes.md").write_text("  careful with web1  \n")
    envf = tmp_path / "haic.env"
    envf.write_text(f"HAIC_INSTANCE=test\nHAIC_CONFIG={cfg}\n")
    s = config.load({"HAIC_ENV_FILE": str(envf)})
    assert s.instance == "test"
    assert s.inventory_path == cfg / "inventory.yaml"
    assert s.notes() == "careful with web1"


def test_environment_overrides_file(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    envf = tmp_path / "haic.env"
    envf.write_text(f"HAIC_CONFIG={a}\n")
    s = config.load({"HAIC_ENV_FILE": str(envf), "HAIC_CONFIG": str(b)})
    assert s.config_dir == b
    assert s.instance == "default"
    assert s.notes() == ""


@pytest.mark.parametrize(
    "env, msg",
    [
        ({"HAIC_ENV_FILE": "/dev/null"}, "not set"),
        ({"HAIC_ENV_FILE": "/dev/null", "HAIC_CONFIG": "/nonexistent"}, "not a directory"),
        ({"HAIC_ENV_FILE": "/dev/null", "HAIC_CONFIG": "/tmp", "HAIC_INSTANCE": "a b"}, "invalid"),
        ({"HAIC_ENV_FILE": "/nonexistent.env"}, "does not exist"),
    ],
)
def test_load_errors(env, msg):
    with pytest.raises(config.ConfigError, match=msg):
        config.load(env)
