"""Optional configuration: ./cloot.toml or ~/.config/cloot/config.toml.

Precedence: CLI flag > environment variable (CLOOT_MODEL, CLOOT_PREFILTER,
CLOOT_LLM_MODEL, CLOOT_THRESHOLD, CLOOT_DB_*) > config file > built-in default.

Example cloot.toml:
    model = "models/onnx/ru/default/model_int8.onnx,models/onnx/ru/large/model_int8.onnx"
    prefilter = "models/onnx/ru/tiny/model_int8.onnx"   # "" disables
    llm_model = "models/bonsai-8b/Bonsai-8B.gguf"
    threshold = 0.5
"""
import os
import tomllib

PATHS = ("cloot.toml", os.path.expanduser("~/.config/cloot/config.toml"))


def load_config():
    for p in PATHS:
        try:
            with open(p, "rb") as f:
                return tomllib.load(f)
        except (FileNotFoundError, tomllib.TOMLDecodeError):
            continue
    return {}


def pick(flag_value, env_name, cfg, key, default):
    """Resolve one setting; None means 'not set' (so an explicit empty string wins)."""
    if flag_value is not None:
        return flag_value
    if env_name in os.environ:
        return os.environ[env_name]
    if key in cfg:
        return cfg[key]
    return default


def pick_bool(flag_value, env_name, cfg, key, default):
    v = pick(flag_value, env_name, cfg, key, default)
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    s = str(v).strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"invalid boolean value for {key}: {v!r}")
