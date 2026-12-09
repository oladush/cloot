# Configuration

Models and the threshold can be fixed in a config file instead of passing flags
every time. Precedence: **CLI flag > environment variable > config file > built-in
default**.

- config: `./cloot.toml` or `~/.config/cloot/config.toml` (see `cloot.toml.example`);
- environment variables: `CLOOT_MODEL`, `CLOOT_PREFILTER`, `CLOOT_LLM_MODEL`, `CLOOT_THRESHOLD`;
- `CLOOT_HOME` — the data dir that relative model paths fall back to
  (default `~/.local/share/cloot`, see [installation.md](installation.md)).

```toml
# cloot.toml
llm_model = "models/bonsai-8b/Bonsai-8B.gguf"   # quality option instead of the default 1.7B
threshold = 0.5
```

All keys correspond to CLI flags: `model` (comma-separated CNN ensemble),
`prefilter` (fast candidate pre-filter, `""` disables), `llm_model` (a directory
means MLX, a `.gguf` file means llama.cpp), `threshold` (CNN output threshold).
