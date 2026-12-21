# Configuration

Models and the threshold can be fixed in a config file instead of passing flags
every time. Precedence: **CLI flag > environment variable > config file > built-in
default**.

- config: `./cloot.toml` or `~/.config/cloot/config.toml` (see `cloot.toml.example`);
- environment variables: `CLOOT_MODEL`, `CLOOT_PREFILTER`, `CLOOT_LLM_MODEL`, `CLOOT_THRESHOLD`,
  `CLOOT_DB_UNLOCK`, `CLOOT_MAX_DB_CANDIDATES`, `CLOOT_DB_UNLOCK_TIMEOUT`, `CLOOT_DB_TOTAL_TIMEOUT`,
  `CLOOT_DB_MAX_KDF_MEMORY_MB`, `CLOOT_DB_MAX_AES_ROUNDS`, `CLOOT_DB_PASSWORD_FILE`, `CLOOT_DB_KEYFILE`;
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

KeePass keys (defaults shown):

```toml
db_unlock = true               # false == --no-db-unlock
max_db_candidates = 32         # max KDF attempts per database (password + keyfile combos included)
db_unlock_timeout = 30.0       # wall timeout per database, seconds
db_total_timeout = 300.0       # total wall budget for all database opens in one scan, seconds
db_max_kdf_memory_mb = 256     # reject Argon2 headers requesting more memory (checked BEFORE KDF)
db_max_aes_rounds = 100000000  # reject AES-KDF headers with more rounds (checked BEFORE KDF)
# db_password_file = "/path/to/master.txt"
# db_keyfile = "/path/to/file.keyx"
```

Boolean environment/config values accept `true/false`, `1/0`, `yes/no`, `on/off`.
