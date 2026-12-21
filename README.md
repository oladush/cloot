<div align="center">
  <img src="assets/logo.svg" width="320" alt="cloot logo">
  <h1>cloot</h1>
  <p><b>c</b>reds + <b>loot</b> — contextual credential extraction from files</p>
  <p>
    <img src="https://img.shields.io/badge/models-models--v1-00e5ff" alt="models-v1">
    <img src="https://img.shields.io/badge/python-3.11%2B-3572A5" alt="python 3.11+">
    <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey" alt="macOS | Linux">
    <img src="https://img.shields.io/badge/LLM-MLX%20%7C%20llama.cpp-ff2ea6" alt="MLX | llama.cpp">
  </p>
</div>

Extracts credentials from files **with context understanding**: not just
"this string looks like a password", but which login it belongs to, what the secret is, and
where it works (host, service, connection string).

<p align="center">
  <img src="assets/demo.svg" width="720" alt="cloot scan demo">
</p>

Hybrid pipeline:

1. **CNN** ([bardsai/password-detector](https://huggingface.co/bardsai/password-detector),
   byte-level, ONNX int8, 0.7 MB), fine-tuned on Russian context — quickly finds
   and scores secret-looking strings.
2. **LLM** ([Bonsai](https://huggingface.co/prism-ml/Bonsai-8B-mlx-1bit), 1-bit, local) —
   binds secrets into structured findings `username / secret / destination / kind`,
   drops placeholders and `os.environ`-style references. The few-shot prompt prefix
   is KV-cached across calls; a locally trained LoRA adapter
   (`train/finetune_llm.py`) is picked up automatically and lifts the 1.7B model
   past the stock 8B (49/52 vs 47/52 on the test corpus).
3. **Deterministic parsing** — connection strings (URLs, `jdbc:`, ADO.NET `Host=...;Password=...`),
   CLI credentials (`mysql -u/-p`, `docker login`, `curl -u`, `sshpass`, `redis-cli -a`,
   `mount -o username=...,password=...`, Windows `net user` / `net use`), inline PEM private
   keys, Slack incoming webhooks, `ssh user@host`, `.pgpass` lines and OpenVPN `remote`
   hosts are parsed by code, not by a model. Works with and without the LLM.
4. **KeePass stores** — `.kdbx` (and legacy `.kdb` detection) is found by file signature,
   linked across files to nearby master-password notes and keyfiles, and opened with a
   verified password/keyfile. Inner fields come from the parser; `Notes` and custom
   fields go through context analysis. Needs the `keepass` extra to open.
5. **Validation** — every LLM value is checked verbatim against its source fragment
   (or database snippet): no verbatim secret, no finding; master passwords are reported
   as verified only after an actual database unlock.

## Quick start

```bash
# install as a tool (pipx): macOS/Apple Silicon -> [mlx], Linux/CPU -> [llamacpp]
# add ,keepass to open KeePass .kdbx files (detection works without it)
pipx install 'cloot[mlx,keepass] @ git+https://github.com/oladush/cloot.git'

# download the models into ~/.local/share/cloot
# (make models from a checkout, or see docs/installation.md)
```

```bash
cloot scan path/to/loot/          # scan files/directories
cloot scan loot/ --json           # JSONL output
cloot scan big_repo/ --no-llm     # CNN only, very fast (KeePass still unlocks from context)
cloot scan loot/ --no-db-unlock   # detect KeePass stores without trying to open them
cloot eval testdata/corpus        # evaluate against a corpus with ground_truth.json
make test                        # unit tests (KDBX fixtures generated on the fly)
```

Sample output:

```
testdata/corpus/config.ini:10  [cnn+llm 1.00]  password
    user: inv_sync   secret: R3plic@!Sync_77   dest: db-replica.corp.local
    MySQL password for replica host
```

`scan` exit codes: `1` — findings, `0` — clean. Active models are printed in the
startup header.

## Documentation

- [Installation](docs/installation.md) — pipx/pip install, extras, downloading models
- [Usage](docs/usage.md) — scan/eval flags, exit codes
- [Configuration](docs/configuration.md) — `cloot.toml`, environment variables, precedence
- [Quality and limitations](docs/quality.md) — corpus metrics, LLM speed/quality trade-offs
- [Fine-tuning](docs/training.md) — the CNN for Russian, the LLM LoRA adapter (`train/`)
- [External benchmarks](docs/benchmarks.md) — CredData, CredDetX, wrongsecrets, fixtures
- [Security policy](SECURITY.md) — private vulnerability reporting; everything runs locally

## License

[MIT](LICENSE) for the code. The CNN and LLM weights are Apache-2.0:
CNN — [bardsai/password-detector](https://huggingface.co/bardsai/password-detector),
LLM — [Prism ML Bonsai](https://huggingface.co/prism-ml/Bonsai-8B-mlx-1bit).
