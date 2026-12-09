# Usage

```bash
# scan files/directories
cloot scan path/to/loot/

# JSONL output, value masking, no LLM (CNN only, very fast)
cloot scan loot/ --json
cloot scan loot/ --mask
cloot scan big_repo/ --no-llm

# by default the LLM only reads windows around CNN hits (CNN as the prefilter).
# Full LLM pass over every chunk (recall-first, ~10x slower):
cloot scan loot/ --sweep
# also report CNN hits the LLM did not confirm (source=cnn):
cloot scan loot/ --keep-cnn

# evaluate against a corpus with ground_truth.json
cloot eval testdata/corpus
# same in machine-readable form (a single JSON document: per-file results + summary)
cloot eval testdata/corpus --json
```

`scan` exit codes: `1` — findings, `0` — clean. Useful flags: `--threshold`,
`--model`, `--prefilter`, `--llm-model` (see `cloot scan --help`). Active models
are printed in the startup header.

Models and the threshold can also be fixed in a config file — see
[configuration.md](configuration.md).
