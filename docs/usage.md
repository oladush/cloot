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

## KeePass databases (KDBX)

With the `keepass` extra installed, `scan` looks for KeePass files by binary signature
(not just extension: renamed or `.bak` files are found too). Legacy KeePass 1.x `.kdb`
files are reported as `unsupported` (detection only); KDBX 3.x, 4.0 and 4.1 can be opened.

For every store cloot emits an artifact record (`record_type: "artifact"`,
`kind: "credential_store"`, `secret: null`) whose `metadata.status` is one of:

- `unlocked` — opened with a verified password and/or keyfile;
- `locked` — candidates were tried (or auto-unlock was disabled), none opened it;
- `skipped` — KDF/file safety limit or total time budget prevented attempts;
- `timeout`, `error`, `unavailable` — worker timeout/parser failure, or missing `keepass` extra;
- `unsupported` — legacy `.kdb` or unsupported format version.

When auto-unlock is enabled (default), cloot collects bounded evidence from text files:
mentions of the database file name/path, password/master-password/keyfile lines nearby,
and keyfiles (`.key`, `.keyx`) linked by name, reference or proximity. With an LLM enabled,
a dedicated context task selects candidate master passwords from those snippets; its
answers must occur verbatim in the snippets. Candidates (plus any explicit password/keyfile)
are tried in an isolated worker process under strict attempt/time budgets and bounded
streaming decompression (plus an address-space limit on Linux).
The master password itself is reported as verified **only** when it actually opens the DB.
Keyfiles-only and password+keyfile combinations are tried as well.

Once open, `Title/UserName/Password/URL` are read directly by the parser (no CNN score or
verbatim requirement against the outer text). Each entry finding has `container` (path to
the `.kdbx`), `entry_path` (group/title path) and `verified: true`. `Notes` and non-empty
custom fields additionally run through the normal text CNN+LLM pipeline and carry their
entry provenance. Recycle Bin and expired entries are kept and marked in `metadata`
(`recycle_bin`, `expired`).

```bash
# install KeePass support from a checkout
pip install '.[mlx,keepass]'   # or '.[llamacpp,keepass]'

# detection + artifact inventory only, never try to open
cloot scan loot/ --no-db-unlock

# provide an explicit master password without exposing it in process argv
cloot scan loot/ --db-password-file /path/to/master.txt

# explicit keyfile (any extension), plus explicit password file if both are needed
cloot scan loot/ --db-keyfile /path/to/key.keyx --db-password-file /path/to/master.txt

# bound KDF work
cloot scan loot/ --max-db-candidates 20 --db-unlock-timeout 20 --db-total-timeout 120
```

The first line of `--db-password-file` is used (newline excluded). Supplying an explicit
password file enables opening even if `--no-db-unlock` was also given. Explicit keyfiles
may have any file name; automatically linked keyfiles are `.key`/`.keyx` files inside the
scanned trees. Keyfile XML v1/v2 files are parsed with `defusedxml` and converted to raw
key bytes in the parent process; original databases are only read, never modified.

`--mask` masks `secret` in output; `metadata` never stores candidate or master passwords.
A locked store is still a finding, so `scan` exits with code `1` when a KeePass store is found.

Models and the threshold can also be fixed in a config file — see
[configuration.md](configuration.md).
