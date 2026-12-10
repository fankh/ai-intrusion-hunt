# Changelog

## 0.2.0 (2026-12-10)

- **One command:** `ai-intrusion-hunt` with `scan`, `baseline init|update`, `report`, `fleet` and `version`.
- **One file:** releases ship `ai-intrusion-hunt.pyz`, a single executable file (Python 3.6+, standard library only), with its SHA-256.
- **HTML report:** offline, English or Korean. Shows the verdict, the findings to check first (identical findings grouped), what to do for each, skipped checks and a UTC timeline. No JavaScript; every value is escaped.
- **Exit codes:** `2` high findings, `1` medium, `0` neither; `--quiet` prints only the verdict line.
- **Private output:** results folder 700, files 600.
- **Unchanged:** `hunt.py`, `meminspect.py`, `aggregate.py` and `run_fleet.sh` still run on their own.

## 0.1.0 (2026-12-10)

- First public release: `hunt.py`, `meminspect.py`, `aggregate.py`, `run_fleet.sh`.
