# Changelog

## 0.3.0 (2026-12-11)

- **Terminal view:** `--cli` on `scan`, `report` and `fleet` prints the verdict, the findings grouped as in the HTML report, what to do for each and skipped checks. The HTML report and result files are still written. `--details` adds details for low findings; `--color auto|always|never` (auto: only on a terminal, off when `NO_COLOR` is set).
- **Terminal safety:** control characters (ESC, CR, C1 such as CSI) and bidi overrides taken from results are printed as `\xNN` or `\uNNNN`, so log fields chosen by an attacker cannot move the cursor, clear the screen or set the window title.
- `--cli` and `--quiet` together are refused.

## 0.2.0 (2026-12-10)

- **One command:** `ai-intrusion-hunt` with `scan`, `baseline init|update`, `report`, `fleet` and `version`.
- **One file:** releases ship `ai-intrusion-hunt.pyz`, a single executable file (Python 3.6+, standard library only), with its SHA-256.
- **HTML report:** offline, English or Korean. Shows the verdict, the findings to check first (identical findings grouped), what to do for each, skipped checks and a UTC timeline. No JavaScript; every value is escaped.
- **Exit codes:** `2` high findings, `1` medium, `0` neither; `--quiet` prints only the verdict line.
- **Private output:** results folder 700, files 600.
- **Unchanged:** `hunt.py`, `meminspect.py`, `aggregate.py` and `run_fleet.sh` still run on their own.

## 0.1.0 (2026-12-10)

- First public release: `hunt.py`, `meminspect.py`, `aggregate.py`, `run_fleet.sh`.
