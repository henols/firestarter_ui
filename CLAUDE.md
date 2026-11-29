# CLAUDE.md — Firestarter UI

PySide6 desktop UI for Firestarter. It depends on the `firestarter` package (`firestarter_app`).

- Run all hardware operations through the CLI (`runner.py`). Do not call the serial code directly,
  or the UI loses the CLI safety refusals.
- The chip list comes from `firestarter.database.EpromDatabase`.
- CI runs `ruff check`, `ruff format --check` and `pytest` on Python 3.11. Branch from `main`.
- This repository has no publish workflow. Add one only when the operator asks.
- Issues and documentation live only in the meta repository `henols/firestarter` (tracker and
  wiki). This repository has issues and the wiki turned off.

## Version line

The UI shares the `X.Y` line with `firestarter_app` and `firestarter_fw` (now 3.3). The tag is the
version: `setuptools-scm` reads it, and no file holds it. `pyproject.toml` pins
`firestarter>=3.3.0,<3.4`. When the app and firmware start a new line, change the pin and tag the
UI `X.Y.0b1` in the same step. Never tag a UI version below the line of the CLI that it needs.
