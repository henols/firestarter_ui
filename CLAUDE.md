# CLAUDE.md — Firestarter UI

PySide6 desktop UI for Firestarter. It depends on the `firestarter` package (`firestarter_app`).

- Run all hardware operations through the CLI (`runner.py`). Do not call the serial code directly,
  or the UI loses the CLI safety refusals.
- The chip list comes from `firestarter.database.EpromDatabase`.
- CI runs `ruff check`, `ruff format --check` and `pytest` on Python 3.11. Branch from `main`.
- This repository has no publish workflow. Add one only when the operator asks.
