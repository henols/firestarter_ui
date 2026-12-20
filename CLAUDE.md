# CLAUDE.md — Firestarter UI

PySide6 desktop UI for Firestarter. It depends on the `firestarter` package (`firestarter_app`).

- Run the chip operations (read, write, verify, blank check, chip ID, erase) through the CLI
  (`runner.py`). Many of their safety checks exist only in the CLI command handlers
  (`firestarter_app/firestarter/cli_handlers.py`); calling the package for them skips the checks.
  They move to the package when those checks become common code in `firestarter_app`.
- The programmer list and probe (`programmers.py`) use the package directly: `usb_boards` (opens no
  port) and `HardwareManager.read_programmer_identity()`, a read-only identity query. The probe sets
  the port with `persist=False`, so it probes only that port and never writes `config.json`.
- The app is released before the UI. Do not add fallbacks for an older CLI: raise the pin instead.
- The chip list comes from `firestarter.database.EpromDatabase`.
- CI runs `ruff check`, `ruff format --check` and `mypy` on Python 3.11, `pytest` on Python
  3.11 to 3.13, and a build with `twine check --strict`. Branch from `main`.
- A version-tag push PUBLISHES: `release.yml` runs CI, then makes a GitHub release and uploads
  to PyPI (`firestarter-ui`, trusted publishing, environment `pypi`). A PyPI version can never be
  reused. Push a version tag only when the operator asks for a release. `publish.yml` is the
  manual PyPI recovery for a release tag.
- Issues and documentation live only in the meta repository `henols/firestarter` (tracker and
  wiki). This repository has issues and the wiki turned off.

## Version line

The UI shares the `X.Y` line with `firestarter_app` and `firestarter_fw` (now 3.3). The tag is the
version: `setuptools-scm` reads it, and no file holds it. `pyproject.toml` pins
`firestarter>=3.3.1,<3.4` (3.3.1 is the first stable CLI with `firestarter.usb_boards`). When the
app and firmware start a new line, change the pin and tag the UI `X.Y.0b1` in the same step. Never tag a UI version below the line of the CLI that it needs.
`release.yml` stops a tag whose `X.Y` is not the line of the `firestarter>=X.Y.Z` pin.
