# CLAUDE.md — Firestarter UI

PySide6 desktop UI for Firestarter. It depends on the `firestarter` package (`firestarter_app`).

- The UI is a wrapper around `firestarter.api`. Every operation calls a `Session` method: no
  subprocess, no CLI arguments, and no reading of the package log.
  - Chip operations (`worker.py`): an `OperationWorker` (QThread) makes `Session(port, db=...)`,
    calls the method, and sends `Progress`, `Notice` and the typed result or exception to the
    window as signals. Cancel sets the `threading.Event` the method takes.
  - Every operation ends in a result dialog. `results.py` (no Qt) turns the typed value or
    the exception into a `Result` (level, headline, facts, details); `MainWindow.show_result`
    logs it and opens `ResultDialog`. A new operation gets a builder in `results.py` and a test
    in `tests/test_results.py`. Classify a failure by its exception type, never by its text.
  - The safety checks are in the package (`firestarter.api.checks`). The UI adds one: the
    Start/Size range (`MainWindow._range`) must fit in `chip.size`, because the package does not
    refuse an out-of-range Read or Write. A refused range runs nothing and says why in the status bar.
  - Make a modal dialog with the helpers in `dialogs.py`: `no_min_max(dialog)` for a QDialog,
    and `get_text` / `confirm` / `warn` in place of the static `QInputDialog` / `QMessageBox`
    functions. A modal dialog has no minimize or maximize button.
  - A result dialog names the chip only. The programmer and the port go to the log.
  - Connect a worker signal to a bound method of a QObject in the GUI thread, not to a lambda, so
    Qt queues the call to the GUI thread.
  - The programmer list and probe (`programmers.py`): `api.list_boards()` (opens no port) and
    `Session(port).identify()`, a read-only identity query. A `Session` with a port uses only that
    port and never writes `config.json`.
  - The shield jumpers in the programmer panel (`jumper_view.py`) come from
    `api.jumper_settings(revision, chip)`: the revision in use picks the headers, the chip sets
    the jumpers. The UI only draws them.
  - Erase, Blank check and Chip ID are enabled only when `api.chip_operations(chip)` says the
    chip supports them. A disabled one shows the reason as its tooltip.
  - Board settings (`board_settings.py`) shows `Session.hardware_config()` and writes with
    `set_hardware_config`, `calibrate` and `reset_calibration`. The window runs each access in
    its worker (`MainWindow.run(..., with_chip=False, on_done=...)`). A new revision override
    probes the programmer again, so the panel and the jumpers follow it. Its results open a
    result dialog only when they are not OK; an OK result goes to the log and the status bar.
    OK writes the changes and closes the dialog when the board has stored them.
  - Adjust voltage (`voltage_dialog.py`) reads the VPP or VPE rail live with
    `Session.read_voltage` in the worker while the operator turns the potentiometer. Each
    `VoltageSample` reaches the GUI thread through `VoltageBridge`. `api.rail_target(chip)` gives
    the rail, the target and the acceptance window; the reading is red outside the window. Stop
    and Close set the cancel event: the reading returns and is logged, with no result dialog. The
    panel button is off for a chip that needs no VPP; Tools → Adjust voltage… is always on.
  - Firmware (`firmware_dialog.py`, `firmware_check.py`): after each probe, `ReleaseCheck` reads
    `Session(None).releases(channel="all")` once (no port is opened).
    **Beta firmware needs a beta UI and a beta `firestarter` package** (`betas_allowed`: the UI
    version from the setuptools-scm `firestarter_ui/_version.py`, and
    `api.default_release_channel()`). A beta UI is a `bN`/`rcN` tag, a checkout between tags, or
    one with no version file. Otherwise only stable releases are offered and installed, and there
    is no "Show betas". What a beta is comes from the version (`firmware_check.is_beta`), as in
    the package gate, never from the GitHub pre-release flag. The panel marks a newer
    release (`api.newer_release`); a failed read only logs a debug line. The dialog names
    Install after its effect (`api.is_newer_firmware`): reinstall and downgrade send `force`.
    The install is `Session.update_firmware(install=True, ...)` in the worker, with no Cancel.
    The API asks its questions ("Download avrdude?") from the worker thread through
    `worker.Asker`. The confirm asks for an empty ZIF socket when
    `api.install_needs_empty_socket` says so. After an install the ports are listed again.
  - A MicroPetal in its PY32 ROM loader is the programmer entry `programmers.LOADER_PORT`. It is
    not a port: `session_port()` gives None, it is never probed, and only Firmware is enabled.
  - Help → About (`about.py`) shows the UI, package, Python and Qt versions, the firmware
    channel. Copy puts the same text on the clipboard.
  - The Log panel (`log_panel.py`) collapses to its bar (Ctrl+L) and keeps its state in
    QSettings. Collapsed, the bar shows the last warning or error. The levels are Debug, Info
    (the default), Warning and Error. Debug attaches `api.capture_log` (each `LogLine` reaches
    the GUI thread through `LogBridge`) and runs the operations with `Session(verbose=True)`.
  - Tests replace `worker.make_session` with `FakeSession` (`tests/conftest.py`), so no test opens a
    port. A new `Session` method that the UI calls needs a method in `FakeSession`. The tests'
    QSettings go to a temporary folder (`conftest.py`), never to the user's settings.
- A feature the UI needs that the API does not have goes into `firestarter_app` (`firestarter.api`)
  first. Do not work around it in the UI.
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
`firestarter>=3.3.2b5,<3.4` (3.3.2b5 gives the datasheet `0x0D` erase support in `chip_operations`, 3.3.2b4 adds `chip_operations`, 3.3.2b3 `rail_target`, 3.3.2b2 the firmware release helpers, 3.3.2b1 `hardware_config`; 3.3.1b15 was the first CLI with
`firestarter.api`). When the
app and firmware start a new line, change the pin and tag the UI `X.Y.0b1` in the same step. Never tag a UI version below the line of the CLI that it needs.
`release.yml` stops a tag whose `X.Y` is not the line of the `firestarter>=X.Y.Z` pin.

## Comments and messages

Comments, docstrings and messages say what the code does now, and the hardware, datasheet or
protocol facts that it depends on. Do not put decision logs in them: no planning, decision or
phase tags, no references to planning documents, no change history ("no longer", "previously",
"moved from"), no rejected alternatives, and no issue numbers. That history belongs in the commit
message and the pull request. A reserved ID gets a rule, not its history: "Do not reuse this ID."
