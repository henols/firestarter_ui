# Firestarter UI

Desktop UI for the [Firestarter](https://github.com/henols/firestarter) EPROM programmer.

- Searchable list of all supported chips, with type and pin-count filters (`Ctrl+K`)
- Hex viewer with go-to, find, and compare-with-file
- Chip info dialog (Tools → Chip info…, Ctrl+I) with drawn package pinout and RURP jumper settings
- Log window with level filter
- Read, write, verify, blank check, chip ID, erase and hardware info

Every hardware action runs the `firestarter` CLI, so the UI keeps the CLI's safety checks.

Install it from source. The `firestarter-ui` package on PyPI is still the old Tk UI (0.1.x), and
a release of this UI is not published yet.

```bash
pip install git+https://github.com/henols/firestarter_ui.git
firestarter-ui
```

The install pulls in the `firestarter` CLI (3.3.x) from PyPI.

For development: `pip install -e .[test] && pytest`.
Headless Qt tests need `QT_QPA_PLATFORM=offscreen`.

Report problems in the project tracker,
[henols/firestarter](https://github.com/henols/firestarter/issues). Documentation is on the
[wiki](https://github.com/henols/firestarter/wiki).
