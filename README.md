# Firestarter UI

Desktop UI for the [Firestarter](https://github.com/henols/firestarter) EPROM programmer.

- Chip search window with type and pin-count filters, the chip's facts and its drawn package
  (Search chips…, `Ctrl+K`)
- Hex viewer with go-to and find; compare with a file side by side, with jumps between differences
- Hex editor: type hex digits, or text in the ASCII column (`Tab` changes the column). Edit →
  Paste (`Ctrl+V`) and Fill selection… (`Ctrl+E`), with Undo and Redo. The title shows `*` when
  the buffer has unsaved changes, and the bar above the bytes shows its CRC32 and checksum
- Pin layout window (Tools → Pin layout…, `Ctrl+I`) with the drawn package of the selected chip
- Log window with level filter
- Programmer list: finds the programmers on USB, names them, and shows the firmware and hardware
  of the selected one
- Read, write, verify, blank check, chip ID and erase

Every chip operation runs the `firestarter` CLI, so the UI keeps the CLI's safety checks. The
programmer probe uses the `firestarter` package directly: it only asks each board who it is.

Install it from source. The `firestarter-ui` package on PyPI is still the old Tk UI, and
a release of this UI is not published yet.

```bash
pip install git+https://github.com/henols/firestarter_ui.git
firestarter-ui
```

The install pulls in the `firestarter` CLI from PyPI.

To work on the UI, refer to [DEVELOPMENT.md](DEVELOPMENT.md).

Report problems in the project tracker,
[henols/firestarter](https://github.com/henols/firestarter/issues). Documentation is on the
[wiki](https://github.com/henols/firestarter/wiki).
