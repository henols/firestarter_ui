"""Keep every test off the real USB bus: no board is found, so no port is ever probed."""

import pytest


@pytest.fixture(autouse=True)
def _no_usb_boards(monkeypatch):
    from firestarter_ui import programmers

    monkeypatch.setattr(programmers, "discover", lambda: [])
