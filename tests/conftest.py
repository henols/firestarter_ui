"""Keep every test off the real USB bus and the real programmer.

No board is found, so no port is probed, and every ``firestarter.api.Session`` the UI makes is
a ``FakeSession``. A test sets ``FakeSession.results`` / ``FakeSession.raises`` to steer it.
"""

import threading

import pytest


class FakeSession:
    """Stands in for ``firestarter.api.Session``: records each call, opens no port.

    ``results[method]`` is the value to return, ``raises[method]`` the exception to raise.
    A chip operation reports progress 0 %, 50 % and 100 %; it checks ``cancel`` after 50 %,
    and ``gate`` (if set) holds it there until a test lets it go on.
    """

    calls: list = []
    made: list = []  # every FakeSession made, in order
    results: dict = {}
    raises: dict = {}
    gate: threading.Event | None = None
    release_reads: list = []  # the keywords of each releases() call
    questions: list = []  # what update_firmware asks through confirm
    answers: list = []  # what confirm answered

    def __init__(self, port=None, db=None, verbose=False):
        self.port = port
        self.verbose = verbose
        FakeSession.made.append(self)

    def _call(self, method, *args, on_progress=None, cancel=None, on_notice=None, **kwargs):
        from firestarter.api import Notice, OperationCancelled, Progress

        FakeSession.calls.append((method, self.port, args, kwargs))
        if on_notice is not None:
            on_notice(Notice("warning", "test", f"{method} notice"))
        if on_progress is not None:
            on_progress(Progress(method, 0, 100))
            on_progress(Progress(method, 50, 100))
        if FakeSession.gate is not None:
            FakeSession.gate.wait(5)
        if cancel is not None and cancel.is_set():
            raise OperationCancelled(f"{method} cancelled")
        if on_progress is not None:
            on_progress(Progress(method, 100, 100))
        if method in FakeSession.raises:
            raise FakeSession.raises[method]
        return FakeSession.results.get(method)

    def identify(self):
        return self._call("identify")

    def read(self, chip, **kw):
        return self._call("read", chip, **kw)

    def write(self, chip, data, **kw):
        return self._call("write", chip, data, **kw)

    def verify(self, chip, data, **kw):
        return self._call("verify", chip, data, **kw)

    def blank_check(self, chip, **kw):
        return self._call("blank_check", chip, **kw)

    def chip_id(self, chip, **kw):
        return self._call("chip_id", chip, **kw)

    def erase(self, chip, **kw):
        return self._call("erase", chip, **kw)

    def ram_test(self, chip, **kw):
        return self._call("ram_test", chip, **kw)

    def hardware_config(self):
        return self._call("hardware_config")

    def set_hardware_config(self, **kw):
        return self._call("set_hardware_config", **kw)

    def calibrate(self, vcc_v):
        return self._call("calibrate", vcc_v)

    def reset_calibration(self, **kw):
        return self._call("reset_calibration", **kw)

    def read_voltage(self, rail, on_sample, *, cancel=None, timeout=None):
        """Sends a ``VoltageSample`` for each mV in ``results["read_voltage"]`` (default one
        12.0 V reading), then reads until ``cancel`` is set, as the real reading does."""
        from firestarter.api import VoltageSample

        FakeSession.calls.append(("read_voltage", self.port, (rail,), {}))
        if "read_voltage" in FakeSession.raises:
            raise FakeSession.raises["read_voltage"]
        for mv in FakeSession.results.get("read_voltage", [12000]):
            on_sample(VoltageSample(rail, mv, 5000))
        if cancel is not None:
            cancel.wait(5)

    def releases(self, **kw):
        """Not recorded in ``calls``: the window reads them in its own thread after a probe."""
        FakeSession.release_reads.append(kw)
        if "releases" in FakeSession.raises:
            raise FakeSession.raises["releases"]
        return FakeSession.results.get("releases", [])

    def update_firmware(self, **kw):
        """Asks ``questions`` through ``confirm`` first, as the API asks "Download avrdude?"."""
        FakeSession.answers += [kw["confirm"](q) for q in FakeSession.questions]
        return self._call("update_firmware", **kw)


@pytest.fixture(scope="session", autouse=True)
def _own_settings(tmp_path_factory):
    """Keep the window's QSettings (port, chip, log state) out of the user's real settings."""
    try:
        from PySide6.QtCore import QSettings
    except ImportError:
        return
    path = str(tmp_path_factory.mktemp("settings"))
    for fmt in (QSettings.NativeFormat, QSettings.IniFormat):
        QSettings.setPath(fmt, QSettings.UserScope, path)


@pytest.fixture(autouse=True)
def _no_hardware(monkeypatch):
    from firestarter_ui import programmers, worker

    monkeypatch.setattr(programmers, "discover", lambda: [])
    monkeypatch.setattr(worker, "make_session", FakeSession)
    FakeSession.calls = []
    FakeSession.made = []
    FakeSession.results = {}
    FakeSession.raises = {}
    FakeSession.gate = None
    FakeSession.release_reads = []
    FakeSession.questions = []
    FakeSession.answers = []


@pytest.fixture
def fake_session():
    return FakeSession
