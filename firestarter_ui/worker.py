"""Runs one firestarter operation off the GUI thread, through ``firestarter.api``.

The worker makes a ``Session`` on the chosen port, calls the operation, and sends the
progress, the notices and the typed result (or the typed exception) to the GUI as signals.
Nothing here reads the package log.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, Qt, QThread, Signal

# (session, on_progress, on_notice, cancel) -> result
Operation = Callable[[Any, Callable[[Any], None], Callable[[Any], None], threading.Event], Any]


def make_session(port: str | None, db: Any = None, verbose: bool = False) -> Any:
    """A ``firestarter.api.Session`` on ``port``. Tests replace this function.

    With ``verbose`` the firmware sends its detail messages (the log's Debug mode).
    """
    from firestarter.api import Session

    return Session(port, db=db, verbose=verbose)


class OperationWorker(QThread):
    progress = Signal(int)  # percent
    notice = Signal(str, str)  # level ("info" / "warn"), text
    succeeded = Signal(object)  # the result of the operation
    failed = Signal(object)  # the exception
    cancelled = Signal()

    def __init__(
        self,
        name: str,
        op: Operation,
        port: str | None,
        db: Any = None,
        parent=None,
        *,
        verbose: bool = False,
    ):
        super().__init__(parent)
        self.name = name
        self._op = op
        self._port = port
        self._db = db
        self._verbose = verbose
        self._cancel = threading.Event()

    def cancel(self) -> None:
        """Ask the operation to stop. It stops at its next progress step."""
        self._cancel.set()

    def is_cancelling(self) -> bool:
        return self._cancel.is_set()

    def _on_progress(self, p: Any) -> None:
        self.progress.emit(int(p.fraction * 100))

    def _on_notice(self, n: Any) -> None:
        self.notice.emit("warn" if n.level == "warning" else "info", n.text)

    def run(self) -> None:
        from firestarter.api import OperationCancelled

        try:
            session = make_session(self._port, self._db, self._verbose)
            result = self._op(session, self._on_progress, self._on_notice, self._cancel)
        except OperationCancelled:
            self.cancelled.emit()
        except Exception as e:  # noqa: BLE001 - every failure goes to the GUI, typed
            self.failed.emit(e)
        else:
            self.succeeded.emit(result)


class Asker(QObject):
    """A ``confirm(question) -> bool`` for the API that a worker thread can call.

    The question is answered by ``answer(question)`` in the thread of this object (the GUI
    thread); the worker waits for the answer. Make it in the GUI thread.
    """

    _asked = Signal(str)

    def __init__(self, answer: Callable[[str], bool], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._answer_fn = answer
        self._reply = False
        self._asked.connect(self._answer, Qt.BlockingQueuedConnection)

    def _answer(self, question: str) -> None:
        self._reply = bool(self._answer_fn(question))

    def __call__(self, question: str) -> bool:
        if QThread.currentThread() is self.thread():
            return bool(self._answer_fn(question))  # a blocking signal to itself would hang
        self._reply = False
        self._asked.emit(question)
        return self._reply
