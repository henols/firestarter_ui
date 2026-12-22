"""The firmware releases, read off the GUI thread: no port is opened.

``ReleaseCheck`` lists every release of this host's line (stable and beta) once. The window keeps
the list: the programmer panel marks a firmware that has an update, and the firmware dialog
offers the releases.
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QThread, Signal


class ReleaseCheck(QThread):
    checked = Signal(object)  # list[firestarter.api.ReleaseInfo], newest first
    failed = Signal(str)  # why the list could not be read

    def run(self) -> None:
        from firestarter_ui import worker

        try:
            releases = worker.make_session(None).releases(channel="all")
        except Exception as e:  # noqa: BLE001 - no network or no answer: no releases
            self.failed.emit(str(e) or type(e).__name__)
        else:
            self.checked.emit(list(releases or []))


def visible(releases: list[Any], betas: bool) -> list[Any]:
    """The releases to offer: the stable ones, and with ``betas`` the pre-releases too."""
    return [r for r in releases if betas or r["channel"] == "stable"]


def update_for(p: Any, releases: list[Any] | None, betas: bool) -> Any:
    """The release that updates the firmware of programmer ``p``, or None."""
    from firestarter import api

    if not releases or not p.fw_version or not p.fw_board:
        return None
    return api.newer_release(p.fw_version, visible(releases, betas), p.fw_board)
