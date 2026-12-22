"""The firmware releases, read off the GUI thread: no port is opened.

``ReleaseCheck`` lists the releases of this host's line once. The window keeps the list: the
programmer panel marks a firmware that has an update, and the firmware dialog offers the
releases.

Beta firmware is offered only when the UI and the ``firestarter`` package are both betas
(``betas_allowed``). A stable UI offers only stable releases. A stable package refuses to install
a beta (``require_installable_release``), so a beta UI on a stable package offers none either.

What a beta is comes from the version (``is_beta``), the same test the package gate uses. The
GitHub pre-release flag of a release is never used: the releases are read with
``channel="all"`` and filtered here.
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QThread, Signal


def ui_version() -> str | None:
    """The version of this UI, from ``_version.py`` (setuptools-scm writes it at install and
    build time). None in a source checkout that was never installed."""
    try:
        from firestarter_ui._version import version
    except ImportError:
        return None
    return str(version)


def ui_is_beta() -> bool:
    """True when this UI is a beta: a bN or rcN tag, or a checkout between tags.

    A source checkout with no version file is a development build: a beta. A version that
    cannot be read is treated as stable, so beta firmware is not offered by mistake.
    """
    from packaging.version import InvalidVersion, Version

    version = ui_version()
    if version is None:
        return True
    try:
        return Version(version).is_prerelease
    except InvalidVersion:
        return False


def betas_allowed() -> bool:
    """True when this UI may install beta firmware: the UI and the package are both betas."""
    from firestarter import api

    return ui_is_beta() and api.default_release_channel() == "all"


def is_beta(version: str) -> bool:
    """True for a pre-release firmware version (bN, rcN), from the version, not the release flag.

    An unreadable version counts as a beta, so a stable UI does not offer it.
    """
    from packaging.version import InvalidVersion, Version

    try:
        return Version(version).is_prerelease
    except InvalidVersion:
        return True


class ReleaseCheck(QThread):
    checked = Signal(object)  # list[firestarter.api.ReleaseInfo], newest first
    failed = Signal(str)  # why the list could not be read

    def run(self) -> None:
        from firestarter_ui import worker

        try:
            releases = worker.make_session(None).releases(channel="all")  # filtered by is_beta
        except Exception as e:  # noqa: BLE001 - no network or no answer: no releases
            self.failed.emit(str(e) or type(e).__name__)
        else:
            self.checked.emit(list(releases or []))


def visible(releases: list[Any], betas: bool) -> list[Any]:
    """The releases to offer: the stable ones, and with ``betas`` the pre-releases too.

    Beta firmware is never offered when ``betas_allowed`` is False, whatever ``betas`` says.
    """
    betas = betas and betas_allowed()
    return [r for r in releases if betas or not is_beta(r["version"])]


def update_for(p: Any, releases: list[Any] | None, betas: bool) -> Any:
    """The release that updates the firmware of programmer ``p``, or None."""
    from firestarter import api

    if not releases or not p.fw_version or not p.fw_board:
        return None
    return api.newer_release(p.fw_version, visible(releases, betas), p.fw_board)
