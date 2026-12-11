"""Device operations on a single-threaded pool.

All YubiKey I/O runs sequentially on one worker thread so concurrent operations
never share the PC/SC channel. Results return to the GUI thread through signals.
"""

import sys
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import (
    QCoreApplication,
    QObject,
    QRunnable,
    QThreadPool,
    QTimer,
    Signal,
)


class _Signals(QObject):
    finished = Signal(object)
    failed = Signal(str)


class _Job(QRunnable):
    def __init__(self, fn: Callable[[], Any]):
        super().__init__()
        self.fn = fn
        self.signals = _Signals()

    def run(self) -> None:
        try:
            result = self.fn()
        except Exception as exc:  # noqa: BLE001 - forward errors as text to the GUI
            self._emit(self.signals.failed, f"{type(exc).__name__}: {exc}")
        else:
            self._emit(self.signals.finished, result)

    @staticmethod
    def _emit(signal, *args) -> None:
        try:
            signal.emit(*args)
        except RuntimeError:
            pass  # The application is closing; no signal receiver remains.


_pool = QThreadPool()
_pool.setMaxThreadCount(1)
_active: set[_Job] = set()


def shutdown(
    timeout_ms: int = 5000, on_complete: Callable[[bool], None] | None = None
) -> None:
    """Monitor device work without blocking the GUI; report False on timeout."""
    elapsed = 0

    def check() -> None:
        nonlocal elapsed
        if not _active:
            if on_complete is not None:
                on_complete(True)
            return
        if elapsed >= timeout_ms:
            print(
                QCoreApplication.translate(
                    "Worker", "Devam eden cihaz işlemi kapanış süresini aştı."
                ),
                file=sys.stderr,
            )
            if on_complete is not None:
                on_complete(False)
            return
        elapsed += 100
        QTimer.singleShot(100, check)

    check()


def _default_error(message: str) -> None:
    print(message, file=sys.stderr)


def run_task(
    fn: Callable[[], Any],
    on_result: Callable[[Any], None] | None = None,
    on_error: Callable[[str], None] | None = None,
) -> None:
    """Run ``fn`` on the worker and invoke callbacks on the GUI thread."""
    job = _Job(fn)
    _active.add(job)

    def done(result: Any) -> None:
        _active.discard(job)
        if on_result is not None:
            on_result(result)

    def fail(message: str) -> None:
        _active.discard(job)
        (on_error or _default_error)(message)

    job.signals.finished.connect(done)
    job.signals.failed.connect(fail)
    _pool.start(job)
