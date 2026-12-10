"""Tek iş parçacıklı havuzda cihaz işlemleri.

Tüm YubiKey I/O'su tek bir worker thread'inde sırayla çalışır; böylece PC/SC
kanalı asla eşzamanlı iki işlem tarafından paylaşılmaz. Sonuçlar sinyaller
üzerinden GUI thread'ine döner.
"""

import sys
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QRunnable, QThreadPool, QTimer, Signal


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
        except Exception as exc:  # noqa: BLE001 - hata GUI'ye metin olarak iletilir
            self._emit(self.signals.failed, f"{type(exc).__name__}: {exc}")
        else:
            self._emit(self.signals.finished, result)

    @staticmethod
    def _emit(signal, *args) -> None:
        try:
            signal.emit(*args)
        except RuntimeError:
            pass  # uygulama kapanıyor; sinyali alacak nesne kalmadı


_pool = QThreadPool()
_pool.setMaxThreadCount(1)
_active: set[_Job] = set()


def shutdown(
    timeout_ms: int = 5000, on_complete: Callable[[bool], None] | None = None
) -> None:
    """Cihaz işlerini GUI thread'ini bekletmeden izle; süresi dolarsa False bildir."""
    elapsed = 0

    def check() -> None:
        nonlocal elapsed
        if not _active:
            if on_complete is not None:
                on_complete(True)
            return
        if elapsed >= timeout_ms:
            print("Devam eden cihaz işlemi kapanış süresini aştı.", file=sys.stderr)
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
    """fn()'i worker thread'de çalıştır; geri çağrılar GUI thread'inde tetiklenir."""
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
