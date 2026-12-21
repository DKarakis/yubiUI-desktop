"""Report only the scope of a potentially touch-gated hardware call."""

from contextlib import contextmanager
from contextvars import ContextVar

_listener = ContextVar("touch_listener", default=None)


def observe_touch(listener, work):
    token = _listener.set(listener)
    try:
        return work()
    finally:
        _listener.reset(token)


@contextmanager
def touch_phase(operation: str, enabled=True):
    listener = _listener.get() if enabled else None
    if listener:
        listener(operation)
    try:
        yield
    finally:
        if listener:
            listener("")
