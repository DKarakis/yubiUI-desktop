import pytest

from yubiui.core.touch import observe_touch, touch_phase


def test_nested_listeners_and_exception_cleanup():
    events = []
    inner = []

    def failing_work():
        with touch_phase("tag"):
            raise RuntimeError("expected")

    def work():
        with touch_phase("commit"):
            with pytest.raises(RuntimeError, match="expected"):
                observe_touch(inner.append, failing_work)
            with touch_phase("disabled", False):
                pass
            with touch_phase("verify"):
                pass
        return 42

    assert observe_touch(events.append, work) == 42
    with touch_phase("outside"):
        pass
    assert events == ["commit", "verify", "", ""]
    assert inner == ["tag", ""]
