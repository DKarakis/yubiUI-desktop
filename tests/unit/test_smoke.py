from unittest.mock import Mock

import pytest

import smoke_test


@pytest.mark.parametrize(
    ("failure", "previous", "expected"),
    [("shutdown", 0, 1), ("clipboard", 0, 1), ("", 1, 1), ("", 0, 0)],
)
def test_shutdown_always_quits(failure, previous, expected):
    app, window = Mock(), Mock()
    if failure == "shutdown":
        window.shutdown.side_effect = RuntimeError("simulated")
    app.clipboard.return_value.text.return_value = (
        "synthetic" if failure == "clipboard" else ""
    )
    assert smoke_test.finish_smoke(app, window, previous) == expected
    app.quit.assert_called_once_with()
