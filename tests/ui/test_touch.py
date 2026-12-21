import pytest
from PySide6.QtWidgets import QWidget

from yubiui.ui.touch import TouchFeedback


@pytest.mark.parametrize(
    ("ok", "state", "duration"), [(True, "done", 2400), (False, "error", 3200)]
)
def test_commit_and_tag_share_popup(qtbot, ok, state, duration):
    owner = QWidget()
    qtbot.addWidget(owner)
    feedback = TouchFeedback(owner)
    feedback.watch(lambda: None)
    first = feedback.generation
    feedback._phase(first, "commit")
    qtbot.waitUntil(lambda: feedback.popup is not None, timeout=2500)
    popup = feedback.popup
    feedback._phase(first, "")
    assert popup.art.state == "checking" and popup.isVisible()
    feedback.watch(lambda: None, continuation=True)
    feedback._phase(feedback.generation, "tag")
    feedback._phase(first, "")
    assert feedback.popup is popup and popup.art.state == "touch"
    feedback.finish_signing(ok)
    assert popup.art.state == state and popup.isVisible()
    assert feedback.linger.isActive() and feedback.linger.interval() == duration
    feedback.linger.timeout.emit()
    assert feedback.popup is None and not popup.isVisible()
