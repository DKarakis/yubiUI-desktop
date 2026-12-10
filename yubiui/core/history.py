"""Secret ve kullanıcı metadata'sı içermeyen sınırlı işlem geçmişi."""

import json
from datetime import datetime, timezone

from PySide6.QtCore import QSettings


class HistoryStore:
    def __init__(self, settings: QSettings | None = None, limit: int = 200):
        self._settings = settings or QSettings("yubiUI", "yubiUI")
        self._limit = limit

    def events(self) -> list[dict]:
        raw = self._settings.value("history/events", "[]")
        try:
            events = json.loads(raw) if isinstance(raw, str) else []
        except (TypeError, ValueError):
            return []
        if not isinstance(events, list):
            return []
        return [event for event in events if isinstance(event, dict)]

    def record(self, page: str, action: str, succeeded: bool) -> None:
        events = self.events()
        events.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "page": page,
                "action": action,
                "status": "success" if succeeded else "failure",
            }
        )
        self._settings.setValue(
            "history/events",
            json.dumps(events[-self._limit :], ensure_ascii=False),
        )
        self._settings.sync()

    def clear(self) -> None:
        self._settings.remove("history/events")
        self._settings.sync()
