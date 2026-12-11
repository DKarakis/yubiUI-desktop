"""Application language selection and Qt translator loading."""

import os
from pathlib import Path

from PySide6.QtCore import QLibraryInfo, QLocale, QSettings, QTranslator

LANGUAGE_SETTING = "ui/language"
LANGUAGE_CODES = ("system", "en", "tr")
SOURCE_LANGUAGE = "tr"
CATALOGS = {"en": "yubiui_en"}


def selected_language(settings: QSettings | None = None) -> str:
    """Return the persisted language choice, falling back to the system locale."""
    override = os.environ.get("YUBIUI_LANGUAGE")
    if override in LANGUAGE_CODES:
        return override
    settings = settings or QSettings("yubiUI", "yubiUI")
    value = settings.value(LANGUAGE_SETTING, "system")
    return value if value in LANGUAGE_CODES else "system"


def resolve_language(choice: str = "system") -> str:
    """Resolve a language choice to a supported locale code."""
    if choice != "system":
        return choice if choice in CATALOGS or choice == SOURCE_LANGUAGE else "en"
    system_code = QLocale.system().name().split("_", 1)[0].lower()
    if system_code in CATALOGS or system_code == SOURCE_LANGUAGE:
        return system_code
    return "en"


def translation_directory() -> Path:
    return Path(__file__).resolve().parents[1] / "assets" / "translations"


def install_translators(app, choice: str | None = None) -> str:
    """Install the application and Qt translators and return the active language."""
    previous = getattr(app, "_yubiui_translators", [])
    for translator in previous:
        app.removeTranslator(translator)

    language = resolve_language(choice or selected_language())
    translators = []
    if language != SOURCE_LANGUAGE:
        catalog = translation_directory() / f"{CATALOGS[language]}.qm"
        translator = QTranslator(app)
        if not translator.load(str(catalog)):
            raise RuntimeError(f"Translation catalog could not be loaded: {catalog}")
        app.installTranslator(translator)
        translators.append(translator)

    if language != "en":
        qt_translator = QTranslator(app)
        location = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
        if qt_translator.load(QLocale(language), "qtbase", "_", location):
            app.installTranslator(qt_translator)
            translators.append(qt_translator)

    app._yubiui_translators = translators
    return language
