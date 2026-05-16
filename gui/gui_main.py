#!/usr/bin/env python3
# gui/gui_main.py
"""
Точка входа графического приложения.

Ключевой инвариант: приложение не запускается без прав root.
Без этого оно всё равно не смогло бы подключиться к IPC-сокету (0600),
поэтому отказ производится сразу же, до создания окна Qt.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFont
from PyQt5.QtWidgets import QApplication, QMessageBox

# Позволяем импортировать daemon-модули (ipc_protocol)
_GUI_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _GUI_DIR.parent
sys.path.insert(0, str(_GUI_DIR))
sys.path.insert(0, str(_ROOT_DIR / "daemon"))

from styles import APP_STYLE  # noqa: E402
from views.main_window import MainWindow  # noqa: E402


APP_NAME = "Secure FS Guard"
APP_VERSION = "2.0"


def require_root() -> None:
    """Проверить, что процесс запущен от имени root; иначе отказать и выйти."""
    if os.geteuid() == 0:
        return

    # Qt минимально необходимый для показа QMessageBox
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)

    box = QMessageBox()
    box.setIcon(QMessageBox.Critical)
    box.setWindowTitle("Отказ в запуске — требуются root-права")
    box.setText("Требуются права администратора")
    box.setInformativeText(
        "Приложение управляет системной службой контроля целостности\n"
        "файловой системы и должно быть запущено от имени root.\n\n"
        "Запустите приложение одним из способов:\n"
        "  sudo python3 gui/gui_main.py\n"
        "  pkexec python3 gui/gui_main.py"
    )
    box.setStandardButtons(QMessageBox.Ok)
    box.exec_()
    sys.exit(1)


def main() -> int:
    require_root()

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setOrganizationName("Secure FS Guard")

    # Шрифт по умолчанию
    font = QFont("Segoe UI", 10)
    app.setFont(font)

    # Применяем стили
    app.setStyleSheet(APP_STYLE)

    window = MainWindow()
    window.show()
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
