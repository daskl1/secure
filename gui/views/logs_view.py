# gui/views/logs_view.py
"""
Представление "Журнал": отображает последние события службы.
"""

from __future__ import annotations

from typing import List

from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtGui import QColor, QTextCharFormat, QTextCursor
from PyQt5.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSpinBox,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ipc_client import IPCClient


# Цветовая кодировка уровней
LEVEL_COLORS = {
    "INFO": QColor("#8ab4f8"),
    "WARNING": QColor("#ffb74d"),
    "CRITICAL": QColor("#ef5350"),
    "ERROR": QColor("#ef5350"),
    "EMERGENCY": QColor("#ff1744"),
}

LEVEL_CHOICES = ("Все", "INFO", "WARNING", "CRITICAL", "EMERGENCY")


class LogsView(QWidget):
    """Представление журнала событий."""

    MIN_INTERVAL_SEC = 2
    MAX_INTERVAL_SEC = 300
    DEFAULT_INTERVAL_SEC = 5

    def __init__(self, ipc_client: IPCClient) -> None:
        super().__init__()
        self.ipc_client = ipc_client

        self._auto_timer = QTimer(self)
        self._auto_timer.timeout.connect(self.refresh)

        self._build_ui()
        self.refresh()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        title = QLabel("Журнал событий")
        title.setProperty("role", "subtitle")
        layout.addWidget(title)

        # Панель управления
        controls = QFrame()
        controls.setProperty("role", "card")
        controls_layout = QHBoxLayout(controls)
        controls_layout.setContentsMargins(12, 8, 12, 8)

        controls_layout.addWidget(QLabel("Строк:"))
        self._lines_spin = QSpinBox()
        self._lines_spin.setRange(50, 10000)
        self._lines_spin.setValue(200)
        self._lines_spin.setSingleStep(50)
        controls_layout.addWidget(self._lines_spin)

        controls_layout.addWidget(QLabel("Уровень:"))
        self._level_combo = QComboBox()
        self._level_combo.addItems(LEVEL_CHOICES)
        self._level_combo.currentIndexChanged.connect(self._rerender)
        controls_layout.addWidget(self._level_combo)

        self._auto_refresh_check = QCheckBox("Авто-обновление")
        self._auto_refresh_check.stateChanged.connect(self._toggle_auto_refresh)
        controls_layout.addWidget(self._auto_refresh_check)

        controls_layout.addWidget(QLabel("каждые"))
        self._interval_spin = QSpinBox()
        self._interval_spin.setRange(self.MIN_INTERVAL_SEC, self.MAX_INTERVAL_SEC)
        self._interval_spin.setValue(self.DEFAULT_INTERVAL_SEC)
        self._interval_spin.setSuffix(" сек")
        self._interval_spin.valueChanged.connect(self._on_interval_changed)
        controls_layout.addWidget(self._interval_spin)

        controls_layout.addStretch()

        btn_clear = QPushButton("Очистить вид")
        btn_clear.clicked.connect(self._clear_view)

        btn_refresh = QPushButton("Обновить")
        btn_refresh.setProperty("role", "primary")
        btn_refresh.clicked.connect(self.refresh)

        controls_layout.addWidget(btn_clear)
        controls_layout.addWidget(btn_refresh)

        layout.addWidget(controls)

        # Текстовое поле журнала
        self._log_text = QTextEdit()
        self._log_text.setReadOnly(True)
        self._log_text.setStyleSheet(
            "QTextEdit { font-family: 'JetBrains Mono', 'Consolas', 'Monaco', "
            "'DejaVu Sans Mono', monospace; font-size: 12px; }"
        )
        layout.addWidget(self._log_text, stretch=1)

        # Подпись внизу
        self._status_label = QLabel("—")
        self._status_label.setProperty("role", "caption")
        layout.addWidget(self._status_label)

        self._cached_lines: List[str] = []

    def _toggle_auto_refresh(self) -> None:
        if self._auto_refresh_check.isChecked():
            self._auto_timer.start(self._interval_spin.value() * 1000)
        else:
            self._auto_timer.stop()

    def _on_interval_changed(self, value: int) -> None:
        if self._auto_timer.isActive():
            self._auto_timer.start(value * 1000)

    def refresh(self) -> None:
        if not self.ipc_client.is_connected():
            if not self.ipc_client.connect():
                self._status_label.setText("Нет связи со службой")
                return

        response = self.ipc_client.get_logs(self._lines_spin.value())
        if not response.success:
            self._status_label.setText(f"Ошибка: {response.error}")
            return

        data = response.data or {}
        self._cached_lines = [
            line.rstrip("\n") for line in (data.get("logs") or [])
        ]
        self._rerender()

    def _rerender(self) -> None:
        selected_level = self._level_combo.currentText()
        filtered = self._filter_by_level(self._cached_lines, selected_level)

        self._log_text.clear()
        cursor = self._log_text.textCursor()
        for line in filtered:
            color = self._pick_color(line)
            fmt = QTextCharFormat()
            if color is not None:
                fmt.setForeground(color)
            cursor.insertText(line + "\n", fmt)

        self._log_text.moveCursor(QTextCursor.End)
        self._status_label.setText(
            f"Показано строк: {len(filtered)} из {len(self._cached_lines)}"
        )

    @staticmethod
    def _filter_by_level(lines: List[str], level: str) -> List[str]:
        if level == "Все":
            return lines
        if level == "CRITICAL":
            needles = ("[CRITICAL]", "[EMERGENCY]", "[ERROR]")
        elif level == "EMERGENCY":
            needles = ("[EMERGENCY]",)
        else:
            needles = (f"[{level}]",)
        return [line for line in lines if any(n in line for n in needles)]

    @staticmethod
    def _pick_color(line: str):
        for level, color in LEVEL_COLORS.items():
            if f"[{level}]" in line:
                return color
        return None

    def _clear_view(self) -> None:
        self._log_text.clear()
        self._status_label.setText("Вид очищен. Нажмите «Обновить» для загрузки.")
