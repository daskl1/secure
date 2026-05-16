# gui/views/main_window.py
"""
Главное окно приложения.
"""

from __future__ import annotations

from typing import Optional

from PyQt5.QtCore import Qt, QTimer, pyqtSlot
from PyQt5.QtGui import QColor, QPalette
from PyQt5.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStatusBar,
    QSystemTrayIcon,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ipc_client import IPCClient
from notification_listener import NotificationListener
from ipc_protocol import IPCCommand

from .integrity_view import IntegrityView
from .logs_view import LogsView
from .settings_view import SettingsView


MODE_LABELS = {
    "MONITOR": "Мониторинг",
    "INIT": "Инициализация",
    "UPDATE": "Обновление эталона",
    "EMERGENCY": "Защитного режим",
}

STATUS_ROLE_BY_MODE = {
    "MONITOR": "status-ok",
    "INIT": "status-warn",
    "UPDATE": "status-warn",
    "EMERGENCY": "status-danger",
}


class StatusCard(QFrame):
    """Карточка с крупным значением и подписью."""

    def __init__(self, title: str, value: str = "—") -> None:
        super().__init__()
        self.setProperty("role", "card")
        self.setMinimumHeight(92)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(4)

        self._title_label = QLabel(title)
        self._title_label.setProperty("role", "caption")

        self._value_label = QLabel(value)
        self._value_label.setStyleSheet("font-size: 26px; font-weight: 600;")

        layout.addWidget(self._title_label)
        layout.addWidget(self._value_label)
        layout.addStretch()

    def set_value(self, value: str, role: Optional[str] = None) -> None:
        self._value_label.setText(value)
        if role is not None:
            self._value_label.setProperty("role", role)
            # Обновляем стили
            self._value_label.style().unpolish(self._value_label)
            self._value_label.style().polish(self._value_label)


class MainWindow(QMainWindow):
    """Главное окно приложения."""

    REFRESH_INTERVAL_MS = 2000

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Secure FS Guard")
        self.setMinimumSize(1100, 720)
        self.resize(1280, 800)

        self.ipc_client = IPCClient()

        self._build_ui()
        self._connect_client()

        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(self.REFRESH_INTERVAL_MS)
        self._refresh_timer.timeout.connect(self.refresh_status)
        self._refresh_timer.start()

        self._notif_listener = NotificationListener()
        self._notif_listener.notification_received.connect(self._on_notification)
        self._notif_listener.connection_lost.connect(self._on_connection_lost)
        self._notif_listener.connection_restored.connect(self._on_connection_restored)
        self._notif_listener.start()

        self.refresh_status()

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)

        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(12, 12, 12, 6)
        main_layout.setSpacing(10)

        header = QLabel("Secure FS Guard — Контроль целостности ФС")
        header.setProperty("role", "title")
        main_layout.addWidget(header)

        self._emergency_banner = QLabel(
            "Внимание: активен защитный режим. "
            "Возможно обнаружение ransomware-атаки — проверьте логи."
        )
        self._emergency_banner.setProperty("role", "emergency-banner")
        self._emergency_banner.setAlignment(Qt.AlignCenter)
        self._emergency_banner.setVisible(False)
        main_layout.addWidget(self._emergency_banner)

        # Карточки статуса
        cards_layout = QGridLayout()
        cards_layout.setSpacing(10)

        self._card_mode = StatusCard("Режим работы")
        self._card_files = StatusCard("Защищено файлов")
        self._card_pending = StatusCard("Ожидают инициализации")
        self._card_violations = StatusCard("Нарушений зафиксировано")

        cards_layout.addWidget(self._card_mode, 0, 0)
        cards_layout.addWidget(self._card_files, 0, 1)
        cards_layout.addWidget(self._card_pending, 0, 2)
        cards_layout.addWidget(self._card_violations, 0, 3)

        main_layout.addLayout(cards_layout)

        # Панель управления режимами
        controls = QFrame()
        controls.setProperty("role", "card")
        controls_layout = QHBoxLayout(controls)
        controls_layout.setContentsMargins(12, 10, 12, 10)
        controls_layout.setSpacing(8)

        controls_layout.addWidget(QLabel("Управление:"))

        self._btn_init = QPushButton("Режим инициализации")
        self._btn_init.clicked.connect(self._toggle_init_mode)

        self._btn_update = QPushButton("Режим обновления")
        self._btn_update.clicked.connect(self._toggle_update_mode)

        self._btn_exit_emergency = QPushButton("Выйти из защитного режима")
        self._btn_exit_emergency.setProperty("role", "danger")
        self._btn_exit_emergency.clicked.connect(self._exit_emergency)
        self._btn_exit_emergency.setVisible(False)

        self._btn_refresh = QPushButton("Обновить")
        self._btn_refresh.clicked.connect(self.refresh_status)

        controls_layout.addWidget(self._btn_init)
        controls_layout.addWidget(self._btn_update)
        controls_layout.addWidget(self._btn_exit_emergency)
        controls_layout.addStretch()
        controls_layout.addWidget(self._btn_refresh)

        main_layout.addWidget(controls)

        # Вкладки
        self._tabs = QTabWidget()

        self._tab_overview = self._build_overview_tab()
        self._tab_integrity = IntegrityView(self.ipc_client)
        self._tab_settings = SettingsView(self.ipc_client)
        self._tab_logs = LogsView(self.ipc_client)

        self._tabs.addTab(self._tab_overview, "Обзор")
        self._tabs.addTab(self._tab_integrity, "Файлы")
        self._tabs.addTab(self._tab_settings, "Настройки")
        self._tabs.addTab(self._tab_logs, "Журнал")

        main_layout.addWidget(self._tabs, stretch=1)

        # Статусбар
        self._status_bar = QStatusBar()
        self._status_bar.showMessage("Подключение к службе...")
        self.setStatusBar(self._status_bar)

    def _build_overview_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        # Информационная панель
        info = QFrame()
        info.setProperty("role", "card")
        info_layout = QVBoxLayout(info)
        info_layout.setSpacing(6)

        title = QLabel("Статистика системы")
        title.setProperty("role", "subtitle")
        info_layout.addWidget(title)

        self._overview_stats = QLabel("Загрузка данных...")
        self._overview_stats.setWordWrap(True)
        self._overview_stats.setTextFormat(Qt.RichText)
        info_layout.addWidget(self._overview_stats)
        info_layout.addStretch()

        layout.addWidget(info)

        # Быстрые действия
        actions = QFrame()
        actions.setProperty("role", "card")
        actions_layout = QHBoxLayout(actions)
        actions_layout.setContentsMargins(12, 10, 12, 10)
        actions_layout.setSpacing(8)

        title2 = QLabel("Действия:")
        actions_layout.addWidget(title2)

        btn_init_baseline = QPushButton("Создать эталонное состояние")
        btn_init_baseline.setProperty("role", "primary")
        btn_init_baseline.clicked.connect(self._initialize_baseline)

        btn_check_all = QPushButton("Проверить все файлы")
        btn_check_all.clicked.connect(self._check_all_files)

        actions_layout.addWidget(btn_init_baseline)
        actions_layout.addWidget(btn_check_all)
        actions_layout.addStretch()

        layout.addWidget(actions)
        layout.addStretch(1)
        return widget


    def _connect_client(self) -> None:
        if not self.ipc_client.connect():
            QMessageBox.critical(
                self,
                "Нет связи со службой",
            )

    def refresh_status(self) -> None:
        if not self.ipc_client.is_connected():
            if not self.ipc_client.connect():
                self._status_bar.showMessage("Нет связи со службой", 0)
                self._card_mode.set_value("—")
                return

        response = self.ipc_client.get_status()
        if not response.success:
            self._status_bar.showMessage(f"Ошибка: {response.error}", 0)
            return

        data = response.data or {}
        mode = str(data.get("mode", "MONITOR"))
        mode_label = MODE_LABELS.get(mode, mode)
        role = STATUS_ROLE_BY_MODE.get(mode, "status-ok")

        self._card_mode.set_value(mode_label, role)
        self._card_files.set_value(str(data.get("protected_files", 0)))
        self._card_pending.set_value(str(data.get("pending_init_files", 0)))

        stats = data.get("statistics") or {}
        self._card_violations.set_value(str(stats.get("violations_detected", 0)))

        # Кнопки
        is_monitor = mode == "MONITOR"
        is_init = mode == "INIT"
        is_update = mode == "UPDATE"
        is_emergency = mode == "EMERGENCY"

        self._btn_init.setText(
            "Выйти из инициализации" if is_init else "Режим инициализации"
        )
        self._btn_init.setEnabled(is_monitor or is_init)

        self._btn_update.setText(
            "Выйти из обновления" if is_update else "Режим обновления"
        )
        self._btn_update.setEnabled(is_monitor or is_update)

        self._btn_exit_emergency.setVisible(is_emergency)
        self._emergency_banner.setVisible(is_emergency)

        # Обзорная статистика
        storage = data.get("storage") or {}
        monitoring = data.get("monitoring") or {}
        self._overview_stats.setText(self._format_overview(stats, storage, monitoring, data))

        self._status_bar.showMessage(
            f"Режим: {mode_label} | Служба работает (uid={data.get('daemon_uid', '?')})"
        )

    @staticmethod
    def _format_overview(stats: dict, storage: dict, monitoring: dict, data: dict) -> str:
        rows = [
            ("Проверок файлов выполнено", stats.get("files_checked", 0)),
            ("Нарушений обнаружено", stats.get("violations_detected", 0)),
            ("Файлов восстановлено", stats.get("files_restored", 0)),
            ("Ransomware-событий", stats.get("ransomware_detected", 0)),
            ("Всего файлов в защите", storage.get("total_files", 0)),
            ("Ожидают инициализации", storage.get("pending_init_files", 0)),
            ("Размер базы хэшей", f"{storage.get('db_size_bytes', 0) // 1024} КБ"),
            ("inotify", "включён" if monitoring.get("inotify_enabled") else "выключен"),
            (
                "Интервал периодической проверки",
                f"{monitoring.get('fallback_interval', 0)} сек",
            ),
        ]
        html = "<table cellpadding='4' cellspacing='0'>"
        for label, value in rows:
            html += (
                f"<tr><td style='color:#b0b3b8'>{label}</td>"
                f"<td style='padding-left:30px; font-weight:600'>{value}</td></tr>"
            )
        html += "</table>"
        return html


    def _toggle_init_mode(self) -> None:
        status = self.ipc_client.get_status()
        if not status.success:
            self._show_error("Нет связи со службой")
            return
        mode = (status.data or {}).get("mode", "MONITOR")
        if mode == "INIT":
            response = self.ipc_client.exit_init_mode()
        else:
            response = self.ipc_client.enter_init_mode()
        if not response.success:
            self._show_error(response.error)
        self.refresh_status()

    def _toggle_update_mode(self) -> None:
        status = self.ipc_client.get_status()
        if not status.success:
            self._show_error("Нет связи со службой")
            return
        mode = (status.data or {}).get("mode", "MONITOR")
        if mode == "UPDATE":
            response = self.ipc_client.exit_update_mode()
        else:
            response = self.ipc_client.enter_update_mode(timeout=300)
        if not response.success:
            self._show_error(response.error)
        self.refresh_status()

    def _exit_emergency(self) -> None:
        answer = QMessageBox.question(
            self,
            "Подтверждение",
            "Вы уверены, что хотите выйти из защитного режима?\n\n"
            "Перед выходом убедитесь, что угроза устранена и файлы восстановлены.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        response = self.ipc_client.exit_emergency_mode()
        if not response.success:
            self._show_error(response.error)
        self.refresh_status()

    def _initialize_baseline(self) -> None:
        answer = QMessageBox.question(
            self,
            "Инициализация эталона",
            "Перед началом инициализации система будет переведена в режим\n"
            "инициализации. Продолжить?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.Yes,
        )
        if answer != QMessageBox.Yes:
            return
        # Войти в режим инициализации (если нужно) и запустить
        status = self.ipc_client.get_status()
        mode = (status.data or {}).get("mode", "MONITOR") if status.success else "MONITOR"
        if mode != "INIT":
            r = self.ipc_client.enter_init_mode()
            if not r.success:
                self._show_error(r.error)
                return
        r = self.ipc_client.initialize_baseline()
        if r.success:
            QMessageBox.information(
                self, "Запущено",
                "Инициализация эталонного состояния запущена в фоновом режиме.\n"
                "Ход процесса отображается в журнале.",
            )
        else:
            self._show_error(r.error)
        self.refresh_status()

    def _check_all_files(self) -> None:
        response = self.ipc_client.check_all_files()
        if not response.success:
            self._show_error(response.error)
            return
        data = response.data or {}
        QMessageBox.information(
            self,
            "Проверка завершена",
            f"Проверено файлов: {data.get('total', 0)}\n"
            f"С изменениями: {data.get('changed', 0)}",
        )

    def _show_error(self, message: str) -> None:
        QMessageBox.warning(self, "Ошибка", message or "Неизвестная ошибка")

    @pyqtSlot(str, dict)
    def _on_notification(self, notif_type: str, data: dict) -> None:
        """
        Обработка push-уведомления от службы.
        """
        self.refresh_status()

        if notif_type == "violation_detected":
            path = data.get("file_path", "?")
            change = data.get("change_type", "?")
            self._status_bar.showMessage(
                f"Обнаружено нарушение: {path} ({change})", 10000,
            )
        elif notif_type == "ransomware_detected":
            files = data.get("files_affected", "?")
            window = data.get("time_window_seconds", "?")
            QMessageBox.critical(
                self,
                "Обнаружена атака",
                f"Система зафиксировала признаки массового шифрования файлов.\n\n"
                f"Затронуто файлов:    {files}\n"
                f"Окно обнаружения:    {window} сек\n"
                f"Средняя энтропия:    {data.get('avg_entropy', '?')}\n\n"
                f"Активирован защитный режим, файлы заблокированы.\n"
                f"Подробности — в журнале событий.",
            )
        elif notif_type == "initialization_complete":
            total = data.get("total_files", "?")
            self._status_bar.showMessage(
                f"Инициализация завершена. Обработано файлов: {total}", 10000,
            )

    @pyqtSlot()
    def _on_connection_lost(self) -> None:
        self._status_bar.showMessage("Связь со службой потеряна, переподключение...")

    @pyqtSlot()
    def _on_connection_restored(self) -> None:
        self._status_bar.showMessage("Связь со службой восстановлена", 5000)
        self.refresh_status()

    def closeEvent(self, event) -> None:  # noqa: N802
        self._refresh_timer.stop()
        self._notif_listener.stop()
        self.ipc_client.disconnect()
        event.accept()
