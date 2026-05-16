# gui/views/settings_view.py
"""
Настройки
"""

from __future__ import annotations

from typing import List

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from ipc_client import IPCClient
from ipc_protocol import SYSTEM_PATHS_BLACKLIST


class SettingsView(QWidget):
    """Настройки системы."""

    def __init__(self, ipc_client: IPCClient) -> None:
        super().__init__()
        self.ipc_client = ipc_client
        self._build_ui()
        self.refresh()
    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        # --- Защищаемые пути ---
        paths_group = QGroupBox("Защищаемые пути")
        paths_layout = QVBoxLayout(paths_group)
        paths_layout.setSpacing(8)

        self._paths_list = QListWidget()
        self._paths_list.setMinimumHeight(150)
        paths_layout.addWidget(self._paths_list)

        add_row = QHBoxLayout()
        self._path_edit = QLineEdit()
        self._path_edit.setPlaceholderText(
            "Путь к файлу или каталогу (например, /home/user/Documents/notes.txt)"
        )

        btn_browse_file = QPushButton("Файл...")
        btn_browse_file.setToolTip("Выбрать отдельный файл для защиты")
        btn_browse_file.clicked.connect(self._browse_file)

        btn_browse_dir = QPushButton("Папка...")
        btn_browse_dir.setToolTip("Выбрать каталог (защищаются все файлы внутри)")
        btn_browse_dir.clicked.connect(self._browse_directory)

        btn_add = QPushButton("Добавить")
        btn_add.setProperty("role", "primary")
        btn_add.clicked.connect(self._add_path)

        btn_remove = QPushButton("Удалить выбранный")
        btn_remove.setProperty("role", "danger")
        btn_remove.clicked.connect(self._remove_path)

        btn_init_path = QPushButton("Проинициализировать выбранный")
        btn_init_path.clicked.connect(self._initialize_selected_path)

        add_row.addWidget(self._path_edit, stretch=1)
        add_row.addWidget(btn_browse_file)
        add_row.addWidget(btn_browse_dir)
        add_row.addWidget(btn_add)
        paths_layout.addLayout(add_row)

        remove_row = QHBoxLayout()
        remove_row.addWidget(btn_init_path)
        remove_row.addStretch()
        remove_row.addWidget(btn_remove)
        paths_layout.addLayout(remove_row)

        hint = QLabel(
            "Поддерживаются glob-паттерны: /home/*/Documents. После добавления "
            "пути файлы помечаются как ожидающие инициализации — их нужно "
            "проинициализировать в режиме инициализации."
        )
        hint.setProperty("role", "caption")
        hint.setWordWrap(True)
        paths_layout.addWidget(hint)

        layout.addWidget(paths_group)

        # --- Параметры мониторинга ---
        monitoring_group = QGroupBox("Мониторинг")
        monitoring_form = QFormLayout(monitoring_group)

        self._fallback_spin = QSpinBox()
        self._fallback_spin.setRange(10, 3600)
        self._fallback_spin.setSuffix(" сек")

        self._inotify_check = QCheckBox("Использовать inotify для наблюдения в реальном времени")

        monitoring_form.addRow("Интервал периодической проверки:", self._fallback_spin)
        monitoring_form.addRow(self._inotify_check)

        layout.addWidget(monitoring_group)

        # --- Пороги обнаружения ransomware ---
        ransomware_group = QGroupBox("Пороги обнаружения ransomware")
        ransomware_form = QFormLayout(ransomware_group)

        self._rt_files = QSpinBox()
        self._rt_files.setRange(2, 1000)

        self._rt_window = QSpinBox()
        self._rt_window.setRange(1, 3600)
        self._rt_window.setSuffix(" сек")

        self._rt_percent = QSpinBox()
        self._rt_percent.setRange(1, 100)
        self._rt_percent.setSuffix(" %")

        self._rt_entropy = QDoubleSpinBox()
        self._rt_entropy.setRange(0.0, 8.0)
        self._rt_entropy.setSingleStep(0.1)
        self._rt_entropy.setDecimals(2)

        ransomware_form.addRow("Файлов во временном окне:", self._rt_files)
        ransomware_form.addRow("Ширина временного окна:", self._rt_window)
        ransomware_form.addRow("Порог изменения блоков:", self._rt_percent)
        ransomware_form.addRow("Порог энтропии (0..8):", self._rt_entropy)

        layout.addWidget(ransomware_group)

        # --- Кнопки действий ---
        buttons_row = QHBoxLayout()
        buttons_row.addStretch()

        self._btn_reload = QPushButton("Перечитать с сервера")
        self._btn_reload.clicked.connect(self.refresh)

        self._btn_save = QPushButton("Сохранить настройки")
        self._btn_save.setProperty("role", "primary")
        self._btn_save.clicked.connect(self._save_settings)

        buttons_row.addWidget(self._btn_reload)
        buttons_row.addWidget(self._btn_save)
        layout.addLayout(buttons_row)
        layout.addStretch()


    def refresh(self) -> None:
        if not self.ipc_client.is_connected():
            if not self.ipc_client.connect():
                return

        paths_resp = self.ipc_client.get_paths()
        self._paths_list.clear()
        if paths_resp.success:
            for p in (paths_resp.data or {}).get("paths", []):
                self._paths_list.addItem(QListWidgetItem(str(p)))

        config_resp = self.ipc_client.get_config()
        if not config_resp.success:
            return
        data = config_resp.data or {}
        self._fallback_spin.setValue(int(data.get("fallback_interval", 60)))
        self._inotify_check.setChecked(bool(data.get("use_inotify", True)))

        rt = data.get("ransomware_thresholds") or {}
        self._rt_files.setValue(int(rt.get("files_count", 10)))
        self._rt_window.setValue(int(rt.get("time_window", 10)))
        self._rt_percent.setValue(int(rt.get("block_change_percent", 70)))
        self._rt_entropy.setValue(float(rt.get("entropy_threshold", 7.5)))

    @staticmethod
    def _validate_path_locally(path: str) -> str:
        """Клиентская валидация. Возвращает сообщение об ошибке или пустую строку."""
        import os as _os

        if not path or not path.strip():
            return "Путь не может быть пустым"
        path = path.strip()
        if not _os.path.isabs(path):
            return "Требуется абсолютный путь (начинается с /)"

        normalized = _os.path.normpath(path)
        # Разрешаем glob
        if any(ch in path for ch in "*?["):
            # Проверяем корневую часть
            base = path.split("*", 1)[0].split("?", 1)[0].split("[", 1)[0]
            base = _os.path.normpath(base)
            for blocked in SYSTEM_PATHS_BLACKLIST:
                if blocked == "/":
                    continue
                if base == blocked or base.startswith(blocked + _os.sep):
                    return f"Путь находится внутри системной директории: {blocked}"
            return ""

        if normalized in SYSTEM_PATHS_BLACKLIST:
            return f"Нельзя защищать системный путь: {normalized}"
        for blocked in SYSTEM_PATHS_BLACKLIST:
            if blocked == "/":
                continue
            if normalized == blocked or normalized.startswith(blocked + _os.sep):
                return f"Путь находится внутри системной директории: {blocked}"

        if not _os.path.exists(normalized):
            return f"Путь не существует: {normalized}"
        return ""

    def _browse_file(self) -> None:
        """Выбрать отдельный файл."""
        start_dir = self._initial_browse_dir()
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Выберите файл для защиты",
            start_dir,
            "Все файлы (*)",
        )
        if path:
            self._path_edit.setText(path)

    def _browse_directory(self) -> None:
        """Выбрать каталог."""
        start_dir = self._initial_browse_dir()
        path = QFileDialog.getExistingDirectory(
            self,
            "Выберите каталог для защиты",
            start_dir,
            QFileDialog.ShowDirsOnly | QFileDialog.DontResolveSymlinks,
        )
        if path:
            self._path_edit.setText(path)

    @staticmethod
    def _initial_browse_dir() -> str:
        """Стартовый каталог для диалогов выбора."""
        # /root неудобен, /home — удобнее по умолчанию
        import os as _os
        for candidate in (_os.path.expanduser("~"), "/home", "/"):
            if _os.path.isdir(candidate) and candidate not in ("/root",):
                return candidate
        return "/"

    def _add_path(self) -> None:
        path = self._path_edit.text().strip()
        if not path:
            QMessageBox.information(self, "Ввод", "Введите путь или выберите через «Обзор»")
            return

        error = self._validate_path_locally(path)
        if error:
            QMessageBox.warning(self, "Невалидный путь", error)
            return

        response = self.ipc_client.add_path(path)
        if not response.success:
            QMessageBox.warning(self, "Ошибка", response.error or "Не удалось добавить путь")
            return

        data = response.data or {}
        pending = data.get("pending_files", 0)
        QMessageBox.information(
            self,
            "Путь добавлен",
            f"Путь успешно добавлен: {path}\n\n"
            f"Файлов помечено как ожидающие инициализации: {pending}\n\n"
            "Чтобы создать эталонное состояние, включите режим инициализации\n"
            "и нажмите «Проинициализировать выбранный».",
        )
        self._path_edit.clear()
        self.refresh()

    def _remove_path(self) -> None:
        item = self._paths_list.currentItem()
        if item is None:
            QMessageBox.information(self, "Выбор", "Выберите путь в списке")
            return
        path = item.text()
        answer = QMessageBox.question(
            self,
            "Подтверждение",
            f"Удалить путь из защиты?\n\n{path}\n\n"
            "Будет выполнено:\n"
            "  • снят флаг неизменяемости (chattr -i) с файлов;\n"
            "  • восстановлены обычные права на запись;\n"
            "  • удалены эталонные хэши и записи из базы.\n\n"
            "Сами файлы и резервные копии не удаляются.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        response = self.ipc_client.remove_path(path)
        if response.success:
            data = response.data or {}
            unblocked = data.get("files_unblocked", 0)
            removed = data.get("records_removed", 0)
            if unblocked > 0 or removed > 0:
                QMessageBox.information(
                    self, "Путь удалён",
                    f"Путь удалён: {path}\n\n"
                    f"Снято блокировок:        {unblocked}\n"
                    f"Удалено записей из БД:   {removed}",
                )
            self.refresh()
        else:
            QMessageBox.warning(self, "Ошибка", response.error or "")

    def _initialize_selected_path(self) -> None:
        item = self._paths_list.currentItem()
        if item is None:
            QMessageBox.information(self, "Выбор", "Выберите путь в списке")
            return
        path = item.text()
        # Войти в режим инициализации при необходимости
        status = self.ipc_client.get_status()
        mode = (status.data or {}).get("mode", "MONITOR") if status.success else "MONITOR"
        if mode != "INIT":
            answer = QMessageBox.question(
                self,
                "Режим инициализации",
                "Чтобы инициализировать путь, система должна быть в режиме\n"
                "инициализации. Переключить режим?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.Yes,
            )
            if answer != QMessageBox.Yes:
                return
            r = self.ipc_client.enter_init_mode()
            if not r.success:
                QMessageBox.warning(self, "Ошибка", r.error)
                return

        response = self.ipc_client.initialize_path(path)
        if response.success:
            QMessageBox.information(
                self,
                "Запущено",
                f"Инициализация запущена для: {path}\n"
                "Ход процесса отображается в журнале.",
            )
        else:
            QMessageBox.warning(self, "Ошибка", response.error or "")

    def _save_settings(self) -> None:
        params = {
            "admin_user": "root",
            "monitoring": {
                "fallback_interval": int(self._fallback_spin.value()),
                "use_inotify": bool(self._inotify_check.isChecked()),
            },
            "ransomware_thresholds": {
                "files_count": int(self._rt_files.value()),
                "time_window": int(self._rt_window.value()),
                "block_change_percent": int(self._rt_percent.value()),
                "entropy_threshold": float(self._rt_entropy.value()),
            },
        }
        response = self.ipc_client.update_config(params)
        if response.success:
            QMessageBox.information(
                self,
                "Сохранено",
                "Настройки применены. Изменённые параметры: "
                + ", ".join((response.data or {}).get("changes", [])),
            )
        else:
            QMessageBox.warning(self, "Ошибка", response.error or "")
