# gui/views/integrity_view.py
"""
Представление "Файлы": список защищаемых файлов с текущим статусом.
"""

from __future__ import annotations

from typing import Dict, List

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QBrush, QColor
from PyQt5.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ipc_client import IPCClient


STATUS_TRUSTED = "Доверенный"
STATUS_PENDING = "Ожидает инициализации"
STATUS_NOT_FOUND = "Не найдено в хранилище"


class IntegrityView(QWidget):
    """Таблица файлов с их статусом."""

    COLUMNS = ("Файл", "Статус", "Размер", "Блоков", "Обновлён")

    def __init__(self, ipc_client: IPCClient) -> None:
        super().__init__()
        self.ipc_client = ipc_client
        self._build_ui()
        self.refresh()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        title = QLabel("Файлы под защитой")
        title.setProperty("role", "subtitle")
        layout.addWidget(title)

        # Фильтр и действия
        toolbar = QFrame()
        toolbar.setProperty("role", "card")
        toolbar_layout = QHBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(12, 8, 12, 8)

        toolbar_layout.addWidget(QLabel("Фильтр:"))

        self._filter_edit = QLineEdit()
        self._filter_edit.setPlaceholderText("Введите часть пути...")
        self._filter_edit.textChanged.connect(self._apply_filter)
        toolbar_layout.addWidget(self._filter_edit, stretch=1)

        self._btn_refresh = QPushButton("Обновить список")
        self._btn_refresh.clicked.connect(self.refresh)

        self._btn_check_all = QPushButton("Проверить все")
        self._btn_check_all.setProperty("role", "primary")
        self._btn_check_all.clicked.connect(self._check_all_files)

        self._btn_check_sel = QPushButton("Проверить выбранный")
        self._btn_check_sel.clicked.connect(self._check_selected_file)

        self._btn_restore = QPushButton("Восстановить выбранный")
        self._btn_restore.setProperty("role", "danger")
        self._btn_restore.clicked.connect(self._restore_selected_file)

        self._btn_restore_all = QPushButton("Восстановить все")
        self._btn_restore_all.setProperty("role", "danger")
        self._btn_restore_all.setToolTip(
            "Восстановить все защищаемые файлы из резервных копий\n"
            "(с сохранением исходных прав и владельца)"
        )
        self._btn_restore_all.clicked.connect(self._restore_all_files)

        toolbar_layout.addWidget(self._btn_refresh)
        toolbar_layout.addWidget(self._btn_check_all)
        toolbar_layout.addWidget(self._btn_check_sel)
        toolbar_layout.addWidget(self._btn_restore)
        toolbar_layout.addWidget(self._btn_restore_all)

        layout.addWidget(toolbar)

        # Таблица
        self._table = QTableWidget()
        self._table.setColumnCount(len(self.COLUMNS))
        self._table.setHorizontalHeaderLabels(self.COLUMNS)
        self._table.setEditTriggers(QTableWidget.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectRows)
        self._table.setSelectionMode(QTableWidget.SingleSelection)
        self._table.setAlternatingRowColors(True)
        self._table.verticalHeader().setVisible(False)

        header = self._table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        for i in range(1, len(self.COLUMNS)):
            header.setSectionResizeMode(i, QHeaderView.ResizeToContents)

        layout.addWidget(self._table, stretch=1)

        self._info_label = QLabel("—")
        self._info_label.setProperty("role", "caption")
        layout.addWidget(self._info_label)

    def refresh(self) -> None:
        if not self.ipc_client.is_connected():
            if not self.ipc_client.connect():
                self._info_label.setText("Нет связи со службой")
                return

        files_resp = self.ipc_client.get_files()
        if not files_resp.success:
            self._info_label.setText(f"Ошибка: {files_resp.error}")
            return

        data = files_resp.data or {}
        all_files: List[str] = list(data.get("files") or [])
        pending: set = set(data.get("pending") or [])

        self._table.setRowCount(0)
        for path in all_files:
            row = self._table.rowCount()
            self._table.insertRow(row)

            info_resp = self.ipc_client.get_file_info(path)
            info = info_resp.data if info_resp.success else {}
            info = info or {}

            is_pending = path in pending or bool(info.get("is_pending_init"))
            is_trusted = bool(info.get("is_trusted", True)) and not is_pending

            status_text = (
                STATUS_PENDING if is_pending
                else (STATUS_TRUSTED if is_trusted else "Недоверенный")
            )

            size_bytes = int(info.get("file_size", 0))
            size_str = self._format_size(size_bytes)

            blocks = info.get("blocks_count", "—")
            updated = info.get("updated_at", "") or ""
            if updated and "T" in updated:
                updated = updated.replace("T", " ")[:19]

            items = [
                QTableWidgetItem(path),
                QTableWidgetItem(status_text),
                QTableWidgetItem(size_str),
                QTableWidgetItem(str(blocks)),
                QTableWidgetItem(updated),
            ]
            for col, item in enumerate(items):
                if is_pending:
                    item.setForeground(QBrush(QColor("#ff9800")))
                self._table.setItem(row, col, item)

        trusted_count = len(all_files) - len(pending)
        self._info_label.setText(
            f"Всего: {len(all_files)} | Доверенных: {trusted_count} | "
            f"Ожидают инициализации: {len(pending)}"
        )
        self._apply_filter(self._filter_edit.text())

    def _apply_filter(self, query: str) -> None:
        query = query.strip().lower()
        for row in range(self._table.rowCount()):
            path_item = self._table.item(row, 0)
            if path_item is None:
                continue
            visible = (not query) or (query in path_item.text().lower())
            self._table.setRowHidden(row, not visible)

    def _selected_path(self) -> str:
        row = self._table.currentRow()
        if row < 0:
            return ""
        item = self._table.item(row, 0)
        return item.text() if item else ""

    def _check_selected_file(self) -> None:
        path = self._selected_path()
        if not path:
            QMessageBox.information(self, "Выбор", "Выберите файл в списке")
            return
        response = self.ipc_client.check_file(path)
        if not response.success:
            QMessageBox.warning(self, "Ошибка", response.error or "")
            return
        data = response.data or {}
        QMessageBox.information(
            self,
            "Результат проверки",
            f"Файл: {path}\n\n"
            f"Статус: {data.get('change_type', '—')}\n"
            f"Изменено блоков: {data.get('blocks_changed', 0)} из "
            f"{data.get('blocks_total', 0)}\n"
            f"Процент изменений: {data.get('change_percent', 0):.1f}%\n"
            f"Энтропия: {data.get('entropy', 0):.2f}\n\n"
            f"{data.get('message', '')}",
        )

    def _check_all_files(self) -> None:
        response = self.ipc_client.check_all_files()
        if not response.success:
            QMessageBox.warning(self, "Ошибка", response.error or "")
            return
        data = response.data or {}
        QMessageBox.information(
            self,
            "Проверка завершена",
            f"Проверено файлов: {data.get('total', 0)}\n"
            f"С отклонениями: {data.get('changed', 0)}",
        )
        self.refresh()

    def _restore_selected_file(self) -> None:
        path = self._selected_path()
        if not path:
            QMessageBox.information(self, "Выбор", "Выберите файл в списке")
            return
        answer = QMessageBox.question(
            self,
            "Подтверждение",
            f"Восстановить файл из резервной копии?\n\n{path}\n\n"
            "Текущее содержимое файла будет заменено.\n"
            "Исходные права и владелец будут сохранены.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        response = self.ipc_client.restore_file(path)
        if response.success:
            QMessageBox.information(self, "Готово", (response.data or {}).get(
                "message", "Файл восстановлен"
            ))
        else:
            QMessageBox.warning(self, "Ошибка", response.error or "")
        self.refresh()

    def _restore_all_files(self) -> None:
        total = self._table.rowCount()
        if total == 0:
            QMessageBox.information(self, "Список пуст",
                                    "В защите нет файлов для восстановления")
            return
        answer = QMessageBox.question(
            self,
            "Подтверждение массового восстановления",
            f"Восстановить ВСЕ {total} файл(ов) из резервных копий?\n\n"
            "Текущее содержимое всех защищаемых файлов будет заменено\n"
            "на эталонное. Исходные права и владелец будут сохранены.\n\n"
            "Эта операция может занять время.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        
        old_timeout = self.ipc_client.timeout
        self.ipc_client.timeout = 300
        try:
            response = self.ipc_client.restore_all_files()
        finally:
            self.ipc_client.timeout = old_timeout

        if not response.success:
            QMessageBox.warning(self, "Ошибка", response.error or "")
            return
        data = response.data or {}
        QMessageBox.information(
            self, "Восстановление завершено",
            f"Всего файлов:    {data.get('total', 0)}\n"
            f"Восстановлено:   {data.get('restored', 0)}\n"
            f"Пропущено:       {data.get('skipped', 0)}\n"
            f"Ошибок:          {data.get('errors', 0)}",
        )
        self.refresh()

    @staticmethod
    def _format_size(size_bytes: int) -> str:
        if size_bytes < 1024:
            return f"{size_bytes} Б"
        if size_bytes < 1024 * 1024:
            return f"{size_bytes / 1024:.1f} КБ"
        if size_bytes < 1024 * 1024 * 1024:
            return f"{size_bytes / (1024 * 1024):.1f} МБ"
        return f"{size_bytes / (1024 * 1024 * 1024):.2f} ГБ"
