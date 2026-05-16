# daemon/logger.py
"""
Журнал событий безопасности.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime
from enum import Enum
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional


class EventType(Enum):
    """Типы событий."""

    SYSTEM_START = "SYSTEM_START"
    SYSTEM_STOP = "SYSTEM_STOP"
    INIT_MODE_ENABLED = "INIT_MODE_ENABLED"
    INIT_MODE_DISABLED = "INIT_MODE_DISABLED"
    UPDATE_MODE_ENABLED = "UPDATE_MODE_ENABLED"
    UPDATE_MODE_DISABLED = "UPDATE_MODE_DISABLED"
    FILE_ADDED = "FILE_ADDED"
    FILE_VERIFIED = "FILE_VERIFIED"
    FILE_MODIFIED_ALLOWED = "FILE_MODIFIED_ALLOWED"
    FILE_MODIFIED_UNAUTHORIZED = "FILE_MODIFIED_UNAUTHORIZED"
    FILE_RESTORED = "FILE_RESTORED"
    FILE_BLOCKED = "FILE_BLOCKED"
    FILE_PENDING_INIT = "FILE_PENDING_INIT"
    HASH_UPDATED = "HASH_UPDATED"
    BACKUP_CREATED = "BACKUP_CREATED"
    BACKUP_RESTORED = "BACKUP_RESTORED"
    RANSOMWARE_DETECTED = "RANSOMWARE_DETECTED"
    MASS_MODIFICATION_DETECTED = "MASS_MODIFICATION_DETECTED"
    EMERGENCY_MODE_ACTIVATED = "EMERGENCY_MODE_ACTIVATED"
    PROCESS_TERMINATED = "PROCESS_TERMINATED"
    CONFIG_CHANGED = "CONFIG_CHANGED"
    PATH_ADDED = "PATH_ADDED"
    PATH_REMOVED = "PATH_REMOVED"
    IPC_CONNECTED = "IPC_CONNECTED"
    IPC_DISCONNECTED = "IPC_DISCONNECTED"
    IPC_UNAUTHORIZED = "IPC_UNAUTHORIZED"
    ADMIN_ACTION = "ADMIN_ACTION"
    ERROR = "ERROR"
    WARNING = "WARNING"


class EventSeverity(Enum):
    """Уровень критичности события."""

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"
    EMERGENCY = "EMERGENCY"


class _SecureRotatingFileHandler(RotatingFileHandler):
    """RotatingFileHandler, который восстанавливает режим доступа после ротации."""

    def __init__(self, *args, file_mode: int = 0o600, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._file_mode = file_mode
        self._apply_mode()

    def doRollover(self) -> None:
        super().doRollover()
        self._apply_mode()

    def _apply_mode(self) -> None:
        try:
            if os.path.exists(self.baseFilename):
                os.chmod(self.baseFilename, self._file_mode)
        except OSError:
            pass


class SecurityLogger:
    """
    Журнал безопасности.
    """

    _LOGGER_NAME = "secure_fs_guard"

    def __init__(self, log_path: str = "/var/log/secure_fs_guard/system.log") -> None:
        self.log_path = log_path
        self._logger: logging.Logger = logging.getLogger(self._LOGGER_NAME)
        self._setup_logger()

    def _setup_logger(self) -> None:
        Path(os.path.dirname(self.log_path)).mkdir(parents=True, exist_ok=True, mode=0o700)

        self._logger.setLevel(logging.DEBUG)
        for h in list(self._logger.handlers):
            self._logger.removeHandler(h)

        file_handler = _SecureRotatingFileHandler(
            self.log_path,
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
            file_mode=0o600,
        )
        file_handler.setLevel(logging.DEBUG)

        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)

        formatter = logging.Formatter(
            "[%(asctime)s] [%(levelname)s] [%(event_type)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)

        self._logger.addHandler(file_handler)
        self._logger.addHandler(console_handler)
        self._logger.propagate = False

    def _log(
        self,
        event_type: EventType,
        severity: EventSeverity,
        message: str,
        **kwargs,
    ) -> None:
        extra = {"event_type": event_type.value, "severity": severity.value}
        if kwargs:
            details = " | ".join(f"{k}={v}" for k, v in kwargs.items())
            message = f"{message} | {details}"

        if severity == EventSeverity.INFO:
            self._logger.info(message, extra=extra)
        elif severity == EventSeverity.WARNING:
            self._logger.warning(message, extra=extra)
        elif severity == EventSeverity.CRITICAL:
            self._logger.critical(message, extra=extra)
        elif severity == EventSeverity.EMERGENCY:
            self._logger.critical(f"[EMERGENCY] {message}", extra=extra)


    def system_start(self) -> None:
        self._log(EventType.SYSTEM_START, EventSeverity.INFO,
                  "Система контроля целостности запущена")

    def system_stop(self) -> None:
        self._log(EventType.SYSTEM_STOP, EventSeverity.INFO,
                  "Система контроля целостности остановлена")


    def init_mode_enabled(self, admin: str = "system") -> None:
        self._log(EventType.INIT_MODE_ENABLED, EventSeverity.WARNING,
                  "Режим инициализации включён", admin=admin)

    def init_mode_disabled(self) -> None:
        self._log(EventType.INIT_MODE_DISABLED, EventSeverity.INFO,
                  "Режим инициализации выключен")

    def update_mode_enabled(self, admin: str = "system", timeout: int = 0) -> None:
        self._log(EventType.UPDATE_MODE_ENABLED, EventSeverity.WARNING,
                  "Режим обновления включён", admin=admin, timeout_sec=timeout)

    def update_mode_disabled(self) -> None:
        self._log(EventType.UPDATE_MODE_DISABLED, EventSeverity.INFO,
                  "Режим обновления выключен")


    def file_added(self, file_path: str, blocks_count: int) -> None:
        self._log(EventType.FILE_ADDED, EventSeverity.INFO,
                  "Файл добавлен в доверенное состояние",
                  path=file_path, blocks=blocks_count)

    def file_pending_init(self, path: str, files_count: int) -> None:
        self._log(EventType.FILE_PENDING_INIT, EventSeverity.WARNING,
                  "Путь добавлен, требуется инициализация",
                  path=path, files=files_count)

    def file_verified(self, file_path: str) -> None:
        self._log(EventType.FILE_VERIFIED, EventSeverity.INFO,
                  "Целостность подтверждена", path=file_path)

    def file_modified_allowed(self, file_path: str, blocks_changed: int) -> None:
        self._log(EventType.FILE_MODIFIED_ALLOWED, EventSeverity.INFO,
                  "Допустимое изменение файла",
                  path=file_path, blocks_changed=blocks_changed)

    def file_modified_unauthorized(
        self, file_path: str, blocks_changed: int, total_blocks: int
    ) -> None:
        change_percent = (
            (blocks_changed / total_blocks * 100) if total_blocks else 0.0
        )
        self._log(EventType.FILE_MODIFIED_UNAUTHORIZED, EventSeverity.CRITICAL,
                  "НЕСАНКЦИОНИРОВАННОЕ ИЗМЕНЕНИЕ",
                  path=file_path,
                  blocks_changed=blocks_changed,
                  total_blocks=total_blocks,
                  change_percent=f"{change_percent:.1f}%")

    def file_restored(self, file_path: str, method: str = "backup") -> None:
        self._log(EventType.FILE_RESTORED, EventSeverity.WARNING,
                  "Файл восстановлен", path=file_path, method=method)

    def file_blocked(self, file_path: str) -> None:
        self._log(EventType.FILE_BLOCKED, EventSeverity.CRITICAL,
                  "Файл заблокирован", path=file_path)

    def hash_updated(self, file_path: str, blocks_count: int) -> None:
        self._log(EventType.HASH_UPDATED, EventSeverity.INFO,
                  "Эталонные хэши обновлены",
                  path=file_path, blocks=blocks_count)

    def backup_created(self, file_path: str, backup_path: str) -> None:
        self._log(EventType.BACKUP_CREATED, EventSeverity.INFO,
                  "Резервная копия создана",
                  original=file_path, backup=backup_path)

    def backup_restored(self, file_path: str, backup_path: str) -> None:
        self._log(EventType.BACKUP_RESTORED, EventSeverity.WARNING,
                  "Восстановление из резервной копии",
                  original=file_path, backup=backup_path)

    def ransomware_detected(
        self, affected_files: int, time_window: float, avg_entropy: float = 0.0
    ) -> None:
        self._log(EventType.RANSOMWARE_DETECTED, EventSeverity.EMERGENCY,
                  "ОБНАРУЖЕНА АТАКА RANSOMWARE",
                  affected_files=affected_files,
                  time_window_sec=f"{time_window:.2f}",
                  avg_entropy=f"{avg_entropy:.2f}")

    def mass_modification_detected(self, files_count: int, time_window: float) -> None:
        self._log(EventType.MASS_MODIFICATION_DETECTED, EventSeverity.CRITICAL,
                  "Массовая модификация файлов",
                  files_count=files_count,
                  time_window_sec=f"{time_window:.2f}")

    def emergency_mode_activated(self, reason: str) -> None:
        self._log(EventType.EMERGENCY_MODE_ACTIVATED, EventSeverity.EMERGENCY,
                  f"Защитный режим активирован: {reason}")

    def process_terminated(self, pid: int, process_name: str, reason: str) -> None:
        self._log(EventType.PROCESS_TERMINATED, EventSeverity.CRITICAL,
                  "Процесс принудительно завершён",
                  pid=pid, process=process_name, reason=reason)


    def config_changed(self, admin: str = "system", changes: str = "") -> None:
        self._log(EventType.CONFIG_CHANGED, EventSeverity.WARNING,
                  "Конфигурация изменена", admin=admin, changes=changes)

    def path_added(self, path: str, admin: str = "system") -> None:
        self._log(EventType.PATH_ADDED, EventSeverity.INFO,
                  "Добавлен защищаемый путь", path=path, admin=admin)

    def path_removed(self, path: str, admin: str = "system") -> None:
        self._log(EventType.PATH_REMOVED, EventSeverity.WARNING,
                  "Удалён защищаемый путь", path=path, admin=admin)

    def ipc_connected(self, client_info: str = "") -> None:
        self._log(EventType.IPC_CONNECTED, EventSeverity.INFO,
                  "Клиент подключён", client=client_info)

    def ipc_disconnected(self, client_info: str = "") -> None:
        self._log(EventType.IPC_DISCONNECTED, EventSeverity.INFO,
                  "Клиент отключён", client=client_info)

    def ipc_unauthorized(self, client_info: str = "") -> None:
        self._log(EventType.IPC_UNAUTHORIZED, EventSeverity.CRITICAL,
                  "Отказ в подключении (нет root-прав)", client=client_info)

    def admin_action(self, action: str, admin: str = "system", details: str = "") -> None:
        self._log(EventType.ADMIN_ACTION, EventSeverity.INFO,
                  f"Действие администратора: {action}",
                  admin=admin, details=details)


    def error(self, message: str, **kwargs) -> None:
        self._log(EventType.ERROR, EventSeverity.CRITICAL,
                  f"Ошибка: {message}", **kwargs)

    def warning(self, message: str, **kwargs) -> None:
        self._log(EventType.WARNING, EventSeverity.WARNING,
                  f"Предупреждение: {message}", **kwargs)


    def get_recent_logs(self, lines: int = 100) -> list[str]:
        """Получить последние строки из файла лога."""
        try:
            if not os.path.exists(self.log_path):
                return []
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as fh:
                all_lines = fh.readlines()
            return all_lines[-lines:] if len(all_lines) > lines else all_lines
        except OSError as exc:
            return [f"Ошибка чтения лога: {exc}\n"]
