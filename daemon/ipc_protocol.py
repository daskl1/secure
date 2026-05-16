# daemon/ipc_protocol.py
"""
Общий IPC-протокол для службы и GUI.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Optional

IPC_MAX_MESSAGE_SIZE: int = 10 * 1024 * 1024

DEFAULT_IPC_SOCKET: str = "/var/run/secure_fs_guard.sock"


class IPCCommand(Enum):
    """Набор команд IPC, поддерживаемых службой."""

    # Статус и статистика
    GET_STATUS = "get_status"
    GET_STATISTICS = "get_statistics"
    GET_LOGS = "get_logs"

    # Управление режимами работы
    ENTER_INIT_MODE = "enter_init_mode"
    EXIT_INIT_MODE = "exit_init_mode"
    ENTER_UPDATE_MODE = "enter_update_mode"
    EXIT_UPDATE_MODE = "exit_update_mode"
    EXIT_EMERGENCY_MODE = "exit_emergency_mode"

    # Управление защищаемыми путями
    ADD_PATH = "add_path"
    REMOVE_PATH = "remove_path"
    GET_PATHS = "get_paths"

    # Управление файлами в эталонном состоянии
    GET_FILES = "get_files"
    GET_FILE_INFO = "get_file_info"
    CHECK_FILE = "check_file"
    CHECK_ALL_FILES = "check_all_files"
    RESTORE_FILE = "restore_file"
    RESTORE_ALL_FILES = "restore_all_files"

    # Управление мониторингом
    START_MONITORING = "start_monitoring"
    STOP_MONITORING = "stop_monitoring"
    PAUSE_MONITORING = "pause_monitoring"
    RESUME_MONITORING = "resume_monitoring"

    # Инициализация эталонного состояния
    INITIALIZE_BASELINE = "initialize_baseline"
    INITIALIZE_PATH = "initialize_path"

    # Конфигурация
    GET_CONFIG = "get_config"
    UPDATE_CONFIG = "update_config"

    # Системные
    PING = "ping"
    SHUTDOWN = "shutdown"


@dataclass
class IPCResponse:
    """Ответ сервера на IPC-команду."""

    success: bool
    data: Any = None
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "data": self.data,
            "error": self.error,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "IPCResponse":
        return cls(
            success=bool(data.get("success", False)),
            data=data.get("data"),
            error=str(data.get("error", "")),
        )


@dataclass
class IPCRequest:
    """Запрос клиента к серверу."""

    command: str
    params: dict = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps({"command": self.command, "params": self.params}, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "IPCRequest":
        if "command" not in data:
            raise ValueError("В запросе отсутствует поле 'command'")
        return cls(command=str(data["command"]), params=dict(data.get("params") or {}))


SYSTEM_PATHS_BLACKLIST = (
    "/",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/run",
    "/boot",
    "/tmp",
    "/var/tmp",
    "/lost+found",
)
