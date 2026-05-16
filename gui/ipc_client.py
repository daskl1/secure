# gui/ipc_client.py
"""
IPC-клиент для GUI.
"""

from __future__ import annotations

import json
import socket
import struct
from typing import Any, Dict, List, Optional

from ipc_protocol import (
    DEFAULT_IPC_SOCKET,
    IPC_MAX_MESSAGE_SIZE,
    IPCCommand,
    IPCRequest,
    IPCResponse,
)


class IPCClientError(Exception):
    """Ошибка IPC-клиента."""


class IPCClient:
    """Клиент для обмена командами со службой."""

    DEFAULT_TIMEOUT: float = 10.0

    def __init__(
        self,
        socket_path: str = DEFAULT_IPC_SOCKET,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.socket_path = socket_path
        self.timeout = timeout
        self._socket: Optional[socket.socket] = None


    def connect(self) -> bool:
        try:
            self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._socket.settimeout(self.timeout)
            self._socket.connect(self.socket_path)
            return True
        except (FileNotFoundError, ConnectionRefusedError):
            self._socket = None
            return False
        except (PermissionError, OSError):
            self._socket = None
            return False

    def disconnect(self) -> None:
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None

    def is_connected(self) -> bool:
        return self._socket is not None

    def send_command(
        self, command: IPCCommand, params: Optional[Dict[str, Any]] = None
    ) -> IPCResponse:
        """Отправить команду и получить ответ."""
        if self._socket is None:
            if not self.connect():
                return IPCResponse(
                    success=False,
                    error="Не удалось подключиться к службе (сокет недоступен)",
                )
        assert self._socket is not None

        request = IPCRequest(command=command.value, params=params or {})
        try:
            payload = request.to_json().encode("utf-8")
            if len(payload) > IPC_MAX_MESSAGE_SIZE:
                return IPCResponse(success=False, error="Слишком большой запрос")
            self._socket.sendall(struct.pack("!I", len(payload)) + payload)
            for _ in range(64):  # ограничение, чтобы исключить бесконечный цикл
                length_data = self._recv_exact(4)
                if not length_data:
                    self.disconnect()
                    return IPCResponse(success=False, error="Сервер закрыл соединение")
                (resp_len,) = struct.unpack("!I", length_data)
                if resp_len == 0 or resp_len > IPC_MAX_MESSAGE_SIZE:
                    self.disconnect()
                    return IPCResponse(success=False, error="Некорректный размер ответа")

                raw = self._recv_exact(resp_len)
                if not raw:
                    self.disconnect()
                    return IPCResponse(success=False, error="Неполный ответ от сервера")

                response = IPCResponse.from_dict(json.loads(raw.decode("utf-8")))
                if self._is_notification(response):
                    self._handle_notification(response)
                    continue
                return response

            return IPCResponse(
                success=False,
                error="Слишком много уведомлений подряд — нет ответа от сервера",
            )
        except socket.timeout:
            return IPCResponse(success=False, error="Таймаут при обмене с сервером")
        except (OSError, json.JSONDecodeError) as exc:
            self.disconnect()
            return IPCResponse(success=False, error=f"Ошибка связи: {exc}")

    @staticmethod
    def _is_notification(response: IPCResponse) -> bool:
        """Проверить, является ли пришедший пакет асинхронным уведомлением."""
        return (
            isinstance(response.data, dict)
            and response.data.get("type") == "notification"
        )

    def _handle_notification(self, response: IPCResponse) -> None:
        """
        Обработать уведомление от сервера.
        """
        return

    def _recv_exact(self, length: int) -> Optional[bytes]:
        assert self._socket is not None
        data = b""
        while len(data) < length:
            try:
                chunk = self._socket.recv(length - len(data))
            except OSError:
                return None
            if not chunk:
                return None
            data += chunk
        return data


    def ping(self) -> bool:
        return self.send_command(IPCCommand.PING).success

    def get_status(self) -> IPCResponse:
        return self.send_command(IPCCommand.GET_STATUS)

    def get_statistics(self) -> IPCResponse:
        return self.send_command(IPCCommand.GET_STATISTICS)

    def get_logs(self, lines: int = 100) -> IPCResponse:
        return self.send_command(IPCCommand.GET_LOGS, {"lines": lines})

    # Режимы
    def enter_init_mode(self, admin_user: str = "root") -> IPCResponse:
        return self.send_command(IPCCommand.ENTER_INIT_MODE, {"admin_user": admin_user})

    def exit_init_mode(self, admin_user: str = "root") -> IPCResponse:
        return self.send_command(IPCCommand.EXIT_INIT_MODE, {"admin_user": admin_user})

    def enter_update_mode(self, admin_user: str = "root", timeout: int = 300) -> IPCResponse:
        return self.send_command(
            IPCCommand.ENTER_UPDATE_MODE,
            {"admin_user": admin_user, "timeout": timeout},
        )

    def exit_update_mode(self, admin_user: str = "root") -> IPCResponse:
        return self.send_command(IPCCommand.EXIT_UPDATE_MODE, {"admin_user": admin_user})

    def exit_emergency_mode(self, admin_user: str = "root") -> IPCResponse:
        return self.send_command(
            IPCCommand.EXIT_EMERGENCY_MODE, {"admin_user": admin_user}
        )

    # Пути
    def add_path(self, path: str, admin_user: str = "root") -> IPCResponse:
        return self.send_command(
            IPCCommand.ADD_PATH, {"path": path, "admin_user": admin_user}
        )

    def remove_path(self, path: str, admin_user: str = "root") -> IPCResponse:
        return self.send_command(
            IPCCommand.REMOVE_PATH, {"path": path, "admin_user": admin_user}
        )

    def get_paths(self) -> IPCResponse:
        return self.send_command(IPCCommand.GET_PATHS)

    # Файлы
    def get_files(self) -> IPCResponse:
        return self.send_command(IPCCommand.GET_FILES)

    def get_file_info(self, file_path: str) -> IPCResponse:
        return self.send_command(IPCCommand.GET_FILE_INFO, {"file_path": file_path})

    def check_file(self, file_path: str) -> IPCResponse:
        return self.send_command(IPCCommand.CHECK_FILE, {"file_path": file_path})

    def check_all_files(self) -> IPCResponse:
        return self.send_command(IPCCommand.CHECK_ALL_FILES)

    def restore_file(self, file_path: str) -> IPCResponse:
        return self.send_command(IPCCommand.RESTORE_FILE, {"file_path": file_path})

    def restore_all_files(self, admin_user: str = "root") -> IPCResponse:
        return self.send_command(
            IPCCommand.RESTORE_ALL_FILES, {"admin_user": admin_user}
        )

    # Мониторинг
    def pause_monitoring(self) -> IPCResponse:
        return self.send_command(IPCCommand.PAUSE_MONITORING)

    def resume_monitoring(self) -> IPCResponse:
        return self.send_command(IPCCommand.RESUME_MONITORING)

    # Инициализация
    def initialize_baseline(self) -> IPCResponse:
        return self.send_command(IPCCommand.INITIALIZE_BASELINE)

    def initialize_path(self, path: str) -> IPCResponse:
        return self.send_command(IPCCommand.INITIALIZE_PATH, {"path": path})

    # Конфигурация
    def get_config(self) -> IPCResponse:
        return self.send_command(IPCCommand.GET_CONFIG)

    def update_config(self, params: Dict[str, Any]) -> IPCResponse:
        return self.send_command(IPCCommand.UPDATE_CONFIG, params)

    # Контекстный менеджер
    def __enter__(self) -> "IPCClient":
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.disconnect()
