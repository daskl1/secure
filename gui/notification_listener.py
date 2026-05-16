# gui/notification_listener.py
"""
Слушатель broadcast-уведомлений от службы.
"""

from __future__ import annotations

import json
import socket
import struct
import threading
import time
from typing import Optional

from PyQt5.QtCore import QObject, pyqtSignal

from ipc_protocol import (
    DEFAULT_IPC_SOCKET,
    IPC_MAX_MESSAGE_SIZE,
    IPCCommand,
    IPCRequest,
    IPCResponse,
)


class NotificationListener(QObject):
    """
    Поток-слушатель push-уведомлений от службы.
    """

    notification_received = pyqtSignal(str, dict)
    connection_lost = pyqtSignal()
    connection_restored = pyqtSignal()

    RECONNECT_INTERVAL_SEC: float = 3.0
    SOCKET_TIMEOUT_SEC: float = 1.0

    def __init__(self, socket_path: str = DEFAULT_IPC_SOCKET) -> None:
        super().__init__()
        self.socket_path = socket_path
        self._running = False
        self._socket: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._was_connected = False

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._run, daemon=True, name="NotificationListener",
        )
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        self._close_socket()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2)

    def _close_socket(self) -> None:
        if self._socket is not None:
            try:
                self._socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None

    def _run(self) -> None:
        while self._running:
            try:
                if not self._connect():
                    if self._was_connected:
                        self._was_connected = False
                        self.connection_lost.emit()
                    time.sleep(self.RECONNECT_INTERVAL_SEC)
                    continue

                if not self._was_connected:
                    self._was_connected = True
                    self.connection_restored.emit()

                self._listen_loop()
            except Exception:
                self._close_socket()
                if self._was_connected:
                    self._was_connected = False
                    self.connection_lost.emit()
                time.sleep(self.RECONNECT_INTERVAL_SEC)

    def _connect(self) -> bool:
        try:
            self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._socket.settimeout(5.0)
            self._socket.connect(self.socket_path)
            request = IPCRequest(command=IPCCommand.PING.value, params={})
            payload = request.to_json().encode("utf-8")
            self._socket.sendall(struct.pack("!I", len(payload)) + payload)
            length_data = self._recv_exact(4)
            if not length_data:
                self._close_socket()
                return False
            (resp_len,) = struct.unpack("!I", length_data)
            if resp_len == 0 or resp_len > IPC_MAX_MESSAGE_SIZE:
                self._close_socket()
                return False
            raw = self._recv_exact(resp_len)
            if not raw:
                self._close_socket()
                return False
            self._socket.settimeout(self.SOCKET_TIMEOUT_SEC)
            return True
        except (FileNotFoundError, ConnectionRefusedError, PermissionError, OSError):
            self._close_socket()
            return False

    def _listen_loop(self) -> None:
        assert self._socket is not None
        while self._running:
            try:
                length_data = self._recv_exact(4)
            except socket.timeout:
                continue
            if not length_data:
                self._close_socket()
                if self._was_connected:
                    self._was_connected = False
                    self.connection_lost.emit()
                return

            (msg_len,) = struct.unpack("!I", length_data)
            if msg_len == 0 or msg_len > IPC_MAX_MESSAGE_SIZE:
                self._close_socket()
                return

            try:
                raw = self._recv_exact(msg_len)
            except socket.timeout:
                self._close_socket()
                return
            if not raw:
                self._close_socket()
                return

            try:
                message = json.loads(raw.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue

            response = IPCResponse.from_dict(message)
            self._dispatch(response)

    def _dispatch(self, response: IPCResponse) -> None:
        """Распаковать уведомление и передать его в GUI через сигнал."""
        if not isinstance(response.data, dict):
            return
        if response.data.get("type") != "notification":
            return
        notif_type = str(response.data.get("notification_type", "unknown"))
        notif_data = response.data.get("data") or {}
        if not isinstance(notif_data, dict):
            notif_data = {"raw": notif_data}
        self.notification_received.emit(notif_type, notif_data)

    def _recv_exact(self, length: int) -> Optional[bytes]:
        assert self._socket is not None
        data = b""
        while len(data) < length:
            chunk = self._socket.recv(length - len(data))
            if not chunk:
                return None
            data += chunk
        return data
