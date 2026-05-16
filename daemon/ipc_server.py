# daemon/ipc_server.py
"""
IPC-сервер (UNIX socket).
"""

from __future__ import annotations

import json
import os
import socket
import struct
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from ipc_protocol import (
    DEFAULT_IPC_SOCKET,
    IPC_MAX_MESSAGE_SIZE,
    IPCCommand,
    IPCRequest,
    IPCResponse,
)


_SO_PEERCRED_STRUCT = "iII"
_SO_PEERCRED_SIZE = struct.calcsize(_SO_PEERCRED_STRUCT)


@dataclass
class PeerCredentials:
    """Учётные данные подключившегося процесса."""

    pid: int
    uid: int
    gid: int

    @property
    def is_root(self) -> bool:
        return self.uid == 0


class IPCServer:
    """
    Многопоточный UNIX-socket сервер команд.
    """

    def __init__(self, socket_path: str = DEFAULT_IPC_SOCKET) -> None:
        self.socket_path: str = socket_path
        self._server_socket: Optional[socket.socket] = None
        self._running: bool = False

        self._accept_thread: Optional[threading.Thread] = None
        self._command_handlers: Dict[str, Callable[[dict, PeerCredentials], IPCResponse]] = {}

        self._active_connections: List[socket.socket] = []
        self._connections_lock = threading.Lock()

        self._log_callback: Optional[Callable[[str], None]] = None
        self._unauth_callback: Optional[Callable[[PeerCredentials], None]] = None

    def set_log_callback(self, callback: Callable[[str], None]) -> None:
        self._log_callback = callback

    def set_unauthorized_callback(
        self, callback: Callable[[PeerCredentials], None]
    ) -> None:
        self._unauth_callback = callback

    def register_handler(
        self,
        command: IPCCommand,
        handler: Callable[[dict, PeerCredentials], IPCResponse],
    ) -> None:
        """
        Зарегистрировать обработчик команды.
        """
        self._command_handlers[command.value] = handler

    def start(self) -> bool:
        if self._running:
            return True
        try:
            if os.path.exists(self.socket_path):
                os.unlink(self.socket_path)
            socket_dir = os.path.dirname(self.socket_path)
            if socket_dir:
                Path(socket_dir).mkdir(parents=True, exist_ok=True, mode=0o755)

            self._server_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            old_umask = os.umask(0o177)
            try:
                self._server_socket.bind(self.socket_path)
            finally:
                os.umask(old_umask)

            os.chmod(self.socket_path, 0o600)
            self._server_socket.listen(8)

            self._running = True
            self._accept_thread = threading.Thread(
                target=self._accept_loop,
                daemon=True,
                name="IPCAcceptThread",
            )
            self._accept_thread.start()
            self._log("IPC-сервер запущен")
            return True
        except OSError as exc:
            self._log(f"Ошибка запуска IPC-сервера: {exc}")
            return False

    def stop(self) -> None:
        self._running = False
        with self._connections_lock:
            for sock in self._active_connections:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
            self._active_connections.clear()

        if self._server_socket is not None:
            try:
                self._server_socket.close()
            except OSError:
                pass
            self._server_socket = None

        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass
        self._log("IPC-сервер остановлен")


    def _accept_loop(self) -> None:
        assert self._server_socket is not None
        while self._running:
            try:
                client_socket, _ = self._server_socket.accept()
            except OSError:
                if self._running:
                    self._log("Ошибка accept(), сервер останавливается")
                return

            credentials = self._read_peer_credentials(client_socket)
            if credentials is None or not credentials.is_root:
                client_info = (
                    f"uid={credentials.uid if credentials else '?'}, "
                    f"pid={credentials.pid if credentials else '?'}"
                )
                self._log(f"Отказ в подключении (не root): {client_info}")
                if self._unauth_callback and credentials is not None:
                    try:
                        self._unauth_callback(credentials)
                    except Exception:
                        pass
                try:
                    self._send_raw_response(
                        client_socket,
                        IPCResponse(
                            success=False,
                            error="Доступ запрещён: требуются root-права",
                        ),
                    )
                except Exception:
                    pass
                try:
                    client_socket.close()
                except OSError:
                    pass
                continue

            with self._connections_lock:
                self._active_connections.append(client_socket)
            thread = threading.Thread(
                target=self._handle_client,
                args=(client_socket, credentials),
                daemon=True,
                name=f"IPCClient-{credentials.pid}",
            )
            thread.start()

    @staticmethod
    def _read_peer_credentials(sock: socket.socket) -> Optional[PeerCredentials]:
        """Прочитать учётные данные (pid, uid, gid) пира через SO_PEERCRED."""
        try:
            data = sock.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, _SO_PEERCRED_SIZE
            )
            pid, uid, gid = struct.unpack(_SO_PEERCRED_STRUCT, data)
            return PeerCredentials(pid=pid, uid=uid, gid=gid)
        except (OSError, struct.error):
            return None

    def _handle_client(
        self, client_socket: socket.socket, credentials: PeerCredentials
    ) -> None:
        try:
            while self._running:
                length_data = self._recv_exact(client_socket, 4)
                if not length_data:
                    break
                (msg_len,) = struct.unpack("!I", length_data)
                if msg_len == 0 or msg_len > IPC_MAX_MESSAGE_SIZE:
                    self._log(f"Некорректный размер сообщения: {msg_len}")
                    break

                raw = self._recv_exact(client_socket, msg_len)
                if not raw:
                    break

                try:
                    message = json.loads(raw.decode("utf-8"))
                    response = self._process_message(message, credentials)
                except json.JSONDecodeError:
                    response = IPCResponse(success=False, error="Неверный формат JSON")
                except Exception as exc:
                    response = IPCResponse(
                        success=False, error=f"Ошибка обработки: {exc}"
                    )

                try:
                    self._send_raw_response(client_socket, response)
                except OSError:
                    break
        except Exception as exc:
            self._log(f"Ошибка в обработчике клиента: {exc}")
        finally:
            with self._connections_lock:
                if client_socket in self._active_connections:
                    self._active_connections.remove(client_socket)
            try:
                client_socket.close()
            except OSError:
                pass
            self._log(f"Клиент отключён (uid={credentials.uid}, pid={credentials.pid})")

    @staticmethod
    def _recv_exact(sock: socket.socket, length: int) -> Optional[bytes]:
        data = b""
        while len(data) < length:
            try:
                chunk = sock.recv(length - len(data))
            except OSError:
                return None
            if not chunk:
                return None
            data += chunk
        return data

    @staticmethod
    def _send_raw_response(sock: socket.socket, response: IPCResponse) -> None:
        payload = response.to_json().encode("utf-8")
        sock.sendall(struct.pack("!I", len(payload)) + payload)

    def _process_message(
        self, message: dict, credentials: PeerCredentials
    ) -> IPCResponse:
        try:
            request = IPCRequest.from_dict(message)
        except ValueError as exc:
            return IPCResponse(success=False, error=str(exc))

        handler = self._command_handlers.get(request.command)
        if handler is None:
            return IPCResponse(
                success=False, error=f"Неизвестная команда: {request.command}"
            )
        try:
            result = handler(request.params, credentials)
        except Exception as exc:
            self._log(f"Ошибка выполнения команды {request.command}: {exc}")
            return IPCResponse(success=False, error=f"Ошибка выполнения: {exc}")

        if isinstance(result, IPCResponse):
            return result
        if isinstance(result, dict):
            return IPCResponse(success=True, data=result)
        return IPCResponse(success=True, data=result)


    def broadcast_notification(self, notification_type: str, data: Any) -> None:
        """Отправить уведомление всем активным клиентам."""
        from datetime import datetime as _dt
        payload = IPCResponse(
            success=True,
            data={
                "type": "notification",
                "notification_type": notification_type,
                "data": data,
                "timestamp": _dt.now().isoformat(),
            },
        )
        with self._connections_lock:
            for sock in list(self._active_connections):
                try:
                    self._send_raw_response(sock, payload)
                except Exception:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    if sock in self._active_connections:
                        self._active_connections.remove(sock)

    def get_statistics(self) -> dict:
        with self._connections_lock:
            active = len(self._active_connections)
        return {
            "is_running": self._running,
            "socket_path": self.socket_path,
            "active_connections": active,
            "registered_commands": len(self._command_handlers),
            "commands": sorted(self._command_handlers.keys()),
        }

    def _log(self, message: str) -> None:
        if self._log_callback is not None:
            try:
                self._log_callback(message)
            except Exception:
                pass
