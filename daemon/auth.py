# daemon/auth.py
"""
Менеджер аутентификации и авторизации.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Optional, Tuple


class SystemMode(Enum):
    """Режимы работы системы."""

    MONITOR = "MONITOR"       # Основной режим: мониторинг и автовосстановление
    INIT = "INIT"             # Создание эталонного состояния
    UPDATE = "UPDATE"         # Временное разрешение изменений
    EMERGENCY = "EMERGENCY"   # Обнаружена атака


class AuthResult(Enum):
    """Результат проверки токена/сессии."""

    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"
    UNAUTHORIZED = "UNAUTHORIZED"


@dataclass
class ModeChangeRecord:
    """Запись об изменении режима работы."""

    timestamp: str
    from_mode: Optional[str]
    to_mode: str
    admin_user: str
    timeout: Optional[int] = None
    reason: str = ""


@dataclass
class Session:
    """Активная сессия администратора."""

    user: str
    uid: int
    created: datetime
    expires: datetime


class AuthManager:
    """
    Менеджер аутентификации/авторизации.

    Ключевой инвариант: любые действия, изменяющие состояние системы,
    требуют root-прав (UID = 0) вызывающего процесса. Проверка прав делегируется
    IPC-серверу, который читает UID подключившегося клиента через SO_PEERCRED.

    Этот класс:
      - хранит текущий режим работы и его таймаут;
      - управляет историей смен режимов;
      - выдаёт и проверяет временные токены сессий для UPDATE-режима.
    """

    #: максимальное число записей в истории режимов
    HISTORY_LIMIT: int = 1000

    def __init__(self) -> None:
        self._current_mode: SystemMode = SystemMode.MONITOR
        self._mode_start_time: Optional[datetime] = None
        self._mode_timeout: Optional[int] = None

        self._sessions: dict[str, Session] = {}
        self._history: list[ModeChangeRecord] = []

        self._emergency_triggered: bool = False
        self._emergency_reason: str = ""

    def get_current_mode(self) -> SystemMode:
        """Вернуть текущий режим."""
        if self._current_mode == SystemMode.UPDATE and self._is_mode_expired():
            self._exit_update_mode_internal("auto-timeout")
        return self._current_mode

    def is_monitor_mode(self) -> bool:
        return self.get_current_mode() == SystemMode.MONITOR

    def is_update_mode(self) -> bool:
        return self.get_current_mode() == SystemMode.UPDATE

    def is_init_mode(self) -> bool:
        return self.get_current_mode() == SystemMode.INIT

    def is_emergency_mode(self) -> bool:
        return self.get_current_mode() == SystemMode.EMERGENCY

    def get_mode_remaining_time(self) -> Optional[int]:
        """Оставшееся время режима в секундах."""
        if self._mode_timeout is None or self._mode_start_time is None:
            return None
        elapsed = (datetime.now() - self._mode_start_time).total_seconds()
        return max(0, int(self._mode_timeout - elapsed))

    def enter_init_mode(self, admin_user: str = "root") -> Tuple[bool, str]:
        """
        Войти в режим инициализации эталонного состояния.
        """
        if self._current_mode != SystemMode.MONITOR:
            return (
                False,
                f"Невозможно войти в режим инициализации из режима "
                f"{self._current_mode.value}",
            )
        self._record_mode_change(SystemMode.INIT, admin_user)
        self._current_mode = SystemMode.INIT
        self._mode_start_time = datetime.now()
        self._mode_timeout = None
        return True, "Режим инициализации включён"

    def exit_init_mode(self, admin_user: str = "root") -> Tuple[bool, str]:
        """Выйти из режима инициализации в режим контроля."""
        if self._current_mode != SystemMode.INIT:
            return False, "Система не в режиме инициализации"
        self._record_mode_change(SystemMode.MONITOR, admin_user)
        self._current_mode = SystemMode.MONITOR
        self._mode_start_time = None
        self._mode_timeout = None
        return True, "Режим инициализации завершён"

    def enter_update_mode(
        self,
        admin_user: str = "root",
        admin_uid: int = 0,
        timeout: int = 300,
    ) -> Tuple[bool, str, Optional[str]]:
        """
        Войти в режим обновления эталонного состояния.
        """
        if self._current_mode == SystemMode.EMERGENCY:
            return False, "Система в защитном режиме", None
        if self._current_mode == SystemMode.INIT:
            return False, "Система в режиме инициализации", None

        if self._current_mode == SystemMode.UPDATE:
            self._mode_timeout = timeout
            self._mode_start_time = datetime.now()
            return True, f"Режим обновления продлён на {timeout} сек", None

        token = self._generate_session_token(admin_user, admin_uid, timeout)
        self._record_mode_change(SystemMode.UPDATE, admin_user, timeout=timeout)
        self._current_mode = SystemMode.UPDATE
        self._mode_start_time = datetime.now()
        self._mode_timeout = timeout
        return True, f"Режим обновления включён на {timeout} сек", token

    def exit_update_mode(self, admin_user: str = "root") -> Tuple[bool, str]:
        """Выйти из режима обновления."""
        if self._current_mode != SystemMode.UPDATE:
            return False, "Система не в режиме обновления"
        return self._exit_update_mode_internal(admin_user)

    def _exit_update_mode_internal(self, admin_user: str) -> Tuple[bool, str]:
        self._record_mode_change(SystemMode.MONITOR, admin_user)
        self._current_mode = SystemMode.MONITOR
        self._mode_start_time = None
        self._mode_timeout = None
        self._sessions.clear()
        return True, "Режим обновления завершён"

    def enter_emergency_mode(self, reason: str) -> Tuple[bool, str]:
        """
        Войти в защитный режим.
        """
        self._record_mode_change(SystemMode.EMERGENCY, "system", reason=reason)
        if self._current_mode == SystemMode.UPDATE:
            self._exit_update_mode_internal("system")
        self._current_mode = SystemMode.EMERGENCY
        self._mode_start_time = datetime.now()
        self._mode_timeout = None
        self._emergency_triggered = True
        self._emergency_reason = reason
        return True, f"Защитный режим активирован: {reason}"

    def exit_emergency_mode(self, admin_user: str = "root") -> Tuple[bool, str]:
        """Выйти из защитного режима."""
        if self._current_mode != SystemMode.EMERGENCY:
            return False, "Система не в защитном режиме"
        self._record_mode_change(SystemMode.MONITOR, admin_user)
        self._current_mode = SystemMode.MONITOR
        self._mode_start_time = None
        self._mode_timeout = None
        self._emergency_triggered = False
        self._emergency_reason = ""
        return True, "Защитный режим деактивирован"

    @staticmethod
    def is_root_uid(uid: int) -> bool:
        """Проверить, является ли UID администратором."""
        return uid == 0

    @staticmethod
    def current_process_is_root() -> bool:
        """Проверить, что процесс запущен под root."""
        return os.geteuid() == 0


    def _generate_session_token(self, admin_user: str, admin_uid: int, timeout: int) -> str:
        token = secrets.token_hex(32)
        now = datetime.now()
        self._sessions[token] = Session(
            user=admin_user,
            uid=admin_uid,
            created=now,
            expires=now + timedelta(seconds=timeout),
        )
        return token

    def verify_session_token(self, token: str) -> AuthResult:
        session = self._sessions.get(token)
        if session is None:
            return AuthResult.UNAUTHORIZED
        if datetime.now() > session.expires:
            del self._sessions[token]
            return AuthResult.EXPIRED
        return AuthResult.SUCCESS

    def revoke_session(self, token: str) -> bool:
        if token in self._sessions:
            del self._sessions[token]
            return True
        return False

    def cleanup_expired_sessions(self) -> int:
        now = datetime.now()
        expired = [t for t, s in self._sessions.items() if now > s.expires]
        for t in expired:
            del self._sessions[t]
        return len(expired)

    def _record_mode_change(
        self,
        new_mode: SystemMode,
        admin_user: str,
        timeout: Optional[int] = None,
        reason: str = "",
    ) -> None:
        record = ModeChangeRecord(
            timestamp=datetime.now().isoformat(),
            from_mode=self._current_mode.value if self._current_mode else None,
            to_mode=new_mode.value,
            admin_user=admin_user,
            timeout=timeout,
            reason=reason,
        )
        self._history.append(record)
        if len(self._history) > self.HISTORY_LIMIT:
            self._history = self._history[-self.HISTORY_LIMIT:]

    def get_mode_history(self, limit: int = 50) -> list[dict]:
        return [
            {
                "timestamp": r.timestamp,
                "from_mode": r.from_mode,
                "to_mode": r.to_mode,
                "admin_user": r.admin_user,
                "timeout": r.timeout,
                "reason": r.reason,
            }
            for r in self._history[-limit:]
        ]

    def _is_mode_expired(self) -> bool:
        if self._mode_timeout is None or self._mode_start_time is None:
            return False
        elapsed = (datetime.now() - self._mode_start_time).total_seconds()
        return elapsed > self._mode_timeout

    def get_status(self) -> dict:
        """Полный статус авторизационной подсистемы."""
        return {
            "current_mode": self._current_mode.value,
            "mode_start_time": (
                self._mode_start_time.isoformat() if self._mode_start_time else None
            ),
            "mode_timeout": self._mode_timeout,
            "remaining_time": self.get_mode_remaining_time(),
            "is_expired": self._is_mode_expired() if self._mode_timeout else False,
            "active_sessions_count": len(self._sessions),
            "emergency_triggered": self._emergency_triggered,
            "emergency_reason": self._emergency_reason or None,
        }
