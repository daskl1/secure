# daemon/keystore.py
"""
Менеджер ключа HMAC для защиты БД эталонных хэшей.
"""

from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path
from typing import Optional


class KeystoreError(Exception):
    """Ошибка работы с ключевым хранилищем."""


class HMACKeystore:
    """Менеджер ключа HMAC."""

    KEY_SIZE_BYTES: int = 32
    KEY_FILE_MODE: int = 0o400

    def __init__(self, key_path: str = "/etc/secure_fs_guard/keys/hmac.key") -> None:
        self.key_path = key_path
        self._key: Optional[bytes] = None

    def load_or_create(self) -> bytes:
        """
        Загрузить ключ или создать новый, если его нет.
        """
        if os.path.exists(self.key_path):
            self._validate_permissions()
            self._key = self._load()
            if len(self._key) != self.KEY_SIZE_BYTES:
                raise KeystoreError(
                    f"Ключ повреждён: ожидалось {self.KEY_SIZE_BYTES} байт, "
                    f"получено {len(self._key)}"
                )
        else:
            self._key = self._create_new()
        return self._key

    def _load(self) -> bytes:
        try:
            with open(self.key_path, "rb") as fh:
                return fh.read()
        except OSError as exc:
            raise KeystoreError(f"Не удалось прочитать ключ: {exc}") from exc

    def _create_new(self) -> bytes:
        """Сгенерировать новый ключ и сохранить с правильными правами."""
        key = secrets.token_bytes(self.KEY_SIZE_BYTES)

        key_dir = os.path.dirname(self.key_path)
        Path(key_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(key_dir, 0o700)
        except OSError:
            pass

        tmp_path = self.key_path + ".tmp"
        try:
            fd = os.open(tmp_path,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         self.KEY_FILE_MODE)
            try:
                os.write(fd, key)
            finally:
                os.close(fd)
            os.replace(tmp_path, self.key_path)
            os.chmod(self.key_path, self.KEY_FILE_MODE)
        except OSError as exc:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise KeystoreError(f"Не удалось сохранить ключ: {exc}") from exc
        return key

    def _validate_permissions(self) -> None:
        """Убедиться, что ключевой файл защищён."""
        try:
            st = os.stat(self.key_path)
        except OSError as exc:
            raise KeystoreError(f"Не удалось проверить ключ: {exc}") from exc

        if st.st_uid != 0:
            raise KeystoreError(
                f"Ключ HMAC не принадлежит root (uid={st.st_uid}). "
                "Возможна компрометация. Удалите файл и перезапустите службу "
                "для перегенерации (это инвалидирует существующую БД)."
            )
        mode = stat.S_IMODE(st.st_mode)
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise KeystoreError(
                f"Ключ HMAC доступен другим пользователям (mode={oct(mode)}). "
                "Восстановите права командой:\n"
                f"  chmod 0400 {self.key_path}"
            )

    def get_key(self) -> bytes:
        if self._key is None:
            raise KeystoreError("Ключ не загружен (вызовите load_or_create)")
        return self._key

    def is_loaded(self) -> bool:
        return self._key is not None
