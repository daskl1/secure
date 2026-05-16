# daemon/recovery.py
"""
Движок восстановления и активного противодействия.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import stat
import subprocess
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class RecoveryMethod(Enum):
    """Метод восстановления."""

    BACKUP_FULL = "BACKUP_FULL"
    BACKUP_BLOCKS = "BACKUP_BLOCKS"
    NONE = "NONE"


@dataclass
class FileMetadata:
    """
    Сохранённые метаданные файла.
    """

    uid: int
    gid: int
    mode: int
    mtime: float
    atime: float
    xattrs: Dict[str, str] = field(default_factory=dict)  # имя → base64(value)
    posix_acl_access: Optional[str] = None  # текстовый вывод getfacl
    posix_acl_default: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "FileMetadata":
        return cls(
            uid=int(data.get("uid", 0)),
            gid=int(data.get("gid", 0)),
            mode=int(data.get("mode", 0o644)),
            mtime=float(data.get("mtime", 0)),
            atime=float(data.get("atime", 0)),
            xattrs=dict(data.get("xattrs") or {}),
            posix_acl_access=data.get("posix_acl_access"),
            posix_acl_default=data.get("posix_acl_default"),
        )


@dataclass
class RecoveryResult:
    """Результат операции восстановления."""

    success: bool
    method: RecoveryMethod
    message: str
    restored_blocks: int = 0
    metadata_restored: bool = False
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


class RecoveryEngine:
    """Движок восстановления (резервные копии, блокировки, карантин)."""

    def __init__(
        self,
        backup_dir: str = "/var/lib/secure_fs_guard/storage/backups",
        quarantine_dir: str = "/var/lib/secure_fs_guard/quarantine",
        block_size: int = 65536,
    ) -> None:
        self.backup_dir = backup_dir
        self.quarantine_dir = quarantine_dir
        self.block_size = block_size
        self._chattr_supported: Optional[bool] = None
        self._ensure_directories()

    def _check_chattr_support(self) -> bool:
        """
        Проверить, поддерживает ли ФС файловые атрибуты.
        """
        if self._chattr_supported is not None:
            return self._chattr_supported
        if shutil.which("chattr") is None or shutil.which("lsattr") is None:
            self._chattr_supported = False
            return False
        probe = os.path.join(self.backup_dir, ".chattr_probe")
        try:
            Path(probe).touch()
            result = subprocess.run(
                ["lsattr", probe],
                capture_output=True, timeout=5,
            )
            self._chattr_supported = (result.returncode == 0)
        except (OSError, subprocess.TimeoutExpired):
            self._chattr_supported = False
        finally:
            try:
                os.unlink(probe)
            except OSError:
                pass
        return self._chattr_supported

    def _ensure_directories(self) -> None:
        for directory in (self.backup_dir, self.quarantine_dir):
            Path(directory).mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.chmod(directory, 0o700)
            except OSError:
                pass


    def create_backup(self, file_path: str) -> Tuple[bool, str]:
        """
        Создать резервную копию файла + сохранить метаданные.
        """
        if not os.path.exists(file_path):
            return False, f"Файл не существует: {file_path}"
        if not os.path.isfile(file_path):
            return False, f"Путь не является файлом: {file_path}"
        try:
            backup_name = self._generate_backup_name(file_path)
            backup_path = os.path.join(self.backup_dir, backup_name)

            backup_subdir = os.path.dirname(backup_path)
            if backup_subdir and backup_subdir != self.backup_dir:
                Path(backup_subdir).mkdir(parents=True, exist_ok=True, mode=0o700)

            shutil.copy2(file_path, backup_path)
            os.chmod(backup_path, 0o600)

            metadata = self.capture_metadata(file_path)
            if metadata is not None:
                meta_path = backup_path + ".meta"
                self._save_metadata(metadata, meta_path)

            return True, backup_path
        except PermissionError:
            return False, f"Нет прав доступа к {file_path}"
        except OSError as exc:
            return False, f"Ошибка создания резервной копии: {exc}"

    @staticmethod
    def capture_metadata(file_path: str) -> Optional[FileMetadata]:
        """
        Снять метаданные файла: владелец, режим, mtime, xattr, ACL.
        """
        try:
            st = os.stat(file_path)
        except OSError:
            return None

        metadata = FileMetadata(
            uid=st.st_uid,
            gid=st.st_gid,
            mode=stat.S_IMODE(st.st_mode),
            mtime=st.st_mtime,
            atime=st.st_atime,
        )

        try:
            xattr_names = os.listxattr(file_path)
            for name in xattr_names:
                try:
                    value = os.getxattr(file_path, name)
                    metadata.xattrs[name] = base64.b64encode(value).decode("ascii")
                except OSError:
                    continue
        except (OSError, AttributeError):
            pass

        if shutil.which("getfacl") is not None:
            try:
                result = subprocess.run(
                    ["getfacl", "--absolute-names", "--no-effective",
                     "--skip-base", "-c", file_path],
                    capture_output=True, text=True, timeout=5,
                )
                if result.returncode == 0 and result.stdout.strip():
                    metadata.posix_acl_access = result.stdout
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass

        return metadata

    def apply_metadata(self, file_path: str, metadata: FileMetadata) -> bool:
        """
        Применить метаданные к файлу.
        """
        if not os.path.exists(file_path):
            return False
        try:
            try:
                os.chown(file_path, metadata.uid, metadata.gid)
            except (OSError, PermissionError):
                pass

            try:
                os.chmod(file_path, metadata.mode)
            except OSError:
                return False

            try:
                os.utime(file_path, (metadata.atime, metadata.mtime))
            except OSError:
                pass

            for name, encoded in metadata.xattrs.items():
                try:
                    value = base64.b64decode(encoded)
                    os.setxattr(file_path, name, value)
                except (OSError, ValueError):
                    continue

            if metadata.posix_acl_access and shutil.which("setfacl") is not None:
                try:
                    subprocess.run(
                        ["setfacl", "--restore=-"],
                        input=metadata.posix_acl_access,
                        text=True, capture_output=True, timeout=5,
                    )
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    pass

            return True
        except OSError:
            return False

    @staticmethod
    def _save_metadata(metadata: FileMetadata, meta_path: str) -> None:
        """Сохранить метаданные в JSON-файл с правами 0600."""
        try:
            tmp_path = meta_path + ".tmp"
            with open(tmp_path, "w", encoding="utf-8") as fh:
                json.dump(metadata.to_dict(), fh, ensure_ascii=False, indent=2)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, meta_path)
        except OSError:
            pass

    @staticmethod
    def _load_metadata(backup_path: str) -> Optional[FileMetadata]:
        """Загрузить метаданные, сохранённые рядом с бэкапом."""
        meta_path = backup_path + ".meta"
        if not os.path.exists(meta_path):
            return None
        try:
            with open(meta_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return FileMetadata.from_dict(data)
        except (OSError, json.JSONDecodeError, ValueError):
            return None

    @staticmethod
    def _generate_backup_name(file_path: str) -> str:
        """Сформировать имя файла резервной копии."""
        safe_path = file_path.replace(os.sep, "_").lstrip("_")
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        return f"{safe_path}__{timestamp}.backup"

    def restore_from_backup(self, file_path: str, backup_path: str) -> RecoveryResult:
        """Полностью восстановить файл из резервной копии с возвратом исходных прав."""
        if not os.path.exists(backup_path):
            return RecoveryResult(
                success=False,
                method=RecoveryMethod.BACKUP_FULL,
                message=f"Резервная копия не найдена: {backup_path}",
            )
        metadata = self._load_metadata(backup_path)

        try:
            file_dir = os.path.dirname(file_path)
            if file_dir:
                Path(file_dir).mkdir(parents=True, exist_ok=True)

            was_immutable = self._try_remove_immutable(file_path)
            self._lock_file(file_path)
            metadata_applied = False
            try:
                shutil.copy2(backup_path, file_path)
                if metadata is not None:
                    metadata_applied = self.apply_metadata(file_path, metadata)
                else:
                    try:
                        os.chmod(file_path, 0o644)
                    except OSError:
                        pass
            finally:
                self._unlock_file(file_path)
                if was_immutable:
                    self._try_set_immutable(file_path)

            return RecoveryResult(
                success=True,
                method=RecoveryMethod.BACKUP_FULL,
                message=(
                    "Файл восстановлен с исходными правами"
                    if metadata_applied
                    else "Файл восстановлен (метаданные не применены)"
                ),
                metadata_restored=metadata_applied,
            )
        except PermissionError:
            return RecoveryResult(
                success=False,
                method=RecoveryMethod.BACKUP_FULL,
                message=f"Нет прав для восстановления {file_path}",
            )
        except OSError as exc:
            return RecoveryResult(
                success=False,
                method=RecoveryMethod.BACKUP_FULL,
                message=f"Ошибка восстановления: {exc}",
            )

    def restore_blocks(
        self, file_path: str, backup_path: str, block_indices: List[int]
    ) -> RecoveryResult:
        """Поблочное восстановление с сохранением метаданных."""
        if not os.path.exists(backup_path):
            return RecoveryResult(
                success=False,
                method=RecoveryMethod.BACKUP_BLOCKS,
                message=f"Резервная копия не найдена: {backup_path}",
            )
        if not os.path.exists(file_path):
            return self.restore_from_backup(file_path, backup_path)

        metadata = self._load_metadata(backup_path)

        try:
            was_immutable = self._try_remove_immutable(file_path)
            self._lock_file(file_path)
            restored = 0
            metadata_applied = False
            backup_size = os.path.getsize(backup_path)

            try:
                with open(backup_path, "rb") as src, open(file_path, "r+b") as dst:
                    for idx in sorted(block_indices):
                        offset = idx * self.block_size
                        src.seek(offset)
                        data = src.read(self.block_size)
                        if not data:
                            continue
                        dst.seek(offset)
                        dst.write(data)
                        restored += 1
                    dst.truncate(backup_size)
                if metadata is not None:
                    metadata_applied = self.apply_metadata(file_path, metadata)
            finally:
                self._unlock_file(file_path)
                if was_immutable:
                    self._try_set_immutable(file_path)

            return RecoveryResult(
                success=True,
                method=RecoveryMethod.BACKUP_BLOCKS,
                message=f"Восстановлено блоков: {restored}/{len(block_indices)}",
                restored_blocks=restored,
                metadata_restored=metadata_applied,
            )
        except OSError as exc:
            return RecoveryResult(
                success=False,
                method=RecoveryMethod.BACKUP_BLOCKS,
                message=f"Ошибка поблочного восстановления: {exc}",
            )

    def get_backup_info(self, file_path: str) -> Optional[dict]:
        """Вернуть информацию о последней резервной копии файла."""
        safe_path = file_path.replace(os.sep, "_").lstrip("_")
        backups: List[dict] = []
        if not os.path.isdir(self.backup_dir):
            return None
        for name in os.listdir(self.backup_dir):
            if not name.startswith(safe_path):
                continue
            full = os.path.join(self.backup_dir, name)
            try:
                st = os.stat(full)
            except OSError:
                continue
            backups.append({
                "path": full,
                "size": st.st_size,
                "created": datetime.fromtimestamp(st.st_ctime).isoformat(),
                "modified": datetime.fromtimestamp(st.st_mtime).isoformat(),
            })
        if not backups:
            return None
        return max(backups, key=lambda b: b["modified"])


    def block_file(self, file_path: str, permanent: bool = False) -> Tuple[bool, str]:
        """Заблокировать файл от изменений (chmod u-w и опционально chattr +i)."""
        if not os.path.exists(file_path):
            return False, f"Файл не существует: {file_path}"
        try:
            st = os.stat(file_path)
            os.chmod(file_path,
                     st.st_mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
            if permanent and self._check_chattr_support():
                try:
                    subprocess.run(
                        ["chattr", "+i", file_path],
                        check=True, capture_output=True, timeout=5,
                    )
                    return True, "Файл заблокирован (постоянно, chattr +i)"
                except (subprocess.CalledProcessError, FileNotFoundError,
                        subprocess.TimeoutExpired):
                    return True, "Файл заблокирован (chmod, chattr недоступен)"
            return True, "Файл заблокирован (временно)"
        except PermissionError:
            return False, f"Нет прав для блокировки {file_path}"
        except OSError as exc:
            return False, f"Ошибка блокировки: {exc}"

    def unblock_file(self, file_path: str) -> Tuple[bool, str]:
        """Разблокировать файл."""
        if not os.path.exists(file_path):
            return False, f"Файл не существует: {file_path}"
        try:
            try:
                subprocess.run(
                    ["chattr", "-i", file_path],
                    check=True, capture_output=True, timeout=5,
                )
            except (subprocess.CalledProcessError, FileNotFoundError,
                    subprocess.TimeoutExpired):
                pass
            st = os.stat(file_path)
            os.chmod(file_path, st.st_mode | stat.S_IWUSR)
            return True, "Файл разблокирован"
        except OSError as exc:
            return False, f"Ошибка разблокировки: {exc}"

    def _lock_file(self, file_path: str) -> None:
        try:
            if os.path.exists(file_path):
                st = os.stat(file_path)
                os.chmod(file_path,
                         st.st_mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
        except OSError:
            pass

    def _unlock_file(self, file_path: str) -> None:
        try:
            if os.path.exists(file_path):
                st = os.stat(file_path)
                os.chmod(file_path, st.st_mode | stat.S_IWUSR)
        except OSError:
            pass

    def _try_remove_immutable(self, file_path: str) -> bool:
        """
        Снять флаг immutable, если он установлен.
        """
        if not os.path.exists(file_path):
            return False
        if not self._check_chattr_support():
            return False
        try:
            result = subprocess.run(
                ["chattr", "-i", file_path],
                capture_output=True, timeout=5,
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

    def _try_set_immutable(self, file_path: str) -> bool:
        """Поставить флаг immutable. Возвращает True при успехе."""
        if not os.path.exists(file_path):
            return False
        if not self._check_chattr_support():
            return False
        try:
            result = subprocess.run(
                ["chattr", "+i", file_path],
                capture_output=True, timeout=5,
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

    @staticmethod
    def find_process_accessing_file(file_path: str) -> List[Tuple[int, str]]:
        """Вернуть список (pid, name) процессов, открывших файл."""
        processes: List[Tuple[int, str]] = []
        try:
            result = subprocess.run(
                ["lsof", "-t", file_path],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode != 0 or not result.stdout.strip():
                return processes
            for raw_pid in result.stdout.strip().splitlines():
                try:
                    pid = int(raw_pid.strip())
                    with open(f"/proc/{pid}/comm", "r") as fh:
                        name = fh.read().strip()
                    processes.append((pid, name))
                except (ValueError, OSError):
                    continue
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        return processes

    @staticmethod
    def terminate_process(pid: int, force: bool = False) -> Tuple[bool, str]:
        """Завершить процесс по pid."""
        if not os.path.exists(f"/proc/{pid}"):
            return False, f"Процесс {pid} не существует"
        try:
            with open(f"/proc/{pid}/comm", "r") as fh:
                process_name = fh.read().strip()
        except OSError:
            process_name = "unknown"
        try:
            subprocess.run(
                ["kill", "-9" if force else "-15", str(pid)],
                check=True, timeout=5,
            )
            signal_name = "SIGKILL" if force else "SIGTERM"
            return True, f"Процесс {pid} ({process_name}) завершён ({signal_name})"
        except subprocess.CalledProcessError:
            return False, f"Не удалось завершить процесс {pid}"
        except subprocess.TimeoutExpired:
            return False, f"Таймаут завершения процесса {pid}"


    def quarantine_file(self, file_path: str) -> Tuple[bool, str]:
        """Поместить файл в карантин (chmod 000 и перемещение)."""
        if not os.path.exists(file_path):
            return False, f"Файл не существует: {file_path}"
        try:
            name = self._generate_backup_name(file_path)
            q_path = os.path.join(self.quarantine_dir, name)
            shutil.move(file_path, q_path)
            os.chmod(q_path, 0o000)
            return True, q_path
        except OSError as exc:
            return False, f"Ошибка помещения в карантин: {exc}"

    def restore_from_quarantine(
        self, quarantine_path: str, original_path: str
    ) -> Tuple[bool, str]:
        """Восстановить файл из карантина."""
        if not os.path.exists(quarantine_path):
            return False, f"Файл не найден в карантине: {quarantine_path}"
        try:
            os.chmod(quarantine_path, 0o644)
            file_dir = os.path.dirname(original_path)
            if file_dir:
                Path(file_dir).mkdir(parents=True, exist_ok=True)
            shutil.move(quarantine_path, original_path)
            return True, "Файл восстановлен из карантина"
        except OSError as exc:
            return False, f"Ошибка восстановления из карантина: {exc}"

    def emergency_block_all(self, file_paths: List[str]) -> Tuple[int, int]:
        """Заблокировать массово файлы (при ransomware). Возвращает (ok, errors)."""
        ok = 0
        errors = 0
        for p in file_paths:
            success, _ = self.block_file(p, permanent=True)
            if success:
                ok += 1
            else:
                errors += 1
        return ok, errors

    def bulk_unblock(self, file_paths: List[str]) -> Tuple[int, int]:
        """Массово снять блокировку (например, при входе в UPDATE-режим)."""
        ok = 0
        errors = 0
        for p in file_paths:
            success, _ = self.unblock_file(p)
            if success:
                ok += 1
            else:
                errors += 1
        return ok, errors

    def make_log_append_only(self, log_path: str) -> Tuple[bool, str]:
        """
        Сделать лог-файл append-only (chattr +a).
        """
        if not os.path.exists(log_path):
            return False, f"Лог не существует: {log_path}"
        if not self._check_chattr_support():
            return False, "ФС не поддерживает атрибуты (chattr недоступен)"
        try:
            subprocess.run(
                ["chattr", "+a", log_path],
                check=True, capture_output=True, timeout=5,
            )
            return True, "Лог переведён в append-only"
        except (subprocess.CalledProcessError, FileNotFoundError,
                subprocess.TimeoutExpired) as exc:
            return False, f"chattr +a не сработал: {exc}"

    def remove_log_append_only(self, log_path: str) -> Tuple[bool, str]:
        """Снять append-only с лог-файла (нужно перед ротацией)."""
        if not os.path.exists(log_path):
            return False, f"Лог не существует: {log_path}"
        if not self._check_chattr_support():
            return False, "ФС не поддерживает атрибуты"
        try:
            subprocess.run(
                ["chattr", "-a", log_path],
                check=True, capture_output=True, timeout=5,
            )
            return True, "append-only снят"
        except (subprocess.CalledProcessError, FileNotFoundError,
                subprocess.TimeoutExpired) as exc:
            return False, f"chattr -a не сработал: {exc}"
