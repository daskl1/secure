#!/usr/bin/env python3
# daemon/main.py
"""
Secure FS Guard — главный модуль службы.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import time
from pathlib import Path
from typing import Optional

from auth import AuthManager
from config_manager import ConfigManager
from hash_storage import FileRecord, HashStorage
from integrity_engine import ChangeType, IntegrityCheckResult, IntegrityEngine
from ipc_handlers import IPCHandlerRegistry
from ipc_server import IPCServer
from keystore import HMACKeystore, KeystoreError
from logger import SecurityLogger
from recovery import RecoveryEngine
from watcher import FileWatcher, WatchEvent, WatchEventType


class SecureFSGuard:
    BOOT_BANNER_WIDTH = 60

    def __init__(self, config_path: str = "/etc/secure_fs_guard/system.yaml") -> None:
        if os.geteuid() != 0:
            sys.stderr.write(
                "ОШИБКА: Служба должна быть запущена от имени root (euid != 0)\n"
            )
            sys.exit(1)

        self.config_path = config_path
        self.is_running = False

        self.config_manager: Optional[ConfigManager] = None
        self.logger: Optional[SecurityLogger] = None
        self.hash_storage: Optional[HashStorage] = None
        self.integrity_engine: Optional[IntegrityEngine] = None
        self.watcher: Optional[FileWatcher] = None
        self.recovery_engine: Optional[RecoveryEngine] = None
        self.auth_manager: Optional[AuthManager] = None
        self.ipc_server: Optional[IPCServer] = None
        self._handlers: Optional[IPCHandlerRegistry] = None

        self.stats = {
            "files_checked": 0,
            "violations_detected": 0,
            "files_restored": 0,
            "ransomware_detected": 0,
        }

        self._print_banner("Secure FS Guard - Система контроля целостности")

    def initialize(self) -> bool:
        try:
            print("\n[1/8] Загрузка конфигурации...")
            self.config_manager = ConfigManager(self.config_path)
            if not self.config_manager.load():
                print("ОШИБКА: Не удалось загрузить конфигурацию")
                return False
            config = self.config_manager.get_config()
            print(f"  Конфигурация: {self.config_path}")
            print(f"  Защищаемых путей: {len(config.protected_paths)}")
            print(f"  Размер блока:    {config.block_config.size // 1024} КБ")

            print("\n[2/8] Инициализация логгера...")
            self.logger = SecurityLogger(config.log_path)
            self.logger.system_start()
            print(f"  Лог-файл: {config.log_path}")

            print("\n[3/8] Инициализация хранилища эталонных состояний...")
            keystore_path = os.path.join(
                os.path.dirname(self.config_path), "keys", "hmac.key"
            )
            keystore = HMACKeystore(keystore_path)
            try:
                hmac_key = keystore.load_or_create()
            except KeystoreError as exc:
                print(f"ОШИБКА КЛЮЧА HMAC: {exc}")
                return False

            storage_path = os.path.join(config.storage_path, "hashes.db")
            self.hash_storage = HashStorage(storage_path, hmac_key=hmac_key)
            stats = self.hash_storage.get_statistics()
            print(f"  Хранилище: {storage_path}")
            print(f"  Ключ HMAC: {keystore_path}")
            print(f"  Файлов:            {stats['total_files']}")
            print(f"  Ожидают инициал.:  {stats['pending_init_files']}")

            checked, tampered = self.hash_storage.verify_all_hmacs()
            if tampered:
                print(f"  ВНИМАНИЕ: обнаружены повреждённые подписи: {len(tampered)}")
                for path in tampered[:5]:
                    print(f"    {path}")
                if len(tampered) > 5:
                    print(f"    ... и ещё {len(tampered) - 5}")
            elif checked > 0:
                print(f"  Подписи HMAC: {checked}/{checked} валидны")

            print("\n[4/8] Инициализация движка целостности...")
            self.integrity_engine = IntegrityEngine(
                block_size=config.block_config.size,
                ransomware_thresholds={
                    "files_count": config.ransomware_thresholds.files_count,
                    "time_window": config.ransomware_thresholds.time_window,
                    "block_change_percent": config.ransomware_thresholds.block_change_percent,
                    "entropy_threshold": config.ransomware_thresholds.entropy_threshold,
                },
            )
            print(f"  Порог ransomware: {config.ransomware_thresholds.files_count} файлов за "
                  f"{config.ransomware_thresholds.time_window} сек")

            print("\n[5/8] Инициализация движка восстановления...")
            backup_dir = os.path.join(config.storage_path, "backups")
            quarantine_dir = os.path.join(config.storage_path, "quarantine")
            self.recovery_engine = RecoveryEngine(
                backup_dir=backup_dir,
                quarantine_dir=quarantine_dir,
                block_size=config.block_config.size,
            )
            print(f"  Резервные копии: {backup_dir}")
            print(f"  Карантин:        {quarantine_dir}")

            if config.prevention.immutable_log:
                ok, message = self.recovery_engine.make_log_append_only(config.log_path)
                if ok:
                    print(f"  Append-only лог: включено")
                else:
                    print(f"  Append-only лог: {message}")

            print("\n[6/8] Инициализация менеджера авторизации...")
            self.auth_manager = AuthManager()
            print(f"  Режим: {self.auth_manager.get_current_mode().value}")

            if tampered:
                self.logger.error(
                    "Обнаружены повреждённые HMAC-подписи в БД эталонов",
                    files=len(tampered),
                )
                for path in tampered[:10]:
                    self.logger.error(f"Битая подпись: {path}")
                self.auth_manager.enter_emergency_mode(
                    f"Обнаружено {len(tampered)} файлов с битыми HMAC-подписями"
                )
                self.logger.emergency_mode_activated(
                    "Целостность БД эталонов нарушена"
                )

            print("\n[7/8] Инициализация мониторинга файлов...")
            self.watcher = FileWatcher(
                protected_paths=list(config.protected_paths),
                callback=self._on_file_event,
                use_inotify=config.monitoring.use_inotify,
                fallback_interval=config.monitoring.fallback_interval,
            )
            print(f"  inotify: {'включён' if self.watcher.use_inotify else 'выключен'}")
            print(f"  Fallback: {config.monitoring.fallback_interval} сек")

            print("\n[8/8] Инициализация IPC-сервера...")
            self.ipc_server = IPCServer(config.ipc_socket)
            self.ipc_server.set_log_callback(
                lambda msg: self.logger.admin_action("IPC", details=msg)
            )
            self.ipc_server.set_unauthorized_callback(
                lambda creds: self.logger.ipc_unauthorized(
                    f"uid={creds.uid}, pid={creds.pid}"
                )
            )

            self._handlers = IPCHandlerRegistry(self)
            self._handlers.register_all()

            if not self.ipc_server.start():
                print("ОШИБКА: Не удалось запустить IPC-сервер")
                return False
            print(f"  Socket: {config.ipc_socket} (права 0600, только root)")

            self._print_banner("Все подсистемы инициализированы успешно")
            return True
        except Exception as exc:
            print(f"\nОШИБКА ИНИЦИАЛИЗАЦИИ: {exc}")
            if self.logger:
                self.logger.error(f"Ошибка инициализации: {exc}")
            return False

    def _print_banner(self, text: str) -> None:
        line = "=" * self.BOOT_BANNER_WIDTH
        print(line)
        print(text)
        print(line)

    def add_protected_path(self, path: str, admin: str) -> int:
        """
        Добавить путь в защищаемые.
        """
        assert self.config_manager is not None
        assert self.hash_storage is not None
        assert self.watcher is not None
        assert self.logger is not None

        self.config_manager.add_protected_path(path)
        self.watcher.add_path(path)
        self.logger.path_added(path, admin)

        block_size = self.config_manager.get_config().block_config.size
        registered = 0
        for expanded in ConfigManager.expand_paths([path]):
            if os.path.isfile(expanded):
                try:
                    size = os.path.getsize(expanded)
                except OSError:
                    continue
                if not self.hash_storage.file_exists(expanded):
                    if self.hash_storage.register_pending(expanded, size, block_size):
                        registered += 1
            elif os.path.isdir(expanded):
                for root, _, files in os.walk(expanded):
                    for fname in files:
                        full = os.path.join(root, fname)
                        try:
                            size = os.path.getsize(full)
                        except OSError:
                            continue
                        if not self.hash_storage.file_exists(full):
                            if self.hash_storage.register_pending(full, size, block_size):
                                registered += 1

        if registered > 0:
            self.logger.file_pending_init(path, registered)
        return registered

    def perform_initialization(self, only_path: Optional[str] = None) -> None:
        """Запустить инициализацию эталонного состояния."""
        assert self.config_manager is not None
        assert self.logger is not None
        assert self.hash_storage is not None

        self.logger.admin_action(
            "Начало инициализации эталонного состояния",
            details=only_path or "все защищаемые пути",
        )
        total_files = 0
        config = self.config_manager.get_config()
        targets = [only_path] if only_path else list(config.protected_paths)

        for base in targets:
            for expanded in ConfigManager.expand_paths([base]):
                if os.path.isfile(expanded):
                    try:
                        self._initialize_file(expanded)
                        total_files += 1
                    except Exception as exc:
                        self.logger.error(
                            f"Ошибка инициализации {expanded}: {exc}"
                        )
                elif os.path.isdir(expanded):
                    for root, _, files in os.walk(expanded):
                        for fname in files:
                            fp = os.path.join(root, fname)
                            try:
                                self._initialize_file(fp)
                                total_files += 1
                            except Exception as exc:
                                self.logger.error(
                                    f"Ошибка инициализации {fp}: {exc}"
                                )

        self.logger.admin_action(
            "Инициализация завершена",
            details=f"Обработано файлов: {total_files}",
        )
        if self.ipc_server is not None:
            self.ipc_server.broadcast_notification(
                "initialization_complete", {"total_files": total_files}
            )

    def _initialize_file(self, file_path: str) -> None:
        assert self.integrity_engine is not None
        assert self.recovery_engine is not None
        assert self.hash_storage is not None
        assert self.logger is not None
        assert self.config_manager is not None

        block_hashes, file_size = self.integrity_engine.compute_file_hashes(file_path)
        success, backup_path = self.recovery_engine.create_backup(file_path)
        self.hash_storage.add_file(
            file_path=file_path,
            file_size=file_size,
            block_size=self.config_manager.get_config().block_config.size,
            block_hashes=block_hashes,
            backup_path=backup_path if success else None,
            is_pending_init=False,
        )
        self.logger.file_added(file_path, len(block_hashes))
        if success:
            self.logger.backup_created(file_path, backup_path)

        prevention = self.config_manager.get_config().prevention
        if prevention.use_immutable:
            self.recovery_engine.block_file(file_path, permanent=True)


    def _on_file_event(self, event: WatchEvent) -> None:
        if os.path.isdir(event.file_path):
            return
        assert self.hash_storage is not None

        if not self.hash_storage.file_exists(event.file_path):
            # Файл не в защите — игнорируем
            return
        record = self.hash_storage.get_file(event.file_path)
        if record is None:
            return
        if record.is_pending_init:
            return

        if event.event_type == WatchEventType.MODIFY:
            self._handle_file_modification(event.file_path, record)
        elif event.event_type == WatchEventType.DELETE:
            self._handle_file_deletion(event.file_path, record)

    def _handle_file_modification(self, file_path: str, record: FileRecord) -> None:
        assert self.integrity_engine is not None
        assert self.auth_manager is not None
        assert self.logger is not None

        try:
            result = self.integrity_engine.check_integrity(
                file_path, record.block_hashes, self.auth_manager.is_update_mode()
            )
        except Exception as exc:
            self.logger.error(f"Ошибка проверки {file_path}: {exc}")
            return

        self.stats["files_checked"] += 1

        if result.change_type == ChangeType.NO_CHANGE:
            self.logger.file_verified(file_path)
        elif result.change_type == ChangeType.ALLOWED_CHANGE:
            self._update_baseline(file_path, result)
            self.logger.file_modified_allowed(file_path, result.blocks_changed)
        elif result.change_type in (
            ChangeType.UNAUTHORIZED_CHANGE,
            ChangeType.SUSPICIOUS_CHANGE,
            ChangeType.CRITICAL_CHANGE,
        ):
            self._handle_violation(file_path, result, record)

    def _handle_violation(
        self, file_path: str, result: IntegrityCheckResult, record: FileRecord
    ) -> None:
        assert self.logger is not None
        assert self.integrity_engine is not None
        assert self.ipc_server is not None

        self.stats["violations_detected"] += 1
        self.logger.file_modified_unauthorized(
            file_path, result.blocks_changed, result.blocks_total
        )

        is_ransomware, details = self.integrity_engine.detect_ransomware_pattern()
        if is_ransomware:
            self._handle_ransomware_attack(details)
            return

        if result.change_type == ChangeType.CRITICAL_CHANGE:
            self._restore_file_immediately(file_path, record)
        else:
            self._restore_file_blocks(file_path, record, result.changed_block_indices)

        self.ipc_server.broadcast_notification("violation_detected", {
            "file_path": file_path,
            "change_type": result.change_type.value,
            "blocks_changed": result.blocks_changed,
            "change_percent": result.change_percent,
        })

    def _handle_ransomware_attack(self, details: dict) -> None:
        assert self.logger is not None
        assert self.auth_manager is not None
        assert self.watcher is not None
        assert self.hash_storage is not None
        assert self.recovery_engine is not None
        assert self.ipc_server is not None

        self.stats["ransomware_detected"] += 1
        self.logger.ransomware_detected(
            details.get("files_affected", 0),
            details.get("time_window_seconds", 0),
            details.get("avg_entropy", 0.0),
        )
        self.auth_manager.enter_emergency_mode("Обнаружена атака ransomware")
        self.watcher.pause()

        all_files = self.hash_storage.get_all_files()
        blocked, errors = self.recovery_engine.emergency_block_all(all_files)
        self.logger.emergency_mode_activated(
            f"Заблокировано файлов: {blocked}/{len(all_files)} (ошибок: {errors})"
        )
        self.ipc_server.broadcast_notification("ransomware_detected", details)

    def _restore_file_immediately(self, file_path: str, record: FileRecord) -> None:
        assert self.recovery_engine is not None
        assert self.logger is not None
        if not record.backup_path:
            self.logger.error(f"Нет резервной копии для {file_path}")
            return
        result = self.recovery_engine.restore_from_backup(file_path, record.backup_path)
        if result.success:
            self.stats["files_restored"] += 1
            self.logger.file_restored(file_path, "full_backup")
        else:
            self.logger.error(f"Не удалось восстановить {file_path}: {result.message}")

    def _restore_file_blocks(
        self, file_path: str, record: FileRecord, block_indices: list
    ) -> None:
        assert self.recovery_engine is not None
        assert self.logger is not None
        if not record.backup_path:
            self.logger.error(f"Нет резервной копии для {file_path}")
            return
        result = self.recovery_engine.restore_blocks(
            file_path, record.backup_path, block_indices
        )
        if result.success:
            self.stats["files_restored"] += 1
            self.logger.file_restored(file_path, "block_restore")
        else:
            self.logger.error(
                f"Не удалось восстановить блоки {file_path}: {result.message}"
            )

    def _update_baseline(self, file_path: str, result: IntegrityCheckResult) -> None:
        """Обновить эталон файла в UPDATE-режиме."""
        assert self.recovery_engine is not None
        assert self.hash_storage is not None
        assert self.logger is not None

        success, backup_path = self.recovery_engine.create_backup(file_path)
        try:
            file_size = os.path.getsize(file_path)
        except OSError:
            return
        self.hash_storage.update_file(
            file_path,
            file_size,
            result.current_hashes,
            backup_path if success else None,
        )
        self.logger.hash_updated(file_path, len(result.current_hashes))

    def _handle_file_deletion(self, file_path: str, record: FileRecord) -> None:
        assert self.auth_manager is not None
        assert self.logger is not None
        if self.auth_manager.is_update_mode():
            self.logger.file_modified_allowed(file_path, 0)
        else:
            if record.backup_path:
                self._restore_file_immediately(file_path, record)

    def start(self) -> None:
        assert self.watcher is not None
        assert self.logger is not None
        assert self.auth_manager is not None

        self.is_running = True
        self.watcher.start()
        self.logger.admin_action("Система запущена", details="режим контроля")

        print("\nСистема запущена и работает в фоновом режиме")
        print("  Остановка: Ctrl+C или 'systemctl stop secure-fs-guard'")
        print(f"  Логи:      {self.config_manager.get_config().log_path}\n")

        try:
            while self.is_running:
                time.sleep(1)
                self.auth_manager.cleanup_expired_sessions()
        except KeyboardInterrupt:
            print("\nПолучен сигнал прерывания...")
            self.shutdown()

    def shutdown(self) -> None:
        if not self.is_running:
            return
        print("\nОстановка системы...")
        self.is_running = False
        if self.watcher is not None:
            print("  [1/4] Остановка мониторинга...")
            self.watcher.stop()
        if self.ipc_server is not None:
            print("  [2/4] Остановка IPC-сервера...")
            self.ipc_server.stop()
        if self.hash_storage is not None:
            print("  [3/4] Закрытие хранилища...")
            self.hash_storage.close()
        if self.logger is not None:
            print("  [4/4] Финализация логов...")
            self.logger.system_stop()
        print("Система остановлена.\n")

    def setup_signal_handlers(self) -> None:
        signal.signal(signal.SIGTERM, lambda *_: self.shutdown())
        signal.signal(signal.SIGINT, lambda *_: self.shutdown())


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Secure FS Guard — служба контроля целостности файловой системы"
    )
    parser.add_argument(
        "--config",
        default="/etc/secure_fs_guard/system.yaml",
        help="Путь к файлу конфигурации",
    )
    args = parser.parse_args()

    system = SecureFSGuard(config_path=args.config)
    if not system.initialize():
        sys.stderr.write("\nИнициализация не удалась\n")
        sys.exit(1)

    system.setup_signal_handlers()
    system.start()


if __name__ == "__main__":
    main()
