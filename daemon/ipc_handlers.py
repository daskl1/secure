# daemon/ipc_handlers.py
"""
Регистр обработчиков IPC-команд.
"""

from __future__ import annotations

import os
import threading
from typing import TYPE_CHECKING

from ipc_protocol import IPCCommand, IPCResponse
from ipc_server import PeerCredentials
from integrity_engine import ChangeType

if TYPE_CHECKING:
    from main import SecureFSGuard


class IPCHandlerRegistry:
    """Коллекция методов-обработчиков IPC-команд службы."""

    def __init__(self, system: "SecureFSGuard") -> None:
        self.system = system

    def register_all(self) -> None:
        server = self.system.ipc_server
        # Статус
        server.register_handler(IPCCommand.GET_STATUS, self.get_status)
        server.register_handler(IPCCommand.GET_STATISTICS, self.get_statistics)
        server.register_handler(IPCCommand.GET_LOGS, self.get_logs)
        # Режимы
        server.register_handler(IPCCommand.ENTER_INIT_MODE, self.enter_init_mode)
        server.register_handler(IPCCommand.EXIT_INIT_MODE, self.exit_init_mode)
        server.register_handler(IPCCommand.ENTER_UPDATE_MODE, self.enter_update_mode)
        server.register_handler(IPCCommand.EXIT_UPDATE_MODE, self.exit_update_mode)
        server.register_handler(IPCCommand.EXIT_EMERGENCY_MODE, self.exit_emergency_mode)
        # Пути
        server.register_handler(IPCCommand.ADD_PATH, self.add_path)
        server.register_handler(IPCCommand.REMOVE_PATH, self.remove_path)
        server.register_handler(IPCCommand.GET_PATHS, self.get_paths)
        # Файлы
        server.register_handler(IPCCommand.GET_FILES, self.get_files)
        server.register_handler(IPCCommand.GET_FILE_INFO, self.get_file_info)
        server.register_handler(IPCCommand.CHECK_FILE, self.check_file)
        server.register_handler(IPCCommand.CHECK_ALL_FILES, self.check_all_files)
        server.register_handler(IPCCommand.RESTORE_FILE, self.restore_file)
        server.register_handler(IPCCommand.RESTORE_ALL_FILES, self.restore_all_files)
        # Мониторинг
        server.register_handler(IPCCommand.START_MONITORING, self.start_monitoring)
        server.register_handler(IPCCommand.STOP_MONITORING, self.stop_monitoring)
        server.register_handler(IPCCommand.PAUSE_MONITORING, self.pause_monitoring)
        server.register_handler(IPCCommand.RESUME_MONITORING, self.resume_monitoring)
        # Инициализация
        server.register_handler(IPCCommand.INITIALIZE_BASELINE, self.initialize_baseline)
        server.register_handler(IPCCommand.INITIALIZE_PATH, self.initialize_path)
        # Конфигурация
        server.register_handler(IPCCommand.GET_CONFIG, self.get_config)
        server.register_handler(IPCCommand.UPDATE_CONFIG, self.update_config)
        # Система
        server.register_handler(IPCCommand.PING, self.ping)
        server.register_handler(IPCCommand.SHUTDOWN, self.shutdown)

    def get_status(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        return IPCResponse(success=True, data={
            "is_running": self.system.is_running,
            "mode": self.system.auth_manager.get_current_mode().value,
            "mode_info": self.system.auth_manager.get_status(),
            "protected_files": self.system.hash_storage.get_files_count(),
            "pending_init_files": len(self.system.hash_storage.get_pending_files()),
            "statistics": self.system.stats,
            "monitoring": self.system.watcher.get_statistics(),
            "storage": self.system.hash_storage.get_statistics(),
            "daemon_uid": os.geteuid(),
            "client_uid": creds.uid,
        })

    def get_statistics(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        return IPCResponse(success=True, data={
            "system": self.system.stats,
            "storage": self.system.hash_storage.get_statistics(),
            "monitoring": self.system.watcher.get_statistics(),
            "integrity": self.system.integrity_engine.get_modification_statistics(),
            "auth": self.system.auth_manager.get_status(),
            "ipc": self.system.ipc_server.get_statistics(),
        })

    def get_logs(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        lines = int(params.get("lines", 100))
        lines = max(1, min(lines, 10000))
        return IPCResponse(success=True, data={
            "logs": self.system.logger.get_recent_logs(lines),
        })

    def enter_init_mode(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        admin = params.get("admin_user", f"uid={creds.uid}")
        success, message = self.system.auth_manager.enter_init_mode(admin)
        if success:
            self.system.logger.init_mode_enabled(admin)
        return IPCResponse(success=success, data={"message": message})

    def exit_init_mode(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        admin = params.get("admin_user", f"uid={creds.uid}")
        success, message = self.system.auth_manager.exit_init_mode(admin)
        if success:
            self.system.logger.init_mode_disabled()
        return IPCResponse(success=success, data={"message": message})

    def enter_update_mode(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        admin = params.get("admin_user", f"uid={creds.uid}")
        timeout = int(params.get("timeout", 300))
        success, message, token = self.system.auth_manager.enter_update_mode(
            admin_user=admin, admin_uid=creds.uid, timeout=timeout,
        )
        if success:
            self.system.logger.update_mode_enabled(admin, timeout)
            self.system.watcher.pause()
            prevention = self.system.config_manager.get_config().prevention
            if prevention.use_immutable and prevention.auto_unlock_in_update:
                files = self.system.hash_storage.get_all_files()
                ok, errors = self.system.recovery_engine.bulk_unblock(files)
                self.system.logger.admin_action(
                    "Снята превентивная блокировка для UPDATE",
                    admin=admin,
                    details=f"unblocked={ok}, errors={errors}",
                )
        return IPCResponse(success=success, data={"message": message, "token": token})

    def exit_update_mode(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        admin = params.get("admin_user", f"uid={creds.uid}")
        success, message = self.system.auth_manager.exit_update_mode(admin)
        if success:
            self.system.logger.update_mode_disabled()
            self.system.watcher.resume()
            prevention = self.system.config_manager.get_config().prevention
            if prevention.use_immutable and prevention.auto_unlock_in_update:
                files = self.system.hash_storage.get_all_files()
                ok = 0
                for fp in files:
                    success_lock, _ = self.system.recovery_engine.block_file(
                        fp, permanent=True,
                    )
                    if success_lock:
                        ok += 1
                self.system.logger.admin_action(
                    "Восстановлена превентивная блокировка после UPDATE",
                    admin=admin,
                    details=f"locked={ok}/{len(files)}",
                )
        return IPCResponse(success=success, data={"message": message})

    def exit_emergency_mode(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        admin = params.get("admin_user", f"uid={creds.uid}")
        success, message = self.system.auth_manager.exit_emergency_mode(admin)
        if success:
            self.system.logger.admin_action("Выход из защищеного режима", admin)
            self.system.watcher.resume()
        return IPCResponse(success=success, data={"message": message})

    def add_path(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        path = params.get("path")
        if not path:
            return IPCResponse(success=False, error="Не указан путь")
        admin = params.get("admin_user", f"uid={creds.uid}")
        try:
            added = self.system.add_protected_path(path, admin)
        except ValueError as exc:
            return IPCResponse(success=False, error=str(exc))

        return IPCResponse(success=True, data={
            "message": f"Путь добавлен: {path}",
            "pending_files": added,
            "hint": (
                "Файлы помечены как ожидающие инициализации. "
                "Для создания эталонного состояния войдите в режим "
                "инициализации и запустите INITIALIZE_PATH."
            ),
        })

    def remove_path(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        path = params.get("path")
        if not path:
            return IPCResponse(success=False, error="Не указан путь")
        admin = params.get("admin_user", f"uid={creds.uid}")

        if not self.system.config_manager.remove_protected_path(path):
            return IPCResponse(success=False, error="Не удалось удалить путь")

        self.system.watcher.remove_path(path)

        affected = self._files_matching_path(path)
        unblocked = 0
        removed_records = 0
        for file_path in affected:
            if self.system.recovery_engine._try_remove_immutable(file_path):
                unblocked += 1
            self.system.recovery_engine.unblock_file(file_path)
            if self.system.hash_storage.remove_file(file_path):
                removed_records += 1

        self.system.logger.path_removed(path, admin)
        if unblocked > 0 or removed_records > 0:
            self.system.logger.admin_action(
                "Снята защита с файлов после удаления пути",
                admin=admin,
                details=f"unblocked={unblocked}, removed_from_db={removed_records}",
            )
        return IPCResponse(success=True, data={
            "message": f"Путь удалён: {path}",
            "files_unblocked": unblocked,
            "records_removed": removed_records,
        })

    def _files_matching_path(self, path: str) -> list[str]:
        """
        Найти все файлы в БД, относящиеся к удаляемому пути.
        """
        import os
        all_db_files = self.system.hash_storage.get_all_files()

        from config_manager import ConfigManager
        expanded_roots = ConfigManager.expand_paths([path])
        if not expanded_roots:
            normalized = os.path.normpath(path)
            expanded_roots = [normalized]

        result: list[str] = []
        for db_file in all_db_files:
            for root in expanded_roots:
                if db_file == root:
                    result.append(db_file)
                    break
                if db_file.startswith(root.rstrip(os.sep) + os.sep):
                    result.append(db_file)
                    break
        return result

    def get_paths(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        paths = self.system.config_manager.get_config().protected_paths
        return IPCResponse(success=True, data={"paths": list(paths)})

    def get_files(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        return IPCResponse(success=True, data={
            "files": self.system.hash_storage.get_all_files(),
            "pending": self.system.hash_storage.get_pending_files(),
        })

    def get_file_info(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        file_path = params.get("file_path")
        if not file_path:
            return IPCResponse(success=False, error="Не указан путь к файлу")
        record = self.system.hash_storage.get_file(file_path)
        if record is None:
            return IPCResponse(success=False, error="Файл не найден в хранилище")
        return IPCResponse(success=True, data={
            "file_path": record.file_path,
            "file_size": record.file_size,
            "blocks_count": record.blocks_count,
            "is_trusted": record.is_trusted,
            "is_pending_init": record.is_pending_init,
            "created_at": record.created_at,
            "updated_at": record.updated_at,
            "backup_path": record.backup_path,
        })

    def check_file(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        file_path = params.get("file_path")
        if not file_path:
            return IPCResponse(success=False, error="Не указан путь к файлу")
        record = self.system.hash_storage.get_file(file_path)
        if record is None:
            return IPCResponse(success=False, error="Файл не найден в хранилище")
        if record.is_pending_init:
            return IPCResponse(success=False, error=(
                "Файл не проинициализирован. "
                "Создайте эталон в режиме инициализации."
            ))
        result = self.system.integrity_engine.check_integrity(
            file_path=file_path,
            reference_hashes=record.block_hashes,
            is_update_mode=self.system.auth_manager.is_update_mode(),
        )
        return IPCResponse(success=True, data={
            "change_type": result.change_type.value,
            "blocks_total": result.blocks_total,
            "blocks_changed": result.blocks_changed,
            "change_percent": result.change_percent,
            "entropy": result.entropy,
            "message": result.message,
        })

    def check_all_files(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        """Проверить все файлы в хранилище."""
        results: list[dict] = []
        total_changed = 0
        for file_path in self.system.hash_storage.get_all_files():
            record = self.system.hash_storage.get_file(file_path)
            if record is None or record.is_pending_init:
                continue
            result = self.system.integrity_engine.check_integrity(
                file_path=file_path,
                reference_hashes=record.block_hashes,
                is_update_mode=self.system.auth_manager.is_update_mode(),
            )
            if result.change_type != ChangeType.NO_CHANGE:
                total_changed += 1
            results.append({
                "file_path": file_path,
                "change_type": result.change_type.value,
                "change_percent": result.change_percent,
                "message": result.message,
            })
        return IPCResponse(success=True, data={
            "total": len(results),
            "changed": total_changed,
            "results": results,
        })

    def restore_file(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        file_path = params.get("file_path")
        if not file_path:
            return IPCResponse(success=False, error="Не указан путь к файлу")
        record = self.system.hash_storage.get_file(file_path)
        if record is None or not record.backup_path:
            return IPCResponse(success=False, error="Резервная копия не найдена")
        result = self.system.recovery_engine.restore_from_backup(
            file_path, record.backup_path
        )
        if result.success:
            self.system.logger.file_restored(file_path, "manual")
        return IPCResponse(success=result.success, data={"message": result.message})

    def restore_all_files(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        """
        Массовое восстановление всех файлов в защите из резервных копий.
        """
        admin = params.get("admin_user", f"uid={creds.uid}")
        all_files = self.system.hash_storage.get_all_files()
        if not all_files:
            return IPCResponse(success=True, data={
                "message": "В защите нет файлов",
                "total": 0, "restored": 0, "skipped": 0, "errors": 0,
            })

        self.system.logger.admin_action(
            "Запрошено массовое восстановление",
            admin=admin, details=f"files={len(all_files)}",
        )

        restored = 0
        skipped = 0
        errors = 0
        for path in all_files:
            record = self.system.hash_storage.get_file(path)
            if record is None or record.is_pending_init or not record.backup_path:
                skipped += 1
                continue
            result = self.system.recovery_engine.restore_from_backup(
                path, record.backup_path
            )
            if result.success:
                restored += 1
                self.system.logger.file_restored(path, "bulk_restore")
            else:
                errors += 1
                self.system.logger.error(
                    f"Не удалось восстановить {path}: {result.message}"
                )
        self.system.logger.admin_action(
            "Массовое восстановление завершено",
            admin=admin,
            details=f"restored={restored}, skipped={skipped}, errors={errors}",
        )
        return IPCResponse(success=True, data={
            "message": f"Восстановлено {restored} из {len(all_files)} файлов",
            "total": len(all_files),
            "restored": restored,
            "skipped": skipped,
            "errors": errors,
        })

    def start_monitoring(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        self.system.watcher.start()
        return IPCResponse(success=True, data={"message": "Мониторинг запущен"})

    def stop_monitoring(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        self.system.watcher.stop()
        return IPCResponse(success=True, data={"message": "Мониторинг остановлен"})

    def pause_monitoring(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        self.system.watcher.pause()
        return IPCResponse(success=True, data={"message": "Мониторинг приостановлен"})

    def resume_monitoring(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        self.system.watcher.resume()
        return IPCResponse(success=True, data={"message": "Мониторинг возобновлён"})


    def initialize_baseline(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        if not self.system.auth_manager.is_init_mode():
            return IPCResponse(success=False, error="Требуется режим инициализации")
        thread = threading.Thread(
            target=self.system.perform_initialization,
            daemon=True,
            name="InitBaselineThread",
        )
        thread.start()
        return IPCResponse(success=True, data={"message": "Инициализация запущена"})

    def initialize_path(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        """Проинициализировать конкретный путь (удобно после add_path)."""
        if not self.system.auth_manager.is_init_mode():
            return IPCResponse(success=False, error="Требуется режим инициализации")
        path = params.get("path")
        if not path:
            return IPCResponse(success=False, error="Не указан путь")
        thread = threading.Thread(
            target=self.system.perform_initialization,
            args=(path,),
            daemon=True,
            name="InitPathThread",
        )
        thread.start()
        return IPCResponse(success=True, data={"message": f"Инициализация {path} запущена"})

    def get_config(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        config = self.system.config_manager.get_config()
        return IPCResponse(success=True, data={
            "protected_paths": list(config.protected_paths),
            "block_size": config.block_config.size,
            "algorithm": config.block_config.algorithm,
            "fallback_interval": config.monitoring.fallback_interval,
            "use_inotify": config.monitoring.use_inotify,
            "ransomware_thresholds": {
                "files_count": config.ransomware_thresholds.files_count,
                "time_window": config.ransomware_thresholds.time_window,
                "block_change_percent": config.ransomware_thresholds.block_change_percent,
                "entropy_threshold": config.ransomware_thresholds.entropy_threshold,
            },
        })

    def update_config(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        admin = params.get("admin_user", f"uid={creds.uid}")
        changes: list[str] = []

        monitoring = params.get("monitoring") or {}
        if "fallback_interval" in params:  # для обратной совместимости
            monitoring["fallback_interval"] = params["fallback_interval"]
        if monitoring:
            try:
                self.system.config_manager.update_monitoring(
                    fallback_interval=monitoring.get("fallback_interval"),
                    use_inotify=monitoring.get("use_inotify"),
                )
                changes.append("monitoring")
                if "fallback_interval" in monitoring:
                    self.system.watcher.fallback_interval = int(
                        monitoring["fallback_interval"]
                    )
                if "use_inotify" in monitoring:
                    self.system.watcher.set_use_inotify(
                        bool(monitoring["use_inotify"])
                    )
            except (ValueError, TypeError) as exc:
                return IPCResponse(success=False, error=f"Ошибка параметров: {exc}")

        thresholds = params.get("ransomware_thresholds")
        if thresholds:
            try:
                self.system.config_manager.update_ransomware_thresholds(
                    files_count=thresholds.get("files_count"),
                    time_window=thresholds.get("time_window"),
                    block_change_percent=thresholds.get("block_change_percent"),
                    entropy_threshold=thresholds.get("entropy_threshold"),
                )
                changes.append("ransomware_thresholds")
                new_cfg = self.system.config_manager.get_config().ransomware_thresholds
                self.system.integrity_engine.apply_thresholds({
                    "files_count": new_cfg.files_count,
                    "time_window": new_cfg.time_window,
                    "block_change_percent": new_cfg.block_change_percent,
                    "entropy_threshold": new_cfg.entropy_threshold,
                })
            except (ValueError, TypeError) as exc:
                return IPCResponse(success=False, error=f"Ошибка порогов: {exc}")

        if not changes:
            return IPCResponse(success=False, error="Не указаны параметры для обновления")

        self.system.logger.config_changed(admin=admin, changes=",".join(changes))
        return IPCResponse(success=True, data={
            "message": "Конфигурация обновлена",
            "changes": changes,
        })

    def ping(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        return IPCResponse(success=True, data={"message": "pong", "uid": creds.uid})

    def shutdown(self, params: dict, creds: PeerCredentials) -> IPCResponse:
        admin = params.get("admin_user", f"uid={creds.uid}")
        self.system.logger.admin_action("Остановка системы", admin)
        threading.Thread(target=self.system.shutdown, daemon=True).start()
        return IPCResponse(success=True, data={"message": "Система останавливается"})
