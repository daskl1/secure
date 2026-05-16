# daemon/config_manager.py
"""
Менеджер конфигурации системы.
"""

from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import yaml

from ipc_protocol import SYSTEM_PATHS_BLACKLIST


@dataclass
class BlockConfig:
    """Параметры блочного хеширования."""

    size: int = 64 * 1024
    algorithm: str = "sha256"


@dataclass
class RansomwareThresholds:
    """Пороги обнаружения ransomware-атаки."""

    files_count: int = 10
    time_window: int = 10
    block_change_percent: int = 70
    entropy_threshold: float = 7.5


@dataclass
class MonitoringConfig:
    """Настройки мониторинга файлов."""

    fallback_interval: int = 60
    use_inotify: bool = True


@dataclass
class PreventionConfig:
    """
    Параметры превентивной защиты.
    """

    use_immutable: bool = True
    auto_unlock_in_update: bool = True
    immutable_log: bool = True


@dataclass
class SystemConfig:
    """Корневая конфигурация системы."""

    protected_paths: List[str] = field(default_factory=list)
    block_config: BlockConfig = field(default_factory=BlockConfig)
    ransomware_thresholds: RansomwareThresholds = field(default_factory=RansomwareThresholds)
    monitoring: MonitoringConfig = field(default_factory=MonitoringConfig)
    prevention: PreventionConfig = field(default_factory=PreventionConfig)
    storage_path: str = "/var/lib/secure_fs_guard/storage"
    log_path: str = "/var/log/secure_fs_guard/system.log"
    ipc_socket: str = "/var/run/secure_fs_guard.sock"


class PathValidationError(ValueError):
    """Ошибка валидации защищаемого пути."""


class ConfigManager:
    """Менеджер конфигурации (загрузка/сохранение/валидация)."""

    def __init__(self, config_path: str = "/etc/secure_fs_guard/system.yaml") -> None:
        self.config_path: str = config_path
        self._config: SystemConfig = SystemConfig()

    def load(self) -> bool:
        """
        Загрузить конфигурацию из YAML-файла.
        """
        try:
            if not os.path.exists(self.config_path):
                self._create_default_config()
                self._ensure_runtime_directories()
                return True

            with open(self.config_path, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}

            self._config.protected_paths = list(data.get("protected_paths") or [])

            if "block_config" in data:
                bc = data["block_config"] or {}
                self._config.block_config = BlockConfig(
                    size=int(bc.get("size", 64 * 1024)),
                    algorithm=str(bc.get("algorithm", "sha256")),
                )

            if "ransomware_thresholds" in data:
                rt = data["ransomware_thresholds"] or {}
                self._config.ransomware_thresholds = RansomwareThresholds(
                    files_count=int(rt.get("files_count", 10)),
                    time_window=int(rt.get("time_window", 10)),
                    block_change_percent=int(rt.get("block_change_percent", 70)),
                    entropy_threshold=float(rt.get("entropy_threshold", 7.5)),
                )

            if "monitoring" in data:
                mc = data["monitoring"] or {}
                self._config.monitoring = MonitoringConfig(
                    fallback_interval=int(mc.get("fallback_interval", 60)),
                    use_inotify=bool(mc.get("use_inotify", True)),
                )

            if "prevention" in data:
                pc = data["prevention"] or {}
                self._config.prevention = PreventionConfig(
                    use_immutable=bool(pc.get("use_immutable", True)),
                    auto_unlock_in_update=bool(pc.get("auto_unlock_in_update", True)),
                    immutable_log=bool(pc.get("immutable_log", True)),
                )

            self._config.storage_path = str(
                data.get("storage_path") or self._config.storage_path
            )
            self._config.log_path = str(data.get("log_path") or self._config.log_path)
            self._config.ipc_socket = str(data.get("ipc_socket") or self._config.ipc_socket)

            self._ensure_runtime_directories()
            return True

        except (OSError, yaml.YAMLError) as exc:
            print(f"Ошибка загрузки конфигурации: {exc}")
            return False

    def save(self) -> bool:
        """Сохранить текущую конфигурацию в YAML-файл."""
        try:
            config_dir = os.path.dirname(self.config_path)
            Path(config_dir).mkdir(parents=True, exist_ok=True, mode=0o755)

            data = {
                "protected_paths": self._config.protected_paths,
                "block_config": {
                    "size": self._config.block_config.size,
                    "algorithm": self._config.block_config.algorithm,
                },
                "ransomware_thresholds": {
                    "files_count": self._config.ransomware_thresholds.files_count,
                    "time_window": self._config.ransomware_thresholds.time_window,
                    "block_change_percent": self._config.ransomware_thresholds.block_change_percent,
                    "entropy_threshold": self._config.ransomware_thresholds.entropy_threshold,
                },
                "monitoring": {
                    "fallback_interval": self._config.monitoring.fallback_interval,
                    "use_inotify": self._config.monitoring.use_inotify,
                },
                "prevention": {
                    "use_immutable": self._config.prevention.use_immutable,
                    "auto_unlock_in_update": self._config.prevention.auto_unlock_in_update,
                    "immutable_log": self._config.prevention.immutable_log,
                },
                "storage_path": self._config.storage_path,
                "log_path": self._config.log_path,
                "ipc_socket": self._config.ipc_socket,
            }
            with open(self.config_path, "w", encoding="utf-8") as fh:
                yaml.dump(data, fh, default_flow_style=False, allow_unicode=True)
            os.chmod(self.config_path, 0o644)
            return True
        except OSError as exc:
            print(f"Ошибка сохранения конфигурации: {exc}")
            return False

    def _create_default_config(self) -> None:
        """Создать конфигурацию со значениями по умолчанию и сохранить её."""
        self._config = SystemConfig(
            protected_paths=[],
            block_config=BlockConfig(),
            ransomware_thresholds=RansomwareThresholds(),
            monitoring=MonitoringConfig(),
        )
        self.save()

    def _ensure_runtime_directories(self) -> None:
        """Создать необходимые runtime-директории с правами."""
        directories = [
            (self._config.storage_path, 0o700),
            (os.path.dirname(self._config.log_path), 0o700),
            (os.path.dirname(self._config.ipc_socket), 0o755),
        ]
        for path, mode in directories:
            if not path:
                continue
            Path(path).mkdir(parents=True, exist_ok=True, mode=mode)


    @staticmethod
    def validate_path(path: str) -> None:
        """
        Проверить допустимость защищаемого пути.
        """
        if not path or not path.strip():
            raise PathValidationError("Путь не может быть пустым")

        path = path.strip()
        normalized = os.path.normpath(path)

        if normalized in SYSTEM_PATHS_BLACKLIST:
            raise PathValidationError(
                f"Нельзя защищать системный путь: {normalized}"
            )
        for blocked in SYSTEM_PATHS_BLACKLIST:
            if blocked == "/":
                continue
            if normalized == blocked or normalized.startswith(blocked + os.sep):
                raise PathValidationError(
                    f"Путь находится внутри системной директории: {blocked}"
                )

    def add_protected_path(self, path: str) -> bool:
        """
        Добавить путь в список защищаемых.
        """
        self.validate_path(path)
        if path not in self._config.protected_paths:
            self._config.protected_paths.append(path)
            return self.save()
        return True

    def remove_protected_path(self, path: str) -> bool:
        if path in self._config.protected_paths:
            self._config.protected_paths.remove(path)
            return self.save()
        return True


    @staticmethod
    def expand_paths(paths: List[str]) -> List[str]:
        """
        Развернуть список путей с учётом ~ и glob-паттернов.
        """
        result: List[str] = []
        for raw in paths:
            expanded = os.path.expanduser(raw.strip())
            if any(ch in expanded for ch in "*?[]"):
                matches = sorted(glob.glob(expanded))
                result.extend(matches)
            else:
                if os.path.exists(expanded):
                    result.append(expanded)
        return result

    def update_monitoring(self, fallback_interval: Optional[int] = None,
                          use_inotify: Optional[bool] = None) -> bool:
        """Обновить параметры мониторинга."""
        if fallback_interval is not None:
            if fallback_interval < 1:
                raise ValueError("fallback_interval должен быть положительным")
            self._config.monitoring.fallback_interval = int(fallback_interval)
        if use_inotify is not None:
            self._config.monitoring.use_inotify = bool(use_inotify)
        return self.save()

    def update_ransomware_thresholds(
        self,
        files_count: Optional[int] = None,
        time_window: Optional[int] = None,
        block_change_percent: Optional[int] = None,
        entropy_threshold: Optional[float] = None,
    ) -> bool:
        """Обновить пороги обнаружения ransomware."""
        rt = self._config.ransomware_thresholds
        if files_count is not None:
            rt.files_count = max(1, int(files_count))
        if time_window is not None:
            rt.time_window = max(1, int(time_window))
        if block_change_percent is not None:
            rt.block_change_percent = max(1, min(100, int(block_change_percent)))
        if entropy_threshold is not None:
            rt.entropy_threshold = max(0.0, min(8.0, float(entropy_threshold)))
        return self.save()

    def get_config(self) -> SystemConfig:
        return self._config
