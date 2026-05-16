# daemon/integrity_engine.py
"""
Движок контроля целостности.
"""

from __future__ import annotations

import hashlib
import math
import os
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Dict, Iterable, List, Optional, Tuple


class ChangeType(Enum):
    """Классификация изменений файла."""

    NO_CHANGE = "NO_CHANGE"
    ALLOWED_CHANGE = "ALLOWED_CHANGE"
    UNAUTHORIZED_CHANGE = "UNAUTHORIZED_CHANGE"
    SUSPICIOUS_CHANGE = "SUSPICIOUS_CHANGE"
    CRITICAL_CHANGE = "CRITICAL_CHANGE"


@dataclass
class RansomwareThresholds:
    """Пороги для обнаружения ransomware."""

    files_count: int = 10
    time_window: int = 10
    block_change_percent: int = 70
    entropy_threshold: float = 7.5


@dataclass
class IntegrityCheckResult:
    """Результат проверки целостности одного файла."""

    file_path: str
    change_type: ChangeType
    blocks_total: int
    blocks_changed: int
    change_percent: float
    current_hashes: List[str] = field(default_factory=list)
    reference_hashes: List[str] = field(default_factory=list)
    changed_block_indices: List[int] = field(default_factory=list)
    entropy: float = 0.0
    message: str = ""


@dataclass
class ModificationEvent:
    """Событие модификации файла."""

    file_path: str
    timestamp: datetime
    blocks_changed: int
    blocks_total: int
    change_percent: float
    entropy: float


class IntegrityEngine:
    """Движок проверки целостности и обнаружения паттернов модификации."""

    ENTROPY_SAMPLE_SIZE: int = 1024 * 1024

    def __init__(
        self,
        block_size: int = 65536,
        ransomware_thresholds: Optional[dict] = None,
        history_size: int = 1000,
    ) -> None:
        self.block_size = block_size
        self.hash_algorithm = "sha256"

        thresholds = ransomware_thresholds or {}
        self.thresholds = RansomwareThresholds(
            files_count=int(thresholds.get("files_count", 10)),
            time_window=int(thresholds.get("time_window", 10)),
            block_change_percent=int(thresholds.get("block_change_percent", 70)),
            entropy_threshold=float(thresholds.get("entropy_threshold", 7.5)),
        )

        self._history: deque[ModificationEvent] = deque(maxlen=history_size)

    def compute_file_hashes(self, file_path: str) -> Tuple[List[str], int]:
        """
        Вычислить список хэшей блоков файла.
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Файл не найден: {file_path}")
        if not os.path.isfile(file_path):
            raise ValueError(f"Путь не является файлом: {file_path}")

        block_hashes: List[str] = []
        file_size = os.path.getsize(file_path)
        with open(file_path, "rb") as fh:
            while True:
                block = fh.read(self.block_size)
                if not block:
                    break
                block_hashes.append(hashlib.sha256(block).hexdigest())
        return block_hashes, file_size

    @staticmethod
    def compare_hashes(
        current: List[str], reference: List[str]
    ) -> Tuple[List[int], float]:
        """
        Сравнить два списка хэшей блоков.
        """
        changed: List[int] = []
        max_blocks = max(len(current), len(reference))
        min_blocks = min(len(current), len(reference))

        for i in range(min_blocks):
            if current[i] != reference[i]:
                changed.append(i)
        if len(current) != len(reference):
            changed.extend(range(min_blocks, max_blocks))

        percent = (len(changed) / max_blocks * 100.0) if max_blocks else 0.0
        return changed, percent

    def calculate_entropy(self, file_path: str) -> float:
        """Энтропия Шеннона на выборке."""
        if not os.path.exists(file_path) or not os.path.isfile(file_path):
            return 0.0
        try:
            file_size = os.path.getsize(file_path)
            read_size = min(self.ENTROPY_SAMPLE_SIZE, file_size)
            if read_size == 0:
                return 0.0
            with open(file_path, "rb") as fh:
                data = fh.read(read_size)
        except OSError:
            return 0.0

        counts = [0] * 256
        for byte in data:
            counts[byte] += 1

        data_len = len(data)
        entropy = 0.0
        for c in counts:
            if c > 0:
                p = c / data_len
                entropy -= p * math.log2(p)
        return entropy

    def check_integrity(
        self,
        file_path: str,
        reference_hashes: List[str],
        is_update_mode: bool = False,
    ) -> IntegrityCheckResult:
        """Проверить целостность файла против эталонных хэшей."""
        try:
            current_hashes, _ = self.compute_file_hashes(file_path)
        except FileNotFoundError:
            return IntegrityCheckResult(
                file_path=file_path,
                change_type=ChangeType.CRITICAL_CHANGE,
                blocks_total=len(reference_hashes),
                blocks_changed=len(reference_hashes),
                change_percent=100.0,
                reference_hashes=reference_hashes,
                message="Файл удалён или недоступен",
            )
        except PermissionError as exc:
            return IntegrityCheckResult(
                file_path=file_path,
                change_type=ChangeType.CRITICAL_CHANGE,
                blocks_total=len(reference_hashes),
                blocks_changed=0,
                change_percent=0.0,
                reference_hashes=reference_hashes,
                message=f"Нет прав доступа: {exc}",
            )

        changed, percent = self.compare_hashes(current_hashes, reference_hashes)
        blocks_total = max(len(current_hashes), len(reference_hashes))
        blocks_changed = len(changed)

        if blocks_changed == 0:
            return IntegrityCheckResult(
                file_path=file_path,
                change_type=ChangeType.NO_CHANGE,
                blocks_total=blocks_total,
                blocks_changed=0,
                change_percent=0.0,
                current_hashes=current_hashes,
                reference_hashes=reference_hashes,
                message="Целостность подтверждена",
            )

        if is_update_mode:
            return IntegrityCheckResult(
                file_path=file_path,
                change_type=ChangeType.ALLOWED_CHANGE,
                blocks_total=blocks_total,
                blocks_changed=blocks_changed,
                change_percent=percent,
                current_hashes=current_hashes,
                reference_hashes=reference_hashes,
                changed_block_indices=changed,
                message="Допустимое изменение (режим обновления)",
            )

        entropy = self.calculate_entropy(file_path)

        self._history.append(
            ModificationEvent(
                file_path=file_path,
                timestamp=datetime.now(),
                blocks_changed=blocks_changed,
                blocks_total=blocks_total,
                change_percent=percent,
                entropy=entropy,
            )
        )

        change_type = self._classify_change(percent, entropy)
        return IntegrityCheckResult(
            file_path=file_path,
            change_type=change_type,
            blocks_total=blocks_total,
            blocks_changed=blocks_changed,
            change_percent=percent,
            current_hashes=current_hashes,
            reference_hashes=reference_hashes,
            changed_block_indices=changed,
            entropy=entropy,
            message=self._format_message(change_type, percent, entropy),
        )

    def _classify_change(self, percent: float, entropy: float) -> ChangeType:
        block_threshold = self.thresholds.block_change_percent
        entropy_threshold = self.thresholds.entropy_threshold

        if percent >= block_threshold and entropy >= entropy_threshold:
            return ChangeType.CRITICAL_CHANGE
        if percent >= block_threshold or entropy >= entropy_threshold:
            return ChangeType.SUSPICIOUS_CHANGE
        return ChangeType.UNAUTHORIZED_CHANGE

    @staticmethod
    def _format_message(ctype: ChangeType, percent: float, entropy: float) -> str:
        if ctype == ChangeType.CRITICAL_CHANGE:
            return (
                f"Критическое изменение: {percent:.1f}% блоков, "
                f"энтропия {entropy:.2f} (возможно шифрование)"
            )
        if ctype == ChangeType.SUSPICIOUS_CHANGE:
            return f"Подозрительное изменение: {percent:.1f}% блоков, энтропия {entropy:.2f}"
        if ctype == ChangeType.UNAUTHORIZED_CHANGE:
            return f"Несанкционированное изменение: {percent:.1f}% блоков"
        return "Целостность подтверждена"

    def detect_ransomware_pattern(
        self, time_window: Optional[int] = None
    ) -> Tuple[bool, Dict]:
        if time_window is None:
            time_window = self.thresholds.time_window

        now = datetime.now()
        threshold_time = now - timedelta(seconds=time_window)
        recent = [e for e in self._history if e.timestamp >= threshold_time]

        if len(recent) < self.thresholds.files_count:
            return False, {}

        files_count = len(recent)
        avg_change = sum(e.change_percent for e in recent) / files_count
        avg_entropy = sum(e.entropy for e in recent) / files_count
        critical = sum(
            1 for e in recent
            if e.change_percent >= self.thresholds.block_change_percent
            and e.entropy >= self.thresholds.entropy_threshold
        )

        is_attack = (
            files_count >= self.thresholds.files_count
            and avg_change >= self.thresholds.block_change_percent
            and critical >= files_count * 0.7
        )

        details = {
            "files_affected": files_count,
            "time_window_seconds": time_window,
            "avg_change_percent": avg_change,
            "avg_entropy": avg_entropy,
            "critical_changes": critical,
            "affected_files": [e.file_path for e in recent],
            "detection_time": now.isoformat(),
        }
        return is_attack, details

    def get_changed_blocks_data(
        self, file_path: str, changed_indices: Iterable[int]
    ) -> Dict[int, bytes]:
        """Получить содержимое указанных блоков из файла."""
        if not os.path.exists(file_path):
            return {}
        result: Dict[int, bytes] = {}
        with open(file_path, "rb") as fh:
            for idx in changed_indices:
                fh.seek(idx * self.block_size)
                data = fh.read(self.block_size)
                result[idx] = data
        return result

    def clear_modification_history(self) -> None:
        self._history.clear()

    def get_modification_statistics(self, time_window: int = 60) -> Dict:
        now = datetime.now()
        threshold_time = now - timedelta(seconds=time_window)
        recent = [e for e in self._history if e.timestamp >= threshold_time]

        if not recent:
            return {
                "files_modified": 0,
                "avg_change_percent": 0.0,
                "avg_entropy": 0.0,
                "time_window_seconds": time_window,
            }
        return {
            "files_modified": len(recent),
            "avg_change_percent": sum(e.change_percent for e in recent) / len(recent),
            "avg_entropy": sum(e.entropy for e in recent) / len(recent),
            "max_change_percent": max(e.change_percent for e in recent),
            "max_entropy": max(e.entropy for e in recent),
            "time_window_seconds": time_window,
        }

    def apply_thresholds(self, thresholds: dict) -> None:
        """Применить новые пороги."""
        self.thresholds = RansomwareThresholds(
            files_count=int(thresholds.get("files_count", self.thresholds.files_count)),
            time_window=int(thresholds.get("time_window", self.thresholds.time_window)),
            block_change_percent=int(
                thresholds.get("block_change_percent", self.thresholds.block_change_percent)
            ),
            entropy_threshold=float(
                thresholds.get("entropy_threshold", self.thresholds.entropy_threshold)
            ),
        )
