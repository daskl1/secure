# daemon/watcher.py
"""
Мониторинг файловых изменений.
"""

from __future__ import annotations

import glob
import os
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from queue import Empty, Queue
from typing import Callable, Dict, List, Optional, Set

try:
    import inotify.adapters  # type: ignore
    import inotify.constants  # type: ignore
    INOTIFY_AVAILABLE = True
except ImportError:
    INOTIFY_AVAILABLE = False


class WatchEventType(Enum):
    """Типы событий мониторинга."""

    MODIFY = "MODIFY"
    DELETE = "DELETE"
    MOVE = "MOVE"
    CREATE = "CREATE"


@dataclass
class WatchEvent:
    """Событие изменения файла."""

    event_type: WatchEventType
    file_path: str
    timestamp: float = field(default_factory=time.time)


class FileWatcher:
    """
    Класс мониторинга файлов.
    """

    DEDUP_WINDOW_SECONDS: float = 2.0
    STOP_TIMEOUT_SECONDS: float = 2.0

    def __init__(
        self,
        protected_paths: List[str],
        callback: Callable[[WatchEvent], None],
        use_inotify: bool = True,
        fallback_interval: int = 60,
    ) -> None:
        self.protected_paths: List[str] = list(protected_paths)
        self._callback = callback
        self.use_inotify = use_inotify and INOTIFY_AVAILABLE
        self.fallback_interval = fallback_interval

        self._running = False
        self._paused = False

        self._inotify_thread: Optional[threading.Thread] = None
        self._fallback_thread: Optional[threading.Thread] = None
        self._event_thread: Optional[threading.Thread] = None

        self._inotify_adapter = None
        self._watched_dirs: Set[str] = set()

        self._file_states: Dict[str, Dict[str, float]] = {}

        self._event_queue: Queue[WatchEvent] = Queue()
        self._recent_events: Dict[str, float] = {}
        self._lock = threading.Lock()


    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def is_paused(self) -> bool:
        return self._paused

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._paused = False

        self._init_file_states()

        self._event_thread = threading.Thread(
            target=self._event_processor, daemon=True, name="EventProcessor",
        )
        self._event_thread.start()

        if self.use_inotify:
            self._inotify_thread = threading.Thread(
                target=self._inotify_monitor, daemon=True, name="InotifyMonitor",
            )
            self._inotify_thread.start()

        self._fallback_thread = threading.Thread(
            target=self._fallback_monitor, daemon=True, name="FallbackMonitor",
        )
        self._fallback_thread.start()

    def stop(self) -> None:
        self._running = False
        for thread in (self._inotify_thread, self._fallback_thread, self._event_thread):
            if thread and thread.is_alive():
                thread.join(timeout=self.STOP_TIMEOUT_SECONDS)

    def pause(self) -> None:
        self._paused = True

    def resume(self) -> None:
        self._paused = False

    def set_use_inotify(self, enabled: bool) -> bool:
        """
        Включение/выключение inotify без полной остановки watcher.
        """
        if enabled and not INOTIFY_AVAILABLE:
            return False

        currently_active = (
            self._inotify_thread is not None
            and self._inotify_thread.is_alive()
        )
        if enabled and currently_active:
            return False
        if not enabled and not currently_active:
            self.use_inotify = enabled
            return False

        if enabled:
            self.use_inotify = True
            if self._running:
                self._inotify_thread = threading.Thread(
                    target=self._inotify_monitor,
                    daemon=True,
                    name="InotifyMonitor",
                )
                self._inotify_thread.start()
        else:
            self.use_inotify = False
            adapter = self._inotify_adapter
            self._inotify_adapter = None
            if adapter is not None:
                for path in list(self._watched_dirs):
                    try:
                        adapter.remove_watch(path.encode("utf-8"))
                    except Exception:
                        pass
                self._watched_dirs.clear()
            old_thread = self._inotify_thread
            self._inotify_thread = None
            if old_thread is not None and old_thread.is_alive():
                old_thread.join(timeout=2.0)
        return True

    def add_path(self, path: str) -> None:
        """Добавить защищаемый путь в мониторинг."""
        if path not in self.protected_paths:
            self.protected_paths.append(path)
        for expanded in self._expand_path(path):
            self._register_state_for_path(expanded)
            if self.use_inotify and self._inotify_adapter is not None:
                self._add_inotify_watch(expanded)

    def remove_path(self, path: str) -> None:
        """Убрать путь из мониторинга."""
        if path in self.protected_paths:
            self.protected_paths.remove(path)
        for expanded in self._expand_path(path):
            self._remove_states_for_path(expanded)
            if self.use_inotify and self._inotify_adapter is not None:
                self._remove_inotify_watch(expanded)


    @staticmethod
    def _expand_path(path: str) -> List[str]:
        expanded = os.path.expanduser(path.strip())
        if any(ch in expanded for ch in "*?[]"):
            return sorted(glob.glob(expanded))
        return [expanded] if os.path.exists(expanded) else []

    def _all_expanded_paths(self) -> List[str]:
        result: List[str] = []
        for raw in self.protected_paths:
            result.extend(self._expand_path(raw))
        return result


    def _init_file_states(self) -> None:
        with self._lock:
            self._file_states.clear()
        for expanded in self._all_expanded_paths():
            self._register_state_for_path(expanded)

    def _register_state_for_path(self, expanded: str) -> None:
        if os.path.isfile(expanded):
            self._record_file_state(expanded)
        elif os.path.isdir(expanded):
            for root, _, files in os.walk(expanded):
                for fname in files:
                    self._record_file_state(os.path.join(root, fname))

    def _remove_states_for_path(self, expanded: str) -> None:
        with self._lock:
            to_remove = [
                fp for fp in self._file_states
                if fp == expanded or fp.startswith(expanded + os.sep)
            ]
            for fp in to_remove:
                del self._file_states[fp]

    def _record_file_state(self, file_path: str) -> None:
        try:
            st = os.stat(file_path)
        except OSError:
            with self._lock:
                self._file_states.pop(file_path, None)
            return
        with self._lock:
            self._file_states[file_path] = {
                "mtime": st.st_mtime,
                "size": st.st_size,
                "inode": st.st_ino,
            }

    def _fallback_monitor(self) -> None:
        while self._running:
            try:
                for expanded in self._all_expanded_paths():
                    if not self._running:
                        break
                    self._check_path_changes(expanded)
                time.sleep(self.fallback_interval)
            except Exception:
                time.sleep(5)

    def _check_path_changes(self, expanded: str) -> None:
        if os.path.isfile(expanded):
            self._check_file_change(expanded)
        elif os.path.isdir(expanded):
            try:
                for root, _, files in os.walk(expanded):
                    for fname in files:
                        self._check_file_change(os.path.join(root, fname))
            except OSError:
                pass

    def _check_file_change(self, file_path: str) -> None:
        try:
            st = os.stat(file_path)
        except FileNotFoundError:
            with self._lock:
                existed = file_path in self._file_states
                if existed:
                    del self._file_states[file_path]
            if existed:
                self._queue_event(WatchEvent(WatchEventType.DELETE, file_path))
            return
        except OSError:
            return

        current = {"mtime": st.st_mtime, "size": st.st_size, "inode": st.st_ino}

        with self._lock:
            prev = self._file_states.get(file_path)

        if prev is None:
            with self._lock:
                self._file_states[file_path] = current
            self._queue_event(WatchEvent(WatchEventType.CREATE, file_path))
            return

        if current["mtime"] != prev["mtime"] or current["size"] != prev["size"]:
            with self._lock:
                self._file_states[file_path] = current
            self._queue_event(WatchEvent(WatchEventType.MODIFY, file_path))


    def _inotify_monitor(self) -> None:
        if not INOTIFY_AVAILABLE:
            return
        try:
            self._inotify_adapter = inotify.adapters.Inotify()
            for expanded in self._all_expanded_paths():
                self._add_inotify_watch(expanded)

            while self._running and self.use_inotify:
                events = self._inotify_adapter.event_gen(yield_nones=False, timeout_s=1)
                for event in events:
                    if not self._running or not self.use_inotify:
                        break
                    self._process_inotify_event(event)
        except Exception:
            pass
        finally:
            if self._inotify_adapter is not None:
                for p in list(self._watched_dirs):
                    try:
                        self._inotify_adapter.remove_watch(p.encode("utf-8"))
                    except Exception:
                        pass

    def _inotify_mask_for_dir(self) -> int:
        return (
            inotify.constants.IN_MODIFY
            | inotify.constants.IN_CLOSE_WRITE
            | inotify.constants.IN_DELETE
            | inotify.constants.IN_CREATE
            | inotify.constants.IN_MOVED_FROM
            | inotify.constants.IN_MOVED_TO
        )

    def _inotify_mask_for_file(self) -> int:
        return (
            inotify.constants.IN_MODIFY
            | inotify.constants.IN_CLOSE_WRITE
            | inotify.constants.IN_DELETE_SELF
            | inotify.constants.IN_MOVE_SELF
        )

    def _add_inotify_watch(self, expanded: str) -> None:
        if self._inotify_adapter is None:
            return
        try:
            if os.path.isfile(expanded):
                self._inotify_adapter.add_watch(
                    expanded.encode("utf-8"), mask=self._inotify_mask_for_file()
                )
                self._watched_dirs.add(expanded)
            elif os.path.isdir(expanded):
                self._inotify_adapter.add_watch(
                    expanded.encode("utf-8"), mask=self._inotify_mask_for_dir()
                )
                self._watched_dirs.add(expanded)
                for root, subdirs, _ in os.walk(expanded):
                    for d in subdirs:
                        sub = os.path.join(root, d)
                        if sub in self._watched_dirs:
                            continue
                        try:
                            self._inotify_adapter.add_watch(
                                sub.encode("utf-8"),
                                mask=self._inotify_mask_for_dir(),
                            )
                            self._watched_dirs.add(sub)
                        except Exception:
                            continue
        except Exception:
            pass

    def _remove_inotify_watch(self, expanded: str) -> None:
        if self._inotify_adapter is None:
            return
        to_remove = {p for p in self._watched_dirs
                     if p == expanded or p.startswith(expanded + os.sep)}
        for p in to_remove:
            try:
                self._inotify_adapter.remove_watch(p.encode("utf-8"))
            except Exception:
                pass
            self._watched_dirs.discard(p)

    def _process_inotify_event(self, event) -> None:
        (_, type_names, watch_path, filename) = event
        watch_str = watch_path.decode("utf-8") if isinstance(watch_path, bytes) else watch_path
        name_str = filename.decode("utf-8") if isinstance(filename, bytes) else filename
        file_path = os.path.join(watch_str, name_str) if name_str else watch_str

        if "IN_CREATE" in type_names and os.path.isdir(file_path):
            self._add_inotify_watch(file_path)
            return

        if os.path.isdir(file_path):
            return

        event_type: Optional[WatchEventType] = None
        if "IN_MODIFY" in type_names or "IN_CLOSE_WRITE" in type_names:
            event_type = WatchEventType.MODIFY
        elif "IN_DELETE" in type_names or "IN_DELETE_SELF" in type_names:
            event_type = WatchEventType.DELETE
        elif ("IN_MOVED_FROM" in type_names
              or "IN_MOVED_TO" in type_names
              or "IN_MOVE_SELF" in type_names):
            event_type = WatchEventType.MOVE
        elif "IN_CREATE" in type_names:
            event_type = WatchEventType.CREATE

        if event_type is not None:
            self._queue_event(WatchEvent(event_type, file_path))

    def _queue_event(self, event: WatchEvent) -> None:
        now = time.time()
        with self._lock:
            last = self._recent_events.get(event.file_path)
            if last is not None and (now - last) < self.DEDUP_WINDOW_SECONDS:
                return
            self._recent_events[event.file_path] = now
            if len(self._recent_events) > 10000:
                cutoff = now - self.DEDUP_WINDOW_SECONDS * 10
                self._recent_events = {
                    k: v for k, v in self._recent_events.items() if v >= cutoff
                }
        self._event_queue.put(event)

    def _event_processor(self) -> None:
        while self._running:
            try:
                event = self._event_queue.get(timeout=1)
            except Empty:
                continue
            if self._paused:
                continue
            try:
                self._callback(event)
            except Exception:
                pass

    def get_statistics(self) -> Dict:
        with self._lock:
            watched_files = len(self._file_states)
        return {
            "is_running": self._running,
            "is_paused": self._paused,
            "inotify_enabled": self.use_inotify,
            "inotify_available": INOTIFY_AVAILABLE,
            "protected_paths_count": len(self.protected_paths),
            "watched_files_count": watched_files,
            "watched_inotify_dirs": len(self._watched_dirs),
            "pending_events": self._event_queue.qsize(),
            "fallback_interval": self.fallback_interval,
        }
