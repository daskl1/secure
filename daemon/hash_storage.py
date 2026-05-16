# daemon/hash_storage.py
"""
Хранилище эталонных хэшей.
"""

from __future__ import annotations

import hmac
import hashlib
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class FileRecord:
    """Запись о файле в хранилище эталонных состояний."""

    file_path: str
    file_size: int
    block_size: int
    blocks_count: int
    block_hashes: List[str]
    created_at: str
    updated_at: str
    is_trusted: bool = True
    is_pending_init: bool = False
    backup_path: Optional[str] = None
    hmac_valid: bool = True


class HashStorage:
    """
    Хранилище эталонных хэшей файлов.
    """

    def __init__(
        self,
        storage_path: str = "/var/lib/secure_fs_guard/storage/hashes.db",
        hmac_key: Optional[bytes] = None,
    ) -> None:
        self.storage_path = storage_path
        self._connection: Optional[sqlite3.Connection] = None
        self._hmac_key: Optional[bytes] = hmac_key
        self._ensure_storage_directory()
        self._init_database()

    def _compute_hmac(
        self,
        file_path: str,
        file_size: int,
        block_size: int,
        block_hashes: List[str],
        is_pending_init: bool,
    ) -> Optional[str]:
        """
        Вычислить HMAC-SHA256 для записи.
        """
        if self._hmac_key is None:
            return None
        canon = (
            f"{file_path}\x1f"
            f"{file_size}\x1f"
            f"{block_size}\x1f"
            f"{int(is_pending_init)}\x1f"
            f"{','.join(block_hashes)}"
        ).encode("utf-8")
        return hmac.new(self._hmac_key, canon, hashlib.sha256).hexdigest()

    def _verify_hmac(
        self,
        stored_hmac: Optional[str],
        file_path: str,
        file_size: int,
        block_size: int,
        block_hashes: List[str],
        is_pending_init: bool,
    ) -> bool:
        """
        Проверить HMAC записи.
        """
        if self._hmac_key is None:
            return True
        if stored_hmac is None or stored_hmac == "":
            return False
        expected = self._compute_hmac(
            file_path, file_size, block_size, block_hashes, is_pending_init,
        )
        if expected is None:
            return True
        return hmac.compare_digest(stored_hmac, expected)

    def _ensure_storage_directory(self) -> None:
        storage_dir = os.path.dirname(self.storage_path)
        Path(storage_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(storage_dir, 0o700)
        except OSError:
            pass

    def _init_database(self) -> None:
        self._connection = sqlite3.connect(self.storage_path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")

        cur = self._connection.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS files (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path       TEXT UNIQUE NOT NULL,
                file_size       INTEGER NOT NULL,
                block_size      INTEGER NOT NULL,
                blocks_count    INTEGER NOT NULL,
                created_at      TEXT NOT NULL,
                updated_at      TEXT NOT NULL,
                is_trusted      INTEGER DEFAULT 1,
                is_pending_init INTEGER DEFAULT 0,
                backup_path     TEXT,
                hmac_signature  TEXT
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS block_hashes (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id     INTEGER NOT NULL,
                block_index INTEGER NOT NULL,
                hash_value  TEXT NOT NULL,
                FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,
                UNIQUE(file_id, block_index)
            )
            """
        )
        cur.execute("CREATE INDEX IF NOT EXISTS idx_file_path ON files(file_path)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_block_file_id ON block_hashes(file_id)")
        cur.execute(
            "CREATE INDEX IF NOT EXISTS idx_pending ON files(is_pending_init) "
            "WHERE is_pending_init = 1"
        )

        cur.execute("PRAGMA table_info(files)")
        columns = {row["name"] for row in cur.fetchall()}
        if "is_pending_init" not in columns:
            cur.execute("ALTER TABLE files ADD COLUMN is_pending_init INTEGER DEFAULT 0")
        if "hmac_signature" not in columns:
            cur.execute("ALTER TABLE files ADD COLUMN hmac_signature TEXT")

        self._connection.commit()

        if os.path.exists(self.storage_path):
            try:
                os.chmod(self.storage_path, 0o600)
            except OSError:
                pass

    def add_file(
        self,
        file_path: str,
        file_size: int,
        block_size: int,
        block_hashes: List[str],
        backup_path: Optional[str] = None,
        is_pending_init: bool = False,
    ) -> bool:
        """
        Добавить/обновить запись о файле.
        """
        assert self._connection is not None
        cur = self._connection.cursor()
        now = datetime.now().isoformat()
        signature = self._compute_hmac(
            file_path, file_size, block_size, block_hashes, is_pending_init,
        )
        cur.execute(
            """
            INSERT INTO files
                (file_path, file_size, block_size, blocks_count,
                 created_at, updated_at, is_trusted, is_pending_init,
                 backup_path, hmac_signature)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
            ON CONFLICT(file_path) DO UPDATE SET
                file_size       = excluded.file_size,
                block_size      = excluded.block_size,
                blocks_count    = excluded.blocks_count,
                updated_at      = excluded.updated_at,
                is_pending_init = excluded.is_pending_init,
                backup_path     = excluded.backup_path,
                hmac_signature  = excluded.hmac_signature
            """,
            (
                file_path,
                file_size,
                block_size,
                len(block_hashes),
                now,
                now,
                1 if is_pending_init else 0,
                backup_path,
                signature,
            ),
        )
        cur.execute("SELECT id FROM files WHERE file_path = ?", (file_path,))
        file_id = cur.fetchone()["id"]

        cur.execute("DELETE FROM block_hashes WHERE file_id = ?", (file_id,))
        cur.executemany(
            "INSERT INTO block_hashes (file_id, block_index, hash_value) VALUES (?, ?, ?)",
            [(file_id, idx, h) for idx, h in enumerate(block_hashes)],
        )
        self._connection.commit()
        return True

    def register_pending(self, file_path: str, file_size: int, block_size: int) -> bool:
        assert self._connection is not None
        cur = self._connection.cursor()
        now = datetime.now().isoformat()
        signature = self._compute_hmac(file_path, file_size, block_size, [], True)
        cur.execute(
            """
            INSERT INTO files
                (file_path, file_size, block_size, blocks_count,
                 created_at, updated_at, is_trusted, is_pending_init,
                 backup_path, hmac_signature)
            VALUES (?, ?, ?, 0, ?, ?, 0, 1, NULL, ?)
            ON CONFLICT(file_path) DO NOTHING
            """,
            (file_path, file_size, block_size, now, now, signature),
        )
        self._connection.commit()
        return cur.rowcount > 0

    def get_file(self, file_path: str) -> Optional[FileRecord]:
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute("SELECT * FROM files WHERE file_path = ?", (file_path,))
        row = cur.fetchone()
        if row is None:
            return None

        cur.execute(
            "SELECT hash_value FROM block_hashes WHERE file_id = ? ORDER BY block_index",
            (row["id"],),
        )
        block_hashes = [r["hash_value"] for r in cur.fetchall()]

        stored_hmac = row["hmac_signature"] if "hmac_signature" in row.keys() else None
        is_pending_init = bool(row["is_pending_init"])
        hmac_valid = self._verify_hmac(
            stored_hmac,
            row["file_path"],
            row["file_size"],
            row["block_size"],
            block_hashes,
            is_pending_init,
        )

        return FileRecord(
            file_path=row["file_path"],
            file_size=row["file_size"],
            block_size=row["block_size"],
            blocks_count=row["blocks_count"],
            block_hashes=block_hashes,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            is_trusted=bool(row["is_trusted"]),
            is_pending_init=is_pending_init,
            backup_path=row["backup_path"],
            hmac_valid=hmac_valid,
        )

    def update_file(
        self,
        file_path: str,
        file_size: int,
        block_hashes: List[str],
        backup_path: Optional[str] = None,
    ) -> bool:
        """
        Обновить эталонное состояние файла.
        """
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute(
            "SELECT id, block_size FROM files WHERE file_path = ?", (file_path,)
        )
        row = cur.fetchone()
        if row is None:
            return False
        file_id = row["id"]
        block_size = row["block_size"]
        now = datetime.now().isoformat()

        signature = self._compute_hmac(
            file_path, file_size, block_size, block_hashes, False,
        )

        cur.execute(
            """
            UPDATE files
            SET file_size       = ?,
                blocks_count    = ?,
                updated_at      = ?,
                is_trusted      = 1,
                is_pending_init = 0,
                backup_path     = COALESCE(?, backup_path),
                hmac_signature  = ?
            WHERE id = ?
            """,
            (file_size, len(block_hashes), now, backup_path, signature, file_id),
        )
        cur.execute("DELETE FROM block_hashes WHERE file_id = ?", (file_id,))
        cur.executemany(
            "INSERT INTO block_hashes (file_id, block_index, hash_value) VALUES (?, ?, ?)",
            [(file_id, idx, h) for idx, h in enumerate(block_hashes)],
        )
        self._connection.commit()
        return True

    def remove_file(self, file_path: str) -> bool:
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute("DELETE FROM files WHERE file_path = ?", (file_path,))
        self._connection.commit()
        return cur.rowcount > 0

    def file_exists(self, file_path: str) -> bool:
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute("SELECT 1 FROM files WHERE file_path = ? LIMIT 1", (file_path,))
        return cur.fetchone() is not None

    def get_all_files(self) -> List[str]:
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute("SELECT file_path FROM files ORDER BY file_path")
        return [row["file_path"] for row in cur.fetchall()]

    def get_pending_files(self) -> List[str]:
        """Файлы, для которых ещё не создан эталон."""
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute(
            "SELECT file_path FROM files WHERE is_pending_init = 1 ORDER BY file_path"
        )
        return [row["file_path"] for row in cur.fetchall()]

    def get_files_count(self) -> int:
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute("SELECT COUNT(*) AS c FROM files")
        return int(cur.fetchone()["c"])

    def set_trust_status(self, file_path: str, is_trusted: bool) -> bool:
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute(
            "UPDATE files SET is_trusted = ? WHERE file_path = ?",
            (1 if is_trusted else 0, file_path),
        )
        self._connection.commit()
        return cur.rowcount > 0

    def clear_pending_flag(self, file_path: str) -> bool:
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute(
            "UPDATE files SET is_pending_init = 0 WHERE file_path = ?",
            (file_path,),
        )
        self._connection.commit()
        return cur.rowcount > 0

    def get_statistics(self) -> Dict[str, Any]:
        assert self._connection is not None
        cur = self._connection.cursor()

        cur.execute("SELECT COUNT(*) AS c FROM files")
        total_files = int(cur.fetchone()["c"])

        cur.execute("SELECT COUNT(*) AS c FROM files WHERE is_trusted = 1")
        trusted = int(cur.fetchone()["c"])

        cur.execute("SELECT COUNT(*) AS c FROM files WHERE is_pending_init = 1")
        pending = int(cur.fetchone()["c"])

        cur.execute("SELECT COALESCE(SUM(file_size), 0) AS s FROM files")
        total_size = int(cur.fetchone()["s"])

        cur.execute("SELECT COALESCE(SUM(blocks_count), 0) AS s FROM files")
        total_blocks = int(cur.fetchone()["s"])

        cur.execute("SELECT COUNT(*) AS c FROM block_hashes")
        total_hashes = int(cur.fetchone()["c"])

        db_size = (
            os.path.getsize(self.storage_path) if os.path.exists(self.storage_path) else 0
        )
        return {
            "total_files": total_files,
            "trusted_files": trusted,
            "untrusted_files": total_files - trusted,
            "pending_init_files": pending,
            "total_size_bytes": total_size,
            "total_blocks": total_blocks,
            "total_hashes": total_hashes,
            "db_size_bytes": db_size,
        }

    def clear_all(self) -> bool:
        """Полностью очистить хранилище. Используется при переинициализации."""
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute("DELETE FROM block_hashes")
        cur.execute("DELETE FROM files")
        self._connection.commit()
        return True

    def verify_integrity(self) -> Tuple[bool, str]:
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute("PRAGMA integrity_check")
        result = cur.fetchone()[0]
        if result == "ok":
            return True, "Целостность базы подтверждена"
        return False, f"Ошибки целостности: {result}"

    def verify_all_hmacs(self) -> Tuple[int, List[str]]:
        """
        Проверить HMAC всех записей в БД.
        """
        if self._hmac_key is None:
            return 0, []
        assert self._connection is not None
        cur = self._connection.cursor()
        cur.execute("SELECT file_path FROM files")
        all_paths = [r["file_path"] for r in cur.fetchall()]

        tampered: List[str] = []
        for path in all_paths:
            record = self.get_file(path)
            if record is None:
                continue
            if not record.hmac_valid:
                tampered.append(path)
        return len(all_paths), tampered

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def __enter__(self) -> "HashStorage":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()
