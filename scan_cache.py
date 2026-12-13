"""Enterprise SQLite content-hash scan cache for TimeCodeSecurity (timecs)."""

from __future__ import annotations

import copy
import gc
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from typing import Any, Dict, Iterable, Optional, Tuple

CACHE_SCHEMA_VERSION = 2
DEFAULT_CACHE_FILENAME = "scan_cache.db"
CACHE_DIR_ENV_VAR = "TIMECS_CACHE_DIR"
MAX_CACHE_ENTRIES = 100_000
TTL_SECONDS = 30 * 86400
MAX_CACHEABLE_FILE_BYTES = 512 * 1024  # 512 KB cap per file

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scan_cache (
    cache_key TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    created_at REAL NOT NULL,
    last_accessed REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scan_cache_last_accessed
    ON scan_cache(last_accessed);
CREATE TABLE IF NOT EXISTS function_summary_cache (
    cache_key TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    created_at REAL NOT NULL,
    last_accessed REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_function_summary_cache_last_accessed
    ON function_summary_cache(last_accessed);
"""


def resolve_cache_db_path() -> Path:
    """Resolve OS user cache DB path, honoring TIMECS_CACHE_DIR when set."""
    override = (os.environ.get(CACHE_DIR_ENV_VAR) or "").strip()
    if override:
        base_dir = Path(override).expanduser()
    elif os.name == "nt" or sys.platform == "win32":
        local_app = (os.environ.get("LOCALAPPDATA") or "").strip()
        if local_app:
            base_dir = Path(local_app) / "timecs" / "cache"
        else:
            base_dir = Path.home() / ".cache" / "timecs"
    else:
        base_dir = Path.home() / ".cache" / "timecs"
    return base_dir / DEFAULT_CACHE_FILENAME


def is_cacheable_bytes(file_bytes: bytes) -> bool:
    """True when file payload fits within the 512 KB cache size limit."""
    return len(file_bytes) <= MAX_CACHEABLE_FILE_BYTES


def canonical_options_hash(options: Dict[str, Any]) -> str:
    """Return a deterministic SHA-256 hex digest for canonical scan options and policy."""
    payload = json.dumps(options, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_cache_key(
    file_bytes: bytes,
    options_hash: str,
    engine_version: str,
    scope_kind: str = "python",
    file_key: str = "",
    dep_hashes: Optional[Iterable[Tuple[str, str]]] = None,
) -> str:
    """Compute SHA-256 cache key over file bytes, imports, options/policy hash, and engine version."""
    hasher = hashlib.sha256()
    hasher.update(scope_kind.encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    hasher.update(file_key.encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    hasher.update(options_hash.encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    hasher.update(engine_version.encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    if dep_hashes:
        for dep_path, dep_digest in sorted((str(p), str(d)) for p, d in dep_hashes):
            hasher.update(dep_path.encode("utf-8", errors="replace"))
            hasher.update(b":")
            hasher.update(dep_digest.encode("utf-8", errors="replace"))
            hasher.update(b"\x00")
    hasher.update(b"\x01")
    hasher.update(file_bytes)
    return hasher.hexdigest()


_TCS_CONFIG_PATH = Path(__file__).resolve().parent / "tcs_config.py"
_TCS_CONFIG_DIGEST_CACHE: Optional[Tuple[int, int, str]] = None


def _tcs_config_digest(config_path: Optional[Path] = None) -> str:
    """Return SHA-256 hex digest of ``tcs_config.py`` (or version fallback)."""
    global _TCS_CONFIG_DIGEST_CACHE
    target = Path(config_path) if config_path is not None else _TCS_CONFIG_PATH
    try:
        st = target.stat()
        sig = (st.st_mtime_ns, st.st_size)
        if config_path is None and _TCS_CONFIG_DIGEST_CACHE is not None and _TCS_CONFIG_DIGEST_CACHE[:2] == sig:
            return _TCS_CONFIG_DIGEST_CACHE[2]
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        if config_path is None:
            _TCS_CONFIG_DIGEST_CACHE = (sig[0], sig[1], digest)
        return digest
    except OSError:
        return f"fn_v{CACHE_SCHEMA_VERSION}_fallback"


def compute_function_cache_key(
    func_ast_dump: str,
    import_bindings: Iterable[Tuple[str, str]] = (),
    file_path: str = "",
    qualname: str = "",
    engine_version: str = "",
    config_digest: Optional[str] = None,
) -> str:
    """Compute SHA-256 cache key for a single function's AST + module import signature."""
    hasher = hashlib.sha256()
    hasher.update(f"fn_v{CACHE_SCHEMA_VERSION}".encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update((config_digest if config_digest is not None else _tcs_config_digest()).encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    hasher.update(engine_version.encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    hasher.update(file_path.encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    hasher.update(qualname.encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    for alias, target in sorted((str(a), str(t)) for a, t in import_bindings):
        hasher.update(alias.encode("utf-8", errors="replace"))
        hasher.update(b"=")
        hasher.update(target.encode("utf-8", errors="replace"))
        hasher.update(b"\x00")
    hasher.update(b"\x01")
    hasher.update(func_ast_dump.encode("utf-8", errors="replace"))
    return hasher.hexdigest()


class ScanCache:
    """Bounded, TTL-enforced SQLite scan cache in the OS user cache directory."""

    def __init__(
        self,
        cache_path: Optional[Path] = None,
        max_entries: int = MAX_CACHE_ENTRIES,
        ttl_seconds: int = TTL_SECONDS,
    ) -> None:
        self.cache_path = Path(cache_path) if cache_path is not None else resolve_cache_db_path()
        self.max_entries = max(1, int(max_entries))
        self.ttl_seconds = max(1, int(ttl_seconds))
        self._conn: Optional[sqlite3.Connection] = None
        self._pending_writes: Dict[str, Tuple[str, float, float]] = {}
        self._touched_keys: Dict[str, float] = {}
        self._pending_func_writes: Dict[str, Tuple[str, float, float]] = {}
        self._touched_func_keys: Dict[str, float] = {}
        self._last_ts: float = 0.0
        self.dirty = False

    def _next_ts(self) -> float:
        now = time.time()
        if now <= self._last_ts:
            now = self._last_ts + 1e-6
        self._last_ts = now
        return now

    def _open_conn(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.cache_path), timeout=5.0)
        try:
            conn.execute("PRAGMA cache_size = -2000;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.executescript(_SCHEMA_SQL)
            conn.commit()
        except sqlite3.DatabaseError:
            conn.close()
            self._reset_corrupt_db_files()
            conn = sqlite3.connect(str(self.cache_path), timeout=5.0)
            conn.execute("PRAGMA cache_size = -2000;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.executescript(_SCHEMA_SQL)
            conn.commit()
        self._conn = conn
        return conn

    def _reset_corrupt_db_files(self) -> None:
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.cache_path}{suffix}")
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass

    def has_scan_entries(self) -> bool:
        """True when scan_cache might hold any persisted or pending entries."""
        if self._pending_writes:
            return True
        if not self.cache_path.is_file():
            return False
        try:
            conn = self._open_conn()
            return conn.execute("SELECT 1 FROM scan_cache LIMIT 1").fetchone() is not None
        except sqlite3.DatabaseError:
            return False

    def has_function_summaries(self) -> bool:
        """True when function_summary_cache might hold any persisted or pending entries."""
        if self._pending_func_writes:
            return True
        if not self.cache_path.is_file():
            return False
        try:
            conn = self._open_conn()
            return conn.execute("SELECT 1 FROM function_summary_cache LIMIT 1").fetchone() is not None
        except sqlite3.DatabaseError:
            return False

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        """Return a fresh copy of a non-expired cached entry on hit, or None on miss."""
        now = self._next_ts()
        pending = self._pending_writes.get(key)
        if pending is not None:
            payload_text, created_at, _ = pending
            if now - created_at > self.ttl_seconds:
                self._pending_writes.pop(key, None)
                return None
            self._pending_writes[key] = (payload_text, created_at, now)
            self.dirty = True
            try:
                return json.loads(payload_text)
            except ValueError:
                return None

        if not self.cache_path.is_file():
            return None
        try:
            conn = self._open_conn()
            row = conn.execute(
                "SELECT payload, created_at FROM scan_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
            if row is None:
                return None
            payload_text, created_at = row
            if now - float(created_at) > self.ttl_seconds:
                conn.execute("DELETE FROM scan_cache WHERE cache_key = ?", (key,))
                conn.commit()
                return None
            data = json.loads(payload_text)
        except (sqlite3.DatabaseError, ValueError, TypeError):
            return None
        if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
            return None
        self._touched_keys[key] = now
        self.dirty = True
        return copy.deepcopy(data)

    def set(
        self,
        key: str,
        value: Dict[str, Any],
        file_size: Optional[int] = None,
    ) -> None:
        """Queue a cache entry for persistence unless file_size exceeds 512 KB."""
        if file_size is not None and file_size > MAX_CACHEABLE_FILE_BYTES:
            return
        now = self._next_ts()
        payload_text = json.dumps(value, separators=(",", ":"))
        self._pending_writes[key] = (payload_text, now, now)
        self._touched_keys.pop(key, None)
        self.dirty = True

    def get_function_summary(self, key: str) -> Optional[Dict[str, Any]]:
        """Return a cached FunctionSummary dict on hit, or None on miss/expiry."""
        now = self._next_ts()
        pending = self._pending_func_writes.get(key)
        if pending is not None:
            payload_text, created_at, _ = pending
            if now - created_at > self.ttl_seconds:
                self._pending_func_writes.pop(key, None)
                return None
            self._pending_func_writes[key] = (payload_text, created_at, now)
            self.dirty = True
            try:
                data = json.loads(payload_text)
                return data if isinstance(data, dict) and "qualname" in data else None
            except ValueError:
                return None

        if not self.cache_path.is_file():
            return None
        try:
            conn = self._open_conn()
            row = conn.execute(
                "SELECT payload, created_at FROM function_summary_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
            if row is None:
                return None
            payload_text, created_at = row
            if now - float(created_at) > self.ttl_seconds:
                conn.execute("DELETE FROM function_summary_cache WHERE cache_key = ?", (key,))
                conn.commit()
                return None
            data = json.loads(payload_text)
        except (sqlite3.DatabaseError, ValueError, TypeError):
            return None
        if not isinstance(data, dict) or "qualname" not in data:
            return None
        self._touched_func_keys[key] = now
        self.dirty = True
        return data

    def set_function_summary(self, key: str, value: Dict[str, Any]) -> None:
        """Queue a serialized FunctionSummary contract for SQLite persistence."""
        now = self._next_ts()
        payload_text = json.dumps(value, separators=(",", ":"))
        self._pending_func_writes[key] = (payload_text, now, now)
        self._touched_func_keys.pop(key, None)
        self.dirty = True

    def clear(self) -> None:
        """Clear all cache entries in SQLite and reset pending state."""
        self._pending_writes.clear()
        self._touched_keys.clear()
        self._pending_func_writes.clear()
        self._touched_func_keys.clear()
        self.dirty = False
        if self.cache_path.is_file() or self._conn is not None:
            try:
                conn = self._open_conn()
                conn.execute("DELETE FROM scan_cache")
                conn.execute("DELETE FROM function_summary_cache")
                conn.commit()
            except sqlite3.DatabaseError:
                self.close()
                self._reset_corrupt_db_files()
                return
        self.close()

    def save(self) -> None:
        """Flush writes/touches, enforce TTL + max_entries LRU cap, and close DB."""
        if (self.dirty or self._pending_writes or self._touched_keys
                or self._pending_func_writes or self._touched_func_keys):
            try:
                conn = self._open_conn()
                now = self._next_ts()
                if self._pending_writes:
                    conn.executemany(
                        "INSERT OR REPLACE INTO scan_cache "
                        "(cache_key, payload, created_at, last_accessed) VALUES (?, ?, ?, ?)",
                        [
                            (k, payload_text, created_at, last_acc)
                            for k, (payload_text, created_at, last_acc) in self._pending_writes.items()
                        ],
                    )
                    self._pending_writes.clear()
                if self._touched_keys:
                    conn.executemany(
                        "UPDATE scan_cache SET last_accessed = ? WHERE cache_key = ?",
                        [(ts, k) for k, ts in self._touched_keys.items()],
                    )
                    self._touched_keys.clear()
                if self._pending_func_writes:
                    conn.executemany(
                        "INSERT OR REPLACE INTO function_summary_cache "
                        "(cache_key, payload, created_at, last_accessed) VALUES (?, ?, ?, ?)",
                        [
                            (k, payload_text, created_at, last_acc)
                            for k, (payload_text, created_at, last_acc) in self._pending_func_writes.items()
                        ],
                    )
                    self._pending_func_writes.clear()
                if self._touched_func_keys:
                    conn.executemany(
                        "UPDATE function_summary_cache SET last_accessed = ? WHERE cache_key = ?",
                        [(ts, k) for k, ts in self._touched_func_keys.items()],
                    )
                    self._touched_func_keys.clear()
                cutoff = now - self.ttl_seconds
                conn.execute("DELETE FROM scan_cache WHERE created_at < ?", (cutoff,))
                conn.execute("DELETE FROM function_summary_cache WHERE created_at < ?", (cutoff,))
                count_row = conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()
                total = int(count_row[0]) if count_row else 0
                excess = total - self.max_entries
                if excess > 0:
                    conn.execute(
                        "DELETE FROM scan_cache WHERE cache_key IN ("
                        "SELECT cache_key FROM scan_cache ORDER BY last_accessed ASC, rowid ASC LIMIT ?"
                        ")",
                        (excess,),
                    )
                fcount_row = conn.execute("SELECT COUNT(*) FROM function_summary_cache").fetchone()
                ftotal = int(fcount_row[0]) if fcount_row else 0
                fexcess = ftotal - self.max_entries
                if fexcess > 0:
                    conn.execute(
                        "DELETE FROM function_summary_cache WHERE cache_key IN ("
                        "SELECT cache_key FROM function_summary_cache ORDER BY last_accessed ASC, rowid ASC LIMIT ?"
                        ")",
                        (fexcess,),
                    )
                conn.commit()
            except sqlite3.DatabaseError:
                self._pending_writes.clear()
                self._touched_keys.clear()
                self._pending_func_writes.clear()
                self._touched_func_keys.clear()
                self.close()
                self._reset_corrupt_db_files()
                return
        self.dirty = False
        self.close()

    def close(self) -> None:
        """Close SQLite connection immediately; only force GC on Windows file-handle locks."""
        closed = False
        if self._conn is not None:
            try:
                self._conn.close()
                closed = True
            except sqlite3.Error:
                pass
            self._conn = None
        if closed and os.name == "nt":
            gc.collect()
