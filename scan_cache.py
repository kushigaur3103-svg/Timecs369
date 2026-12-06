"""Deterministic content-hash scan cache for TimeCodeSecurity (timecs)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Optional

from sarif_exporter import atomic_write_text

CACHE_SCHEMA_VERSION = 1
DEFAULT_CACHE_FILENAME = ".tcs_cache.json"
MAX_CACHE_ENTRIES = 5000
MAX_CACHE_FILE_BYTES = 10 * 1024 * 1024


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
) -> str:
    """Compute SHA-256 cache key over file bytes, options/policy hash, and engine version."""
    hasher = hashlib.sha256()
    hasher.update(scope_kind.encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    hasher.update(file_key.encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    hasher.update(options_hash.encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    hasher.update(engine_version.encode("utf-8", errors="replace"))
    hasher.update(b"\x00")
    hasher.update(file_bytes)
    return hasher.hexdigest()


class ScanCache:
    """Bounded, atomic JSON file cache mapping content hashes to per-file findings."""

    def __init__(
        self,
        cache_path: Optional[Path] = None,
        max_entries: int = MAX_CACHE_ENTRIES,
    ) -> None:
        self.cache_path = Path(cache_path) if cache_path is not None else (Path.cwd() / DEFAULT_CACHE_FILENAME)
        self.max_entries = max(1, int(max_entries))
        self._entries: Dict[str, Dict[str, Any]] = {}
        self._loaded = False
        self.dirty = False

    def load(self) -> None:
        """Load cache entries from disk; ignore corrupt or incompatible cache files."""
        self._loaded = True
        self._entries = {}
        if not self.cache_path.is_file():
            return
        try:
            if self.cache_path.stat().st_size > MAX_CACHE_FILE_BYTES:
                return
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(data, dict) or data.get("version") != CACHE_SCHEMA_VERSION:
            return
        raw_entries = data.get("entries")
        if not isinstance(raw_entries, dict):
            return
        for key, value in raw_entries.items():
            if isinstance(key, str) and isinstance(value, dict) and isinstance(value.get("findings"), list):
                self._entries[key] = value
                if len(self._entries) >= self.max_entries:
                    break

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self.load()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        """Return a fresh copy of a cached entry on hit, or None on miss."""
        self._ensure_loaded()
        entry = self._entries.get(key)
        if entry is None:
            return None
        # Refresh insertion order for bounded LRU eviction.
        self._entries[key] = self._entries.pop(key)
        return copy.deepcopy(entry)

    def set(self, key: str, value: Dict[str, Any]) -> None:
        """Store a cached entry, evicting oldest entries when exceeding max_entries."""
        self._ensure_loaded()
        if key in self._entries:
            self._entries.pop(key)
        while len(self._entries) >= self.max_entries:
            oldest = next(iter(self._entries))
            self._entries.pop(oldest)
        self._entries[key] = copy.deepcopy(value)
        self.dirty = True

    def clear(self) -> None:
        """Clear in-memory entries and remove the on-disk cache file if present."""
        self._entries = {}
        self._loaded = True
        self.dirty = False
        try:
            self.cache_path.unlink(missing_ok=True)
        except OSError:
            pass

    def save(self) -> None:
        """Persist cache entries atomically when modified."""
        if not self.dirty:
            return
        payload = json.dumps(
            {"version": CACHE_SCHEMA_VERSION, "entries": self._entries},
            separators=(",", ":"),
        )
        atomic_write_text(self.cache_path, payload)
        self.dirty = False
