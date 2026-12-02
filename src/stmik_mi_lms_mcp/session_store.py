"""Session persistence and credential providers for local files and multi-user stores."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, Field


class OriginSession(BaseModel):
    """Serialized cookie jar and Inertia asset version for a secondary origin."""

    cookies: dict[str, str] = Field(default_factory=dict)
    inertia_version: str | None = None


class SessionData(BaseModel):
    """Serialized LMS and per-origin SIAKAD cookie jars and Inertia asset versions."""

    cookies: dict[str, str] = Field(default_factory=dict)
    inertia_version: str | None = None
    origins: dict[str, OriginSession] = Field(default_factory=dict)
    updated_at: str = ""

    def get_origin(self, origin_key: str | None) -> tuple[dict[str, str], str | None]:
        """Return (cookies, inertia_version) for primary LMS (None) or a named origin."""
        if origin_key is None:
            return dict(self.cookies), self.inertia_version
        origin = self.origins.get(origin_key)
        if origin is None:
            return {}, None
        return dict(origin.cookies), origin.inertia_version

    def with_origin(
        self,
        origin_key: str | None,
        *,
        cookies: dict[str, str],
        inertia_version: str | None,
    ) -> SessionData:
        """Return a copy of SessionData with updated state for the specified origin."""
        if origin_key is None:
            return self.model_copy(
                update={"cookies": dict(cookies), "inertia_version": inertia_version}
            )
        updated_origins = dict(self.origins)
        if not cookies and inertia_version is None:
            updated_origins.pop(origin_key, None)
        else:
            updated_origins[origin_key] = OriginSession(
                cookies=dict(cookies),
                inertia_version=inertia_version,
            )
        return self.model_copy(update={"origins": updated_origins})


class SessionStore:
    """Manages reading, atomic writing, and clearing of local LMS/SIAKAD session files."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.RLock()

    def load(self) -> SessionData:
        """Load persisted session data, returning empty state if absent or corrupt."""
        with self._lock:
            if not self.path.exists():
                return SessionData()
            try:
                raw = self.path.read_text(encoding="utf-8")
                return SessionData.model_validate_json(raw)
            except (OSError, ValueError):
                return SessionData()

    def save(self, data: SessionData) -> None:
        """Atomically persist session cookies and metadata to disk."""
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = data.model_copy(
                update={"updated_at": datetime.now(timezone.utc).isoformat()}
            )
            serialized = json.dumps(payload.model_dump(), indent=2)

            fd, tmp_name = tempfile.mkstemp(
                dir=str(self.path.parent),
                prefix=".session-",
                suffix=".tmp",
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(serialized)
                os.replace(tmp_name, self.path)
            except Exception:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
                raise

    def update_origin(
        self,
        origin_key: str | None,
        *,
        cookies: dict[str, str],
        inertia_version: str | None,
    ) -> SessionData:
        """Atomically update a single origin's session while preserving other origins."""
        with self._lock:
            current = self.load()
            updated = current.with_origin(
                origin_key,
                cookies=cookies,
                inertia_version=inertia_version,
            )
            self.save(updated)
            return updated

    def clear(self) -> None:
        """Delete the local session file if it exists."""
        with self._lock:
            if self.path.exists():
                self.path.unlink()


@runtime_checkable
class AsyncSessionStore(Protocol):
    """Async storage contract for per-origin LMS/SIAKAD sessions."""

    async def load(self) -> SessionData: ...

    async def update_origin(
        self,
        origin_key: str | None,
        *,
        cookies: dict[str, str],
        inertia_version: str | None,
    ) -> SessionData: ...

    async def clear(self) -> None: ...


class FileAsyncSessionStore:
    """Async adapter over synchronous local SessionStore."""

    def __init__(self, store: SessionStore) -> None:
        self._store = store
        self._lock = asyncio.Lock()

    @property
    def sync_store(self) -> SessionStore:
        return self._store

    async def load(self) -> SessionData:
        async with self._lock:
            return self._store.load()

    async def update_origin(
        self,
        origin_key: str | None,
        *,
        cookies: dict[str, str],
        inertia_version: str | None,
    ) -> SessionData:
        async with self._lock:
            return self._store.update_origin(
                origin_key,
                cookies=cookies,
                inertia_version=inertia_version,
            )

    async def clear(self) -> None:
        async with self._lock:
            self._store.clear()


@runtime_checkable
class CredentialProvider(Protocol):
    """Async credential resolver/persister scoped to local env or an OAuth user."""

    async def default_email(self) -> str | None: ...

    async def has_credentials(self) -> bool: ...

    async def get_credentials(self) -> tuple[str | None, str | None]: ...

    async def save_credentials(self, email: str, password: str) -> None: ...

    async def clear_credentials(self) -> None: ...


class InMemoryCredentialProvider:
    """In-memory CredentialProvider for explicit credentials and tests (never reads .env)."""

    def __init__(self, email: str | None = None, password: str | None = None) -> None:
        self._email = email.strip().lower() if email and email.strip() else None
        self._password = password or None

    def has_credentials_sync(self) -> bool:
        return bool(self._email and self._password)

    async def default_email(self) -> str | None:
        return self._email

    async def has_credentials(self) -> bool:
        return bool(self._email and self._password)

    async def get_credentials(self) -> tuple[str | None, str | None]:
        return self._email, self._password

    async def save_credentials(self, email: str, password: str) -> None:
        self._email = email.strip().lower() if email and email.strip() else None
        self._password = password or None

    async def clear_credentials(self) -> None:
        self._password = None
