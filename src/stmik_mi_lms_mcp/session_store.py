"""Atomic local persistence for LMS session cookies and Inertia asset version."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, Field


class SessionData(BaseModel):
    """Serialized LMS cookie jar and Inertia asset version."""

    cookies: dict[str, str] = Field(default_factory=dict)
    inertia_version: str | None = None
    updated_at: str = ""


class SessionStore:
    """Manages reading, atomic writing, and clearing of local LMS session files."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> SessionData:
        """Load persisted session data, returning empty state if absent or corrupt."""
        if not self.path.exists():
            return SessionData()
        try:
            raw = self.path.read_text(encoding="utf-8")
            return SessionData.model_validate_json(raw)
        except (OSError, ValueError):
            return SessionData()

    def save(self, data: SessionData) -> None:
        """Atomically persist session cookies and metadata to disk."""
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

    def clear(self) -> None:
        """Delete the local session file if it exists."""
        if self.path.exists():
            self.path.unlink()
