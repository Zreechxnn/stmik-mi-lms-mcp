"""Unit tests for Google Drive config validation, OAuth2 token refresh, and file uploads."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from stmik_mi_lms_mcp.client import LmsValidationError
from stmik_mi_lms_mcp.config import Settings, parse_google_drive_token_json
from stmik_mi_lms_mcp.drive_storage import (
    GoogleDriveClient,
    GoogleDriveError,
    build_user_drive_folder_name,
)
from stmik_mi_lms_mcp.session_store import SessionData
from stmik_mi_lms_mcp.toolkit import LmsToolkit

_ROOT_FOLDER_ID = "1RootDriveFolderId123456"


def _sample_token_json(
    *,
    token: str = "expired-access-token",
    expiry: str = "2020-01-01T00:00:00Z",
    refresh_token: str | None = "1//refresh-token-xyz",
) -> str:
    payload: dict[str, Any] = {
        "token": token,
        "token_uri": "https://oauth2.googleapis.com/token",
        "client_id": "test-client-id.apps.googleusercontent.com",
        "client_secret": "test-client-secret",
        "scopes": ["https://www.googleapis.com/auth/drive"],
        "expiry": expiry,
    }
    if refresh_token is not None:
        payload["refresh_token"] = refresh_token
    return json.dumps(payload)


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "GoogleDrive__TokenJson",
        "GoogleDrive__FolderId",
        "GOOGLE_DRIVE_MAX_UPLOAD_BYTES",
        "MCP_TRANSPORT",
        "MCP_AUTH_TOKEN",
        "MCP_PUBLIC_URL",
        "GOOGLE_CLIENT_ID",
        "GOOGLE_CLIENT_SECRET",
        "MCP_OAUTH_SIGNING_SECRET",
        "MCP_OAUTH_CLIENT_ID",
        "MCP_OAUTH_CLIENT_SECRET",
        "DATABASE_URL",
        "LMS_DOWNLOAD_DIR",
        "LMS_SESSION_PATH",
    ):
        monkeypatch.delenv(key, raising=False)


def test_google_drive_config_parsing_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    raw_quoted = f"'{_sample_token_json()}'"
    parsed = parse_google_drive_token_json(raw_quoted)
    assert parsed["refresh_token"] == "1//refresh-token-xyz"
    assert parsed["token_uri"] == "https://oauth2.googleapis.com/token"

    monkeypatch.setenv("GoogleDrive__TokenJson", raw_quoted)
    monkeypatch.setenv("GoogleDrive__FolderId", _ROOT_FOLDER_ID)
    settings = Settings(mcp_transport="streamable-http", mcp_auth_token="tok")
    assert settings.google_drive_enabled is True
    settings.validate_http_security()

    with pytest.raises(ValueError, match="valid JSON"):
        Settings(google_drive_token_json="{not-json}")

    with pytest.raises(ValueError, match="token_uri"):
        Settings(google_drive_token_json=json.dumps({"token": "ok", "token_uri": "http://insecure.test"}))

    with pytest.raises(ValueError, match="refresh_token"):
        Settings(google_drive_token_json=json.dumps({"token_uri": "https://oauth2.googleapis.com/token"}))

    with pytest.raises(ValueError, match="GoogleDrive__FolderId"):
        Settings(google_drive_folder_id="bad/folder id!")

    partial = Settings(
        mcp_transport="streamable-http",
        mcp_auth_token="tok",
        google_drive_token_json=None,
        google_drive_folder_id=_ROOT_FOLDER_ID,
    )
    with pytest.raises(ValueError, match="must both be set together"):
        partial.validate_http_security()


def test_build_user_drive_folder_name_sanitizes_and_isolates() -> None:
    assert build_user_drive_folder_name(12, "Alice.One+tag@gmail.com") == "u12_alice.one_tag@gmail.com"
    assert build_user_drive_folder_name(7, None) == "u7"
    assert build_user_drive_folder_name(0, "owner@local.mcp") == "u0_owner"
    assert build_user_drive_folder_name(None, None) == "u0_owner"


@respx.mock
async def test_drive_client_refreshes_token_creates_subfolder_uploads_and_overwrites() -> None:
    refresh_calls = 0
    folder_creations = 0
    file_store: dict[str, dict[str, Any]] = {}
    file_contents: dict[str, bytes] = {}
    upload_seq = 0
    permission_calls: list[dict[str, Any]] = []

    def _token_handler(request: httpx.Request) -> httpx.Response:
        nonlocal refresh_calls
        refresh_calls += 1
        body = request.content.decode("utf-8")
        assert "grant_type=refresh_token" in body
        assert "refresh_token=1%2F%2Frefresh-token-xyz" in body
        return httpx.Response(200, json={"access_token": f"fresh-tok-{refresh_calls}", "expires_in": 3600})

    def _files_list_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == f"Bearer fresh-tok-{refresh_calls}"
        q = request.url.params.get("q", "")
        if "mimeType = 'application/vnd.google-apps.folder'" in q:
            if "u5_alice@gmail.com" in q and "folder-alice" in file_store:
                return httpx.Response(200, json={"files": [{"id": "folder-alice", "name": "u5_alice@gmail.com"}]})
            return httpx.Response(200, json={"files": []})

        # Looking for file inside folder-alice
        matches = [
            meta
            for meta in file_store.values()
            if meta.get("parent") == "folder-alice" and meta.get("escaped_name") in q
        ]
        return httpx.Response(200, json={"files": matches[:1]})

    def _files_create_folder_handler(request: httpx.Request) -> httpx.Response:
        nonlocal folder_creations
        folder_creations += 1
        body = json.loads(request.content.decode("utf-8"))
        assert body["mimeType"] == "application/vnd.google-apps.folder"
        assert body["parents"] == [_ROOT_FOLDER_ID]
        file_store["folder-alice"] = {"id": "folder-alice", "name": body["name"]}
        return httpx.Response(200, json={"id": "folder-alice", "name": body["name"]})

    def _upload_init_handler(request: httpx.Request) -> httpx.Response:
        nonlocal upload_seq
        upload_seq += 1
        meta = json.loads(request.content.decode("utf-8"))
        session_id = f"sess-{upload_seq}"
        file_id = request.url.path.rsplit("/", 1)[-1] if request.method == "PATCH" else f"drv-file-{upload_seq}"
        file_store[f"pending:{session_id}"] = {
            "id": file_id,
            "name": meta["name"],
            "mimeType": meta["mimeType"],
            "parent": (meta.get("parents") or ["folder-alice"])[0],
        }
        return httpx.Response(
            200,
            headers={"Location": f"https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id={session_id}"},
        )

    def _upload_put_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") is None
        session_id = request.url.params["upload_id"]
        pending = file_store.pop(f"pending:{session_id}")
        fid = pending["id"]
        existing_perms = file_store.get(fid, {}).get("permissions", [])
        record = {
            "id": fid,
            "name": pending["name"],
            "escaped_name": pending["name"].replace("'", "\\'"),
            "mimeType": pending["mimeType"],
            "size": str(len(request.content)),
            "parent": pending["parent"],
            "webViewLink": f"https://drive.google.com/file/d/{fid}/view?usp=drivesdk",
            "webContentLink": f"https://drive.google.com/uc?id={fid}&export=download",
            "permissions": existing_perms,
        }
        file_store[fid] = record
        file_contents[fid] = request.content
        return httpx.Response(200, json=record)

    def _permission_handler(request: httpx.Request) -> httpx.Response:
        fid = request.url.path.split("/")[-2]
        perm_req = json.loads(request.content.decode("utf-8"))
        permission_calls.append({"file_id": fid, **perm_req})
        perm = {"id": "anyoneWithLink", "type": perm_req["type"], "role": perm_req["role"]}
        file_store[fid]["permissions"] = [perm]
        return httpx.Response(200, json=perm)

    respx.post("https://oauth2.googleapis.com/token").mock(side_effect=_token_handler)
    respx.get("https://www.googleapis.com/drive/v3/files").mock(side_effect=_files_list_handler)
    respx.post("https://www.googleapis.com/drive/v3/files").mock(side_effect=_files_create_folder_handler)
    respx.post("https://www.googleapis.com/upload/drive/v3/files").mock(side_effect=_upload_init_handler)
    respx.patch(path__regex=r"^/upload/drive/v3/files/drv-file-\d+$").mock(
        side_effect=_upload_init_handler
    )
    respx.put("https://www.googleapis.com/upload/drive/v3/files").mock(side_effect=_upload_put_handler)
    respx.post(path__regex=r"^/drive/v3/files/drv-file-\d+/permissions$").mock(
        side_effect=_permission_handler
    )

    client = GoogleDriveClient(
        token_json=_sample_token_json(),
        root_folder_id=_ROOT_FOLDER_ID,
        max_upload_bytes=2 * 1024 * 1024,
    )
    try:
        # Concurrent initial uploads trigger only 1 token refresh and 1 subfolder creation
        r1, r2 = await asyncio.gather(
            client.upload_file(
                raw_bytes=b"PK\x03\x04slide-7",
                filename="Materi '7' RASM.pptx",
                content_type="application/octet-stream",
                user_id=5,
                oauth_email="alice@gmail.com",
            ),
            client.upload_file(
                raw_bytes=b"%PDF-1.4\nrps",
                filename="RPS.pdf",
                content_type="application/pdf",
                user_id=5,
                oauth_email="alice@gmail.com",
            ),
        )
        assert refresh_calls == 1
        assert folder_creations == 1
        assert r1["storage"] == "google_drive"
        assert r1["content_type"] == "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        assert r1["overwritten"] is False
        assert r1["drive_folder_id"] == "folder-alice"
        assert r1["drive_url"].startswith("https://drive.google.com/file/d/")
        assert r2["overwritten"] is False
        assert len(permission_calls) == 2
        assert all(p["type"] == "anyone" and p["role"] == "reader" and p["allowFileDiscovery"] is False for p in permission_calls)

        # Uploading same filename again overwrites the existing file instead of creating duplicate
        r1_overwrite = await client.upload_file(
            raw_bytes=b"PK\x03\x04slide-7-updated",
            filename="Materi '7' RASM.pptx",
            content_type="application/octet-stream",
            user_id=5,
            oauth_email="alice@gmail.com",
        )
        assert r1_overwrite["overwritten"] is True
        assert r1_overwrite["drive_file_id"] == r1["drive_file_id"]
        assert file_contents[r1["drive_file_id"]] == b"PK\x03\x04slide-7-updated"
        assert len(permission_calls) == 2  # skipped redundant permission creation because anyone already present

        # Oversized payload rejected before calling Drive
        with pytest.raises(ValueError, match="melebihi batas unggah Google Drive"):
            await client.upload_file(
                raw_bytes=b"x" * (2 * 1024 * 1024 + 1),
                filename="big.pdf",
                user_id=5,
                oauth_email="alice@gmail.com",
            )
    finally:
        await client.aclose()


@respx.mock
async def test_drive_client_retries_on_401_and_invalidates_deleted_folder_on_404() -> None:
    token_calls = 0
    list_calls = 0
    folder_id_seq = 0

    def _token_handler(_req: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        token_calls += 1
        return httpx.Response(200, json={"access_token": f"tok-{token_calls}", "expires_in": 3600})

    def _list_handler(request: httpx.Request) -> httpx.Response:
        nonlocal list_calls
        list_calls += 1
        if list_calls == 1:
            return httpx.Response(401, json={"error": {"message": "Invalid Credentials"}})
        q = request.url.params.get("q", "")
        if "mimeType = 'application/vnd.google-apps.folder'" in q:
            return httpx.Response(200, json={"files": []})
        if f"'folder-1'" in q:
            return httpx.Response(404, json={"error": {"message": "File not found: folder-1"}})
        return httpx.Response(200, json={"files": []})

    def _create_folder(_req: httpx.Request) -> httpx.Response:
        nonlocal folder_id_seq
        folder_id_seq += 1
        return httpx.Response(200, json={"id": f"folder-{folder_id_seq}", "name": "u0_owner"})

    respx.post("https://oauth2.googleapis.com/token").mock(side_effect=_token_handler)
    respx.get("https://www.googleapis.com/drive/v3/files").mock(side_effect=_list_handler)
    respx.post("https://www.googleapis.com/drive/v3/files").mock(side_effect=_create_folder)
    respx.post("https://www.googleapis.com/upload/drive/v3/files").mock(
        return_value=httpx.Response(
            200,
            headers={"Location": "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=u1"},
        )
    )
    respx.put("https://www.googleapis.com/upload/drive/v3/files").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "file-recovered",
                "name": "ok.pdf",
                "webViewLink": "https://drive.google.com/file/d/file-recovered/view",
                "webContentLink": "https://drive.google.com/uc?id=file-recovered&export=download",
                "permissions": [{"type": "anyone", "role": "reader"}],
            },
        )
    )

    client = GoogleDriveClient(
        token_json=_sample_token_json(token="valid-looking-tok", expiry="2099-01-01T00:00:00Z"),
        root_folder_id=_ROOT_FOLDER_ID,
    )
    try:
        res = await client.upload_file(raw_bytes=b"%PDF-1.4\nok", filename="ok.pdf")
        assert token_calls == 1
        assert folder_id_seq == 2
        assert res["drive_folder_id"] == "folder-2"
        assert res["drive_file_id"] == "file-recovered"
    finally:
        await client.aclose()


@respx.mock
async def test_drive_client_rejects_untrusted_upload_location() -> None:
    def _list_handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        if "mimeType = 'application/vnd.google-apps.folder'" in q:
            return httpx.Response(200, json={"files": [{"id": "folder-ok", "name": "u0_owner"}]})
        return httpx.Response(200, json={"files": []})

    respx.get("https://www.googleapis.com/drive/v3/files").mock(side_effect=_list_handler)
    respx.post("https://www.googleapis.com/upload/drive/v3/files").mock(
        return_value=httpx.Response(
            200,
            headers={"Location": "https://evil.example.com/steal"},
        )
    )

    client = GoogleDriveClient(
        token_json=_sample_token_json(token="fresh", expiry="2099-01-01T00:00:00Z"),
        root_folder_id=_ROOT_FOLDER_ID,
    )
    try:
        with pytest.raises(GoogleDriveError, match="URI sesi unggah resumable"):
            await client.upload_file(raw_bytes=b"hello", filename="test.txt")
    finally:
        await client.aclose()


@respx.mock
async def test_toolkit_stdio_stays_local_and_remote_requires_drive_config(tmp_path: Path) -> None:
    settings_with_drive = Settings(
        base_url="https://lms.stmik-mi.ac.id",
        session_path=tmp_path / "session.json",
        download_dir=tmp_path / "downloads",
        google_drive_token_json=_sample_token_json(token="fresh", expiry="2099-01-01T00:00:00Z"),
        google_drive_folder_id=_ROOT_FOLDER_ID,
    )
    tk_stdio = LmsToolkit(settings_with_drive, remote_http_mode=False)
    tk_stdio.store.save(SessionData(cookies={"lms_mi_session": "s1"}, inertia_version="v1"))
    tk_stdio.client.reload_session_from_store()

    respx.get("https://lms.stmik-mi.ac.id/storage/local.pdf").mock(
        return_value=httpx.Response(200, headers={"content-type": "application/pdf"}, content=b"%PDF-1.4\nlocal")
    )
    local_res = await tk_stdio.download_file("/storage/local.pdf")
    assert Path(local_res["saved_path"]).is_file()
    assert "drive_url" not in local_res
    await tk_stdio.aclose()

    settings_no_drive = Settings(
        base_url="https://lms.stmik-mi.ac.id",
        session_path=tmp_path / "session2.json",
        download_dir=tmp_path / "downloads2",
    )
    tk_remote = LmsToolkit(settings_no_drive, remote_http_mode=True)
    tk_remote.store.save(SessionData(cookies={"lms_mi_session": "s1"}, inertia_version="v1"))
    tk_remote.client.reload_session_from_store()
    remote_lms_res = await tk_remote.download_file("/storage/local.pdf")
    assert remote_lms_res["storage"] == "lms_url"
    assert remote_lms_res["file_url"] == "https://lms.stmik-mi.ac.id/storage/local.pdf"
    assert remote_lms_res["filename"] == "local.pdf"
    assert remote_lms_res["saved_to_db"] is True
    assert isinstance(remote_lms_res["record_id"], int)

    with pytest.raises(LmsValidationError, match="GoogleDrive__TokenJson"):
        await tk_remote.siakad_download_dhs()
    await tk_remote.aclose()
