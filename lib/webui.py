"""Small Open WebUI client used by ingest, access setup, and tests."""

from __future__ import annotations

import json
import mimetypes
import uuid
import urllib.error
import urllib.request
from pathlib import Path


class WebUIError(RuntimeError):
    def __init__(self, status: int, body: str, path: str):
        super().__init__(f"{path} -> {status}: {body[:500]}")
        self.status = status
        self.body = body
        self.path = path


class WebUI:
    def __init__(self, base_url: str, email: str, password: str):
        self.base_url = base_url.rstrip("/")
        self.email = email
        self.password = password
        self.token = ""

    def signin(self) -> dict:
        data = self.request(
            "POST",
            "/api/v1/auths/signin",
            {"email": self.email, "password": self.password},
            auth=False,
        )
        self.token = data["token"]
        return data

    def request(self, method: str, path: str, payload=None, *, auth: bool = True, ok=(200, 201), timeout: int = 120):
        body = None if payload is None else json.dumps(payload).encode()
        headers = {"Accept": "application/json"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if auth:
            if not self.token:
                self.signin()
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(self.base_url + path, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read().decode()
                status = response.status
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode()
            status = exc.code
        if status not in ok:
            raise WebUIError(status, raw, path)
        if not raw:
            return {}
        return json.loads(raw)

    def upload_file(self, path: Path) -> dict:
        if not self.token:
            self.signin()
        boundary = uuid.uuid4().hex
        filename = path.name
        mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        content = path.read_bytes()
        chunk = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: {mime}\r\n\r\n"
        ).encode() + content + f"\r\n--{boundary}--\r\n".encode()
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Accept": "application/json",
        }
        request = urllib.request.Request(
            self.base_url + "/api/v1/files/",
            data=chunk,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=180) as response:
                raw = response.read().decode()
                status = response.status
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode()
            status = exc.code
        if status not in (200, 201):
            raise WebUIError(status, raw, "/api/v1/files/")
        return json.loads(raw)
