"""Knowledge sources. Credentials stay encrypted. Remote access is read-only.

Supported locations: a folder on this server, SMB/CIFS, NFS, SharePoint,
OneDrive for a work tenant, WebDAV/Nextcloud, an S3-compatible bucket, and
Google Drive. Sync copies matches into a local mirror. It never writes or
deletes the remote object.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import json
import os
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlencode

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from lib.security.malware import ALLOWED

TYPES = ("local", "smb", "nfs", "sharepoint", "onedrive", "webdav", "s3", "gdrive")
INTERVALS = (0, 15, 60, 360, 1440)
SECRET_FIELDS = {
    "password",
    "client_secret",
    "secret_access_key",
    "private_key",
    "token",
    "secret",
}
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
GDRIVE_SCOPE = "https://www.googleapis.com/auth/drive.readonly"
WRITE_WORDS = ("write", "readwrite", "fullcontrol", "manage")


class SourceError(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _slug(name: str) -> str:
    cleaned = "".join(ch.lower() if ch.isalnum() else "-" for ch in name.strip())
    cleaned = "-".join(part for part in cleaned.split("-") if part)
    if not cleaned or len(cleaned) > 40:
        raise SourceError("Use a short name made of letters, numbers, and spaces.")
    return cleaned


def _patterns(value) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        parts = [item.strip() for item in value.replace("\n", ",").split(",")]
    elif isinstance(value, list):
        parts = [str(item).strip() for item in value]
    else:
        raise SourceError("Patterns must be a list of file names.")
    return [part for part in parts if part]


def _bare(ext: str) -> str:
    return ext.lower().lstrip(".")


def _types(value) -> list[str]:
    # Stored without a leading dot. Defaults are the same shape, including txt and md.
    if not value:
        return sorted({_bare(ext) for ext in ALLOWED})
    names = _patterns(value)
    picked = []
    for name in names:
        ext = _bare(name)
        if f".{ext}" not in ALLOWED:
            raise SourceError(f"{ext} is not a file type Wingman indexes.")
        picked.append(ext)
    return picked


def _groups(value) -> list[str]:
    names = _patterns(value)
    if not names:
        raise SourceError("Name at least one directory group that may see this source.")
    for name in names:
        if "/" in name or "\\" in name or ".." in name:
            raise SourceError("A group name cannot contain a path.")
    return names


def _location(kind: str, raw: dict) -> dict:
    data = dict(raw or {})
    if kind == "local":
        path = str(data.get("path") or "").strip()
        if not _local_path_ok(path):
            raise SourceError("A local source needs an absolute folder that is not a system path.")
        return {"path": path}
    if kind == "smb":
        host = str(data.get("host") or "").strip()
        share = str(data.get("share") or "").strip().strip("/")
        if not host or not share or "/" in host or ".." in share:
            raise SourceError("SMB needs a server name and a share name.")
        return {"host": host, "share": share, "path": str(data.get("path") or "").strip("/")}
    if kind == "nfs":
        host = str(data.get("host") or "").strip()
        export = str(data.get("export") or "").strip()
        if not _nfs_ok(host, export):
            raise SourceError("NFS needs a server and an export path that starts with /, with no mount options.")
        return {"host": host, "export": export}
    if kind == "sharepoint":
        site = str(data.get("site") or "").strip().strip("/")
        library = str(data.get("library") or "Documents").strip()
        if not site or " " in site:
            raise SourceError("SharePoint needs the site path, such as contoso.sharepoint.com:/sites/Finance.")
        return {"site": site, "library": library}
    if kind == "onedrive":
        user = str(data.get("user") or "").strip()
        if "@" not in user:
            raise SourceError("OneDrive needs the work account, such as files@contoso.com. Personal Microsoft accounts are not supported.")
        return {"user": user, "folder": str(data.get("folder") or "").strip("/")}
    if kind == "webdav":
        url = str(data.get("url") or "").strip()
        if not url.startswith("https://"):
            raise SourceError("WebDAV needs an https address.")
        from lib.security.ssrf import unsafe_url

        reason = unsafe_url(url, resolve=True)
        if reason:
            raise SourceError(reason)
        return {"url": url.rstrip("/")}
    if kind == "s3":
        endpoint = str(data.get("endpoint") or "").strip().rstrip("/")
        bucket = str(data.get("bucket") or "").strip()
        if not endpoint.startswith("https://") or not bucket or "/" in bucket:
            raise SourceError("S3 needs an https endpoint and a bucket name.")
        from lib.security.ssrf import unsafe_url

        reason = unsafe_url(endpoint)
        if reason:
            raise SourceError(reason)
        return {
            "endpoint": endpoint,
            "bucket": bucket,
            "prefix": str(data.get("prefix") or "").strip("/"),
            "region": str(data.get("region") or "us-east-1").strip() or "us-east-1",
        }
    if kind == "gdrive":
        folder = str(data.get("folder_id") or "root").strip()
        if not folder or "/" in folder:
            raise SourceError("Google Drive needs a folder id.")
        return {"folder_id": folder}
    raise SourceError("That source type is not supported.")


def _secrets(kind: str, raw: dict) -> dict:
    data = {key: str(value) for key, value in dict(raw or {}).items() if value not in (None, "")}
    scope = (data.get("scope") or "").lower()
    if any(word in scope for word in WRITE_WORDS):
        raise SourceError("The cloud login must be read-only. Remove any write permission.")
    if kind == "smb" and (not data.get("username") or not data.get("password")):
        raise SourceError("SMB needs a service-account username and password.")
    if kind in {"sharepoint", "onedrive"}:
        for key in ("tenant_id", "client_id", "client_secret"):
            if not data.get(key):
                raise SourceError("SharePoint and OneDrive need a tenant id, client id, and client secret.")
        data["scope"] = GRAPH_SCOPE
    if kind == "webdav" and (not data.get("username") or not data.get("password")):
        raise SourceError("WebDAV needs a username and password.")
    if kind == "s3" and (not data.get("access_key_id") or not data.get("secret_access_key")):
        raise SourceError("S3 needs an access key and a secret key.")
    if kind == "gdrive":
        if not data.get("client_email") or not data.get("private_key"):
            raise SourceError("Google Drive needs a service-account email and a private key.")
        data["scope"] = GDRIVE_SCOPE
    return data


def validate(spec: dict, *, existing_secrets: bool = False) -> tuple[dict, dict]:
    if not isinstance(spec, dict):
        raise SourceError("A source must be an object.")
    kind = str(spec.get("type") or "").strip().lower()
    if kind not in TYPES:
        raise SourceError("Choose a source type from the list.")
    if spec.get("read_only") is False:
        raise SourceError("Sources are read-only. Wingman will not write or delete remote files.")
    name = str(spec.get("name") or "").strip()
    if not name:
        raise SourceError("Name this source.")
    interval = int(spec.get("interval_minutes") if spec.get("interval_minutes") is not None else 60)
    if interval not in INTERVALS:
        raise SourceError("The schedule must be manual, 15 minutes, hourly, every 6 hours, or daily.")
    public = {
        "id": str(spec.get("id") or _slug(name)),
        "name": name,
        "type": kind,
        "interval_minutes": interval,
        "include": _patterns(spec.get("include")),
        "exclude": _patterns(spec.get("exclude")),
        "file_types": _types(spec.get("file_types")),
        "groups": _groups(spec.get("groups")),
        "paused": bool(spec.get("paused")),
        "read_only": True,
        "clamav": True,
        "location": _location(kind, spec.get("location") or spec),
        "acl": (
            "The sync account only reads files it is allowed to read. "
            "People in the groups named here can ask about those files. "
            "Wingman does not copy every file permission onto each chunk."
        ),
    }
    if not existing_secrets:
        secrets = _secrets(kind, spec.get("secrets") or spec)
    else:
        secrets = {}
    return public, secrets


def matches(relative: str, include: list[str], exclude: list[str], file_types: list[str]) -> bool:
    name = relative.replace("\\", "/")
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    allowed = {_bare(item) for item in file_types}
    if ext not in allowed:
        return False
    if include and not any(fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(Path(name).name, pattern) for pattern in include):
        return False
    if any(fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(Path(name).name, pattern) for pattern in exclude):
        return False
    return True


def _sign(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode(), hashlib.sha256).digest()


def s3_get_headers(method: str, url: str, *, access_key: str, secret_key: str, region: str, now: datetime | None = None) -> dict[str, str]:
    """SigV4 headers for one GET. There is no signer for PUT or DELETE."""
    if method != "GET":
        raise SourceError("S3 access is read-only.")
    moment = now or datetime.now(timezone.utc)
    stamp = moment.strftime("%Y%m%dT%H%M%SZ")
    day = moment.strftime("%Y%m%d")
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    host = parts.netloc
    canonical = "\n".join(
        [
            "GET",
            parts.path or "/",
            parts.query,
            f"host:{host}\n",
            "host",
            "UNSIGNED-PAYLOAD",
        ]
    )
    scope = f"{day}/{region}/s3/aws4_request"
    request_hash = hashlib.sha256(canonical.encode()).hexdigest()
    to_sign = f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{request_hash}"
    key = _sign(_sign(_sign(_sign(("AWS4" + secret_key).encode(), day), region), "s3"), "aws4_request")
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    authorization = (
        "AWS4-HMAC-SHA256 "
        f"Credential={access_key}/{scope}, SignedHeaders=host, Signature={signature}"
    )
    return {"Host": host, "x-amz-date": stamp, "x-amz-content-sha256": "UNSIGNED-PAYLOAD", "Authorization": authorization}


def graph_requests(source: dict, secrets: dict) -> list[dict]:
    tenant = secrets["tenant_id"]
    token = {
        "method": "POST",
        "url": f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        "purpose": "token",
        "scope": GRAPH_SCOPE,
    }
    if source["type"] == "sharepoint":
        site = quote(source["location"]["site"], safe=":/")
        listing = f"https://graph.microsoft.com/v1.0/sites/{site}/drive/root/children"
    else:
        user = quote(source["location"]["user"])
        listing = f"https://graph.microsoft.com/v1.0/users/{user}/drive/root/children"
    return [token, {"method": "GET", "url": listing, "purpose": "list"}]


def webdav_requests(source: dict) -> list[dict]:
    url = source["location"]["url"]
    return [
        {"method": "PROPFIND", "url": url, "purpose": "list"},
        {"method": "GET", "url": url, "purpose": "read"},
    ]


def s3_requests(source: dict) -> list[dict]:
    location = source["location"]
    query = urlencode({"list-type": "2", "prefix": location.get("prefix") or ""})
    base = f"{location['endpoint']}/{location['bucket']}"
    return [
        {"method": "GET", "url": f"{base}?{query}", "purpose": "list"},
        {"method": "GET", "url": f"{base}/{location.get('prefix') or ''}".rstrip("/") + "/object", "purpose": "read"},
    ]


def gdrive_requests(source: dict) -> list[dict]:
    folder = quote(source["location"]["folder_id"])
    query = urlencode(
        {
            "q": f"'{source['location']['folder_id']}' in parents and trashed = false",
            "fields": "files(id,name,mimeType)",
            "pageSize": "100",
        }
    )
    return [
        {"method": "POST", "url": "https://oauth2.googleapis.com/token", "purpose": "token", "scope": GDRIVE_SCOPE},
        {"method": "GET", "url": f"https://www.googleapis.com/drive/v3/files?{query}", "purpose": "list"},
        {"method": "GET", "url": f"https://www.googleapis.com/drive/v3/files/{folder}?alt=media", "purpose": "read"},
    ]


def assert_read_only(requests: list[dict]) -> None:
    for item in requests:
        method = item["method"]
        url = item["url"]
        if method in {"PUT", "DELETE", "PATCH"}:
            raise SourceError("Refusing a request that would change remote data.")
        if method == "POST" and "login.microsoftonline.com" not in url and "oauth2.googleapis.com/token" not in url:
            raise SourceError("Refusing a cloud call that is not a read-only login.")
        if item.get("scope") and any(word in item["scope"].lower() for word in WRITE_WORDS):
            raise SourceError("Refusing a write scope.")


def smb_argv(source: dict, mountpoint: str, credentials: str) -> list[str]:
    location = source["location"]
    remote = f"//{location['host']}/{location['share']}"
    options = f"ro,nosuid,nodev,credentials={credentials}"
    return ["mount", "-t", "cifs", remote, mountpoint, "-o", options]


def nfs_argv(source: dict, mountpoint: str) -> list[str]:
    location = source["location"]
    if not _nfs_ok(str(location.get("host") or ""), str(location.get("export") or "")):
        raise SourceError("NFS options are fixed to a read-only mount.")
    remote = f"{location['host']}:{location['export']}"
    return ["mount", "-t", "nfs", "-o", "ro,nosuid,nodev", remote, mountpoint]


def _local_path_ok(path: str) -> bool:
    if not path.startswith("/") or ".." in path.split("/"):
        return False
    denied = ("/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/run", "/home", "/opt", "/var/lib/wingman/secrets")
    normalized = path.rstrip("/") or "/"
    for prefix in denied:
        if normalized == prefix or normalized.startswith(prefix + "/"):
            return False
    return True


def _nfs_ok(host: str, export: str) -> bool:
    if not host or host.startswith("-") or not export.startswith("/"):
        return False
    if any(char in host for char in " ,;|`$()\\"):
        return False
    if any(char in export for char in " ,;|`$()\\"):
        return False
    return True


class Store:
    def __init__(self, state: Path, *, scanner=None, runner=None, execute: bool = False, clock=time.time):
        self.state = Path(state)
        self.root = self.state / "sources"
        self.secret_dir = self.state / "secrets" / "sources"
        self.key_path = self.state / "secrets" / "sources.key"
        self.scanner = scanner or (lambda path: "clean")
        self.runner = runner
        self.execute = execute
        self.clock = clock
        self.root.mkdir(parents=True, exist_ok=True)
        self.secret_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.secret_dir, 0o700)

    def list_sources(self) -> list[dict]:
        rows = []
        for folder in sorted(self.root.iterdir() if self.root.exists() else []):
            meta = folder / "meta.json"
            if meta.is_file():
                rows.append(json.loads(meta.read_text()))
        return rows

    def get(self, source_id: str) -> dict:
        path = self.root / source_id / "meta.json"
        if not path.is_file():
            raise SourceError("That source is not on this server.")
        return json.loads(path.read_text())

    def save(self, spec: dict) -> dict:
        source_id = str(spec.get("id") or "").strip()
        existing = None
        if source_id:
            try:
                existing = self.get(source_id)
            except SourceError:
                existing = None
        public, secrets = validate(spec, existing_secrets=False if not existing else not (spec.get("secrets") or self._incoming_secrets(spec)))
        if existing and not secrets:
            public["id"] = existing["id"]
            secrets = self._open_secrets(existing["id"])
        elif existing:
            public["id"] = existing["id"]
        public["status"] = (existing or {}).get("status") or {
            "last_sync": "",
            "last_test": "",
            "files": 0,
            "errors": [],
            "message": "",
        }
        self._write_public(public)
        if secrets:
            self._seal(public["id"], secrets)
        return self._public_copy(public)

    def _incoming_secrets(self, spec: dict) -> bool:
        blob = spec.get("secrets") or {}
        return any(str(blob.get(key) or spec.get(key) or "") for key in SECRET_FIELDS)

    def connection_plan(self, source_id: str) -> dict:
        source = self.get(source_id)
        secrets = self._open_secrets(source_id)
        kind = source["type"]
        mount = str(self.root / source_id / "remote")
        if kind == "local":
            plan = {"type": kind, "read_only": True, "path": source["location"]["path"], "message": "The folder is read on this server. Files there are not modified."}
        elif kind == "smb":
            cred = str(self.secret_dir / f"{source_id}.cifs")
            argv = smb_argv(source, mount, cred)
            if any(secrets.get("password") and secrets["password"] in part for part in argv):
                raise SourceError("The SMB password was about to be placed on the command line.")
            plan = {
                "type": kind,
                "read_only": True,
                "argv": argv,
                "message": "Read-only SMB mount. The password stays in a root-only credentials file and is not part of the command.",
            }
        elif kind == "nfs":
            plan = {
                "type": kind,
                "read_only": True,
                "argv": nfs_argv(source, mount),
                "message": "Read-only NFS mount. Wingman does not write to the export.",
            }
        elif kind in {"sharepoint", "onedrive"}:
            requests = graph_requests(source, secrets)
            assert_read_only(requests)
            plan = {"type": kind, "read_only": True, "requests": requests, "message": "Microsoft Graph is used with a read-only organization login. Personal Outlook.com is not supported."}
        elif kind == "webdav":
            requests = webdav_requests(source)
            assert_read_only(requests)
            plan = {"type": kind, "read_only": True, "requests": requests, "message": "WebDAV uses PROPFIND and GET only."}
        elif kind == "s3":
            requests = s3_requests(source)
            assert_read_only(requests)
            plan = {"type": kind, "read_only": True, "requests": requests, "message": "The bucket is listed and read with GET. Objects are not uploaded or deleted."}
        else:
            requests = gdrive_requests(source)
            assert_read_only(requests)
            plan = {"type": kind, "read_only": True, "requests": requests, "message": "Google Drive is optional and uses a read-only service account."}
        plan["checks"] = ["read-only"]
        return plan

    def test(self, source_id: str) -> dict:
        source = self.get(source_id)
        plan = self.connection_plan(source_id)
        message = plan["message"]
        ok = True
        if source["type"] == "local":
            folder = Path(source["location"]["path"])
            ok = folder.is_dir() and os.access(folder, os.R_OK)
            message = "The folder is readable." if ok else "That folder is not readable on this server."
        elif source["type"] in {"smb", "nfs"} and self.execute and self.runner is not None:
            mountpoint = self.root / source_id / "remote"
            mountpoint.mkdir(parents=True, exist_ok=True)
            if source["type"] == "smb":
                self._write_cifs(source_id)
            try:
                completed = self.runner(plan["argv"])
                code = getattr(completed, "returncode", 1)
                output = ((getattr(completed, "stdout", "") or "") + (getattr(completed, "stderr", "") or "")).lower()
                ok = code == 0 or "already mounted" in output
                message = plan["message"] if ok else "The read-only mount did not succeed."
                self.runner(["umount", str(mountpoint)])
            finally:
                self._drop_cifs(source_id)
        source["status"]["last_test"] = _now()
        source["status"]["message"] = message
        self._write_public(source)
        safe = {key: value for key, value in plan.items() if key != "argv" or source["type"] in {"smb", "nfs"}}
        if "argv" in safe:
            safe["argv"] = list(plan["argv"])
        return {"ok": ok, "ran": bool(self.execute and source["type"] in {"smb", "nfs"}), "message": message, "plan": {k: v for k, v in safe.items() if k != "path" or source["type"] == "local"}}

    def pause(self, source_id: str, paused: bool) -> dict:
        source = self.get(source_id)
        source["paused"] = bool(paused)
        self._write_public(source)
        return self._public_copy(source)

    def reindex(self, source_id: str) -> dict:
        return self.sync_one(source_id, force=True)

    def sync_due(self, now: float | None = None) -> list[dict]:
        moment = self.clock() if now is None else now
        reports = []
        for source in self.list_sources():
            if source.get("paused"):
                continue
            interval = int(source.get("interval_minutes") or 0)
            if interval == 0:
                continue
            last = source.get("status", {}).get("last_sync") or ""
            if last:
                try:
                    stamp = datetime.strptime(last, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
                except ValueError:
                    stamp = 0
                if moment - stamp < interval * 60:
                    continue
            reports.append(self.sync_one(source["id"], force=True))
        return reports

    def sync_one(self, source_id: str, *, force: bool = False) -> dict:
        source = self.get(source_id)
        if source.get("paused") and not force:
            return {"id": source_id, "name": source["name"], "files": 0, "message": "Paused."}
        mirror = self.root / source_id / "mirror"
        mirror.mkdir(parents=True, exist_ok=True)
        found = 0
        errors: list[str] = []
        if source["type"] != "local":
            plan = self.connection_plan(source_id)
            if not (self.execute and self.runner is not None and source["type"] in {"smb", "nfs"}):
                return {
                    "id": source_id,
                    "name": source["name"],
                    "ran": False,
                    "files": source["status"].get("files") or 0,
                    "message": plan["message"],
                    "requests": plan.get("requests") or [],
                    "argv": plan.get("argv") or [],
                }
            remote = self.root / source_id / "remote"
            remote.mkdir(parents=True, exist_ok=True)
            if source["type"] == "smb":
                self._write_cifs(source_id)
            try:
                completed = self.runner(plan["argv"])
            finally:
                self._drop_cifs(source_id)
            if getattr(completed, "returncode", 1) != 0:
                errors.append("The read-only mount did not succeed.")
                root = None
            else:
                root = remote
            try:
                if root is not None:
                    found = self._copy_tree(root, mirror, source, errors)
            finally:
                self.runner(["umount", str(remote)])
        else:
            root = Path(source["location"]["path"])
            if not root.is_dir():
                errors.append("The folder is not on this server.")
            else:
                found = self._copy_tree(root, mirror, source, errors)
        source["status"] = {
            "last_sync": _now(),
            "last_test": source.get("status", {}).get("last_test") or "",
            "files": found,
            "errors": errors[:20],
            "message": errors[0] if errors and not found else f"{found} file{'s' if found != 1 else ''} copied into the local mirror.",
        }
        self._write_public(source)
        return {"id": source_id, "name": source["name"], "files": found, "errors": errors, "message": source["status"]["message"]}

    def remove(self, source_id: str, confirm: str) -> dict:
        source = self.get(source_id)
        if confirm != source["name"]:
            raise SourceError("Type the source name to remove it and purge its index entries.")
        prefix = f"sources/{source_id}/"
        state_path = self.state / "ingest" / "ingested.json"
        removed = 0
        if state_path.exists():
            state = json.loads(state_path.read_text())
            files = state.get("files") or {}
            for key in list(files):
                if str(key).startswith(prefix):
                    del files[key]
                    removed += 1
            state["files"] = files
            state_path.write_text(json.dumps(state, indent=2) + "\n")
        folder = self.root / source_id
        if folder.exists():
            shutil.rmtree(folder)
        for extra in (self.secret_dir / f"{source_id}.bin", self.secret_dir / f"{source_id}.cifs"):
            extra.unlink(missing_ok=True)
        return {"removed": source_id, "name": source["name"], "purged": removed}

    def _copy_tree(self, root: Path, mirror: Path, source: dict, errors: list[str]) -> int:
        found = 0
        from lib.security.files import iter_regular_files

        for path in iter_regular_files(root):
            relative = str(path.relative_to(root))
            if not matches(relative, source["include"], source["exclude"], source["file_types"]):
                continue
            verdict = self.scanner(path)
            if verdict != "clean":
                errors.append(f"{relative} was blocked by the virus scan.")
                continue
            dest = mirror / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
            found += 1
        return found

    def _public_copy(self, source: dict) -> dict:
        copy = json.loads(json.dumps(source))

        def walk(value: object) -> None:
            if isinstance(value, dict):
                for key, item in value.items():
                    lowered = str(key).lower()
                    if lowered in SECRET_FIELDS or "password" in lowered or "secret" in lowered or "private_key" in lowered:
                        raise SourceError("A secret was about to be stored in the source list.")
                    walk(item)
            elif isinstance(value, list):
                for item in value:
                    walk(item)

        walk(copy)
        return copy

    def _write_public(self, source: dict) -> None:
        clean = self._public_copy(source)
        folder = self.root / clean["id"]
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / "meta.json"
        path.write_text(json.dumps(clean, indent=2) + "\n")
        os.chmod(path, 0o600)

    def _key(self) -> bytes:
        if not self.key_path.exists():
            self.key_path.parent.mkdir(parents=True, exist_ok=True)
            self.key_path.write_bytes(os.urandom(32))
            os.chmod(self.key_path, 0o600)
        key = self.key_path.read_bytes()
        if len(key) != 32:
            raise SourceError("The source key is unusable.")
        return key

    def _seal(self, source_id: str, secrets: dict) -> None:
        nonce = os.urandom(12)
        # The associated data stays localdesk-source so secrets saved before the rename still open.
        blob = nonce + AESGCM(self._key()).encrypt(nonce, json.dumps(secrets).encode(), b"localdesk-source")
        path = self.secret_dir / f"{source_id}.bin"
        path.write_bytes(blob)
        os.chmod(path, 0o600)

    def _open_secrets(self, source_id: str) -> dict:
        path = self.secret_dir / f"{source_id}.bin"
        if not path.exists():
            return {}
        blob = path.read_bytes()
        raw = AESGCM(self._key()).decrypt(blob[:12], blob[12:], b"localdesk-source")
        return json.loads(raw.decode())

    def _write_cifs(self, source_id: str) -> None:
        secrets = self._open_secrets(source_id)
        path = self.secret_dir / f"{source_id}.cifs"
        username = secrets.get("username", "").replace("\n", "")
        password = secrets.get("password", "").replace("\n", "")
        domain = secrets.get("domain", "").replace("\n", "")
        path.write_text(f"username={username}\npassword={password}\ndomain={domain}\n")
        os.chmod(path, 0o600)

    def _drop_cifs(self, source_id: str) -> None:
        path = self.secret_dir / f"{source_id}.cifs"
        try:
            path.unlink()
        except OSError:
            pass


def gdrive_assertion(client_email: str, private_key_pem: str, *, now: int | None = None) -> str:
    """JWT for a service account. The scope is drive.readonly and nothing else."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    issued = int(now if now is not None else time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claim = {
        "iss": client_email,
        "scope": GDRIVE_SCOPE,
        "aud": "https://oauth2.googleapis.com/token",
        "iat": issued,
        "exp": issued + 3600,
    }

    def part(value: dict) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    signing = f"{part(header)}.{part(claim)}".encode()
    key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
    signature = key.sign(signing, padding.PKCS1v15(), hashes.SHA256())
    return signing.decode() + "." + base64.urlsafe_b64encode(signature).decode().rstrip("=")
