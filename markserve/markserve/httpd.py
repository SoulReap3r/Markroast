"""Hardened HTTP transfer server.

What this adds over `python3 -m http.server`:
  * a real containment check on every resolved path (no traversal above root,
    no following symlinks out of the toolkit dir)
  * optional HTTP Basic auth
  * an upload endpoint (PUT /name, POST /upload) so loot can come BACK
  * a transfer log with client IP, path, byte count and status
"""
from __future__ import annotations

import base64
import hmac
import os
import posixpath
import socket
import threading
import urllib.parse
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from .constants import CHUNK, MAX_UPLOAD_BYTES
from .models import ServeConfig

UPLOAD_PATHS = ("/upload", "/upload/")


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, cfg: ServeConfig, log):
        self.cfg = cfg
        self.translog = log
        super().__init__(addr, handler)


class Handler(SimpleHTTPRequestHandler):
    server_version = "markserve"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # ── plumbing ─────────────────────────────────────────────────────────────
    def __init__(self, *a, **kw):
        self._sent_status = 0
        self._sent_length = 0
        kw["directory"] = kw.get("directory") or "."
        super().__init__(*a, **kw)

    @property
    def cfg(self) -> ServeConfig:
        return self.server.cfg

    def log_message(self, fmt, *args):   # silence the stock stderr spam
        return

    def send_response_only(self, code, message=None):
        try:
            self._sent_status = int(code)
        except Exception:
            self._sent_status = 0
        super().send_response_only(code, message)

    def send_header(self, keyword, value):
        if keyword.lower() == "content-length":
            try:
                self._sent_length = int(value)
            except Exception:
                pass
        super().send_header(keyword, value)

    def _client(self) -> str:
        try:
            return self.client_address[0]
        except Exception:
            return "?"

    def _log(self, direction: str, path: str, size: int, status) -> None:
        log = getattr(self.server, "translog", None)
        if log:
            log.record("http", direction, self._client(), path, size, str(status))

    # ── path containment ─────────────────────────────────────────────────────
    def translate_path(self, path: str) -> str:
        """Resolve inside root and refuse anything that escapes it.

        SimpleHTTPRequestHandler already strips '..', but symlinks inside the
        toolkit dir can still point outside it, so we assert containment on the
        fully-resolved real path.
        """
        resolved = super().translate_path(path)
        root = os.path.realpath(self.directory)
        real = os.path.realpath(resolved)
        if real == root or real.startswith(root + os.sep):
            return resolved
        # Point at a name that cannot exist so the stock handler answers 404.
        return os.path.join(root, "__markserve_denied__")

    # ── auth ─────────────────────────────────────────────────────────────────
    def _authed(self) -> bool:
        cfg = self.cfg
        if not cfg.auth_enabled:
            return True
        hdr = self.headers.get("Authorization", "")
        if not hdr.startswith("Basic "):
            return False
        try:
            raw = base64.b64decode(hdr[6:].strip()).decode("utf-8", "replace")
        except Exception:
            return False
        user, _, pwd = raw.partition(":")
        return (hmac.compare_digest(user, cfg.username)
                and hmac.compare_digest(pwd, cfg.password))

    def _demand_auth(self, path: str) -> None:
        self.send_response(HTTPStatus.UNAUTHORIZED)
        self.send_header("WWW-Authenticate", 'Basic realm="markserve"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        self._log("GET", path, 0, 401)

    def _guard(self) -> bool:
        if self._authed():
            return True
        self._demand_auth(self.path)
        return False

    # ── download ─────────────────────────────────────────────────────────────
    def do_GET(self):
        if not self._guard():
            return
        path = self.path
        self._sent_length = 0
        try:
            super().do_GET()
        except (BrokenPipeError, ConnectionResetError):
            self._log("GET", path, self._sent_length, "aborted")
            return
        self._log("GET", path, self._sent_length, self._sent_status or 200)

    def do_HEAD(self):
        if not self._guard():
            return
        super().do_HEAD()

    # ── upload (loot coming back off the target) ─────────────────────────────
    def do_PUT(self):
        self._receive("PUT")

    def do_POST(self):
        self._receive("POST")

    def _receive(self, verb: str) -> None:
        if not self._guard():
            return
        cfg = self.cfg
        if not cfg.allow_upload:
            self._error(HTTPStatus.FORBIDDEN, "uploads disabled (start with --upload)")
            self._log(verb, self.path, 0, 403)
            return

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            self._error(HTTPStatus.LENGTH_REQUIRED, "Content-Length required")
            self._log(verb, self.path, 0, 411)
            return
        if length > MAX_UPLOAD_BYTES:
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "too large")
            self._log(verb, self.path, length, 413)
            return

        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        name = (query.get("name", [""])[0]
                or posixpath.basename(parsed.path)
                or "")
        if parsed.path in UPLOAD_PATHS and not query.get("name"):
            name = ""
        dest_name = safe_name(name) or f"upload-{self._client().replace(':', '_')}.bin"

        body = self._read_exactly(length)
        if body is None:
            self._log(verb, self.path, 0, "aborted")
            return

        ctype = (self.headers.get("Content-Type") or "").lower()
        if "multipart/form-data" in ctype and "boundary=" in ctype:
            fname, part = _multipart_first_file(body, ctype)
            if part is not None:
                body = part
                if fname:
                    dest_name = safe_name(fname) or dest_name

        outdir = cfg.upload_dir or os.path.join(cfg.root, "uploads")
        dest = os.path.join(outdir, dest_name)
        try:
            os.makedirs(outdir, exist_ok=True)
            dest = unique_path(dest)
            with open(dest, "wb") as fh:
                fh.write(body)
        except OSError as exc:
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, f"write failed: {exc}")
            self._log(verb, dest_name, len(body), 500)
            return

        msg = f"stored {os.path.basename(dest)} ({len(body)} bytes)\n".encode()
        self.send_response(HTTPStatus.CREATED)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(msg)))
        self.end_headers()
        self.wfile.write(msg)
        self._log(verb, os.path.basename(dest), len(body), 201)

    def _read_exactly(self, length: int) -> bytes | None:
        chunks, remaining = [], length
        while remaining > 0:
            try:
                chunk = self.rfile.read(min(CHUNK, remaining))
            except (socket.timeout, OSError):
                return None
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _error(self, status, text: str) -> None:
        payload = (text + "\n").encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except OSError:
            pass


# ── helpers ──────────────────────────────────────────────────────────────────
def safe_name(name: str) -> str:
    """Reduce an attacker-supplied filename to a single harmless component."""
    if not name:
        return ""
    name = urllib.parse.unquote(name)
    name = name.replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '<>:"|?*')
    name = name.strip().strip(".")
    return name[:120]


def unique_path(path: str) -> str:
    if not os.path.exists(path):
        return path
    base, ext = os.path.splitext(path)
    for i in range(1, 1000):
        cand = f"{base}.{i}{ext}"
        if not os.path.exists(cand):
            return cand
    return f"{base}.{os.getpid()}{ext}"


def _multipart_first_file(body: bytes, ctype: str):
    """Minimal multipart/form-data extraction: first part with a filename."""
    try:
        boundary = ctype.split("boundary=", 1)[1].split(";")[0].strip().strip('"')
        sep = b"--" + boundary.encode()
        for part in body.split(sep):
            if b"\r\n\r\n" not in part:
                continue
            head, _, data = part.partition(b"\r\n\r\n")
            headtxt = head.decode("utf-8", "replace")
            if "filename=" not in headtxt:
                continue
            fname = headtxt.split("filename=", 1)[1].split("\r\n")[0].strip().strip('"')
            if data.endswith(b"\r\n"):
                data = data[:-2]
            return fname, data
    except Exception:
        pass
    return "", None


def build_server(cfg: ServeConfig, log) -> _Server:
    root = os.path.abspath(cfg.root)

    def factory(*args, **kwargs):
        return Handler(*args, directory=root, **kwargs)

    return _Server((cfg.bind, cfg.port), factory, cfg, log)


def serve_forever(server: _Server) -> threading.Thread:
    t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.3},
                         daemon=True)
    t.start()
    return t


def copy_stream(src, dst) -> int:
    """copyfileobj with a byte count."""
    total = 0
    while True:
        buf = src.read(CHUNK)
        if not buf:
            break
        dst.write(buf)
        total += len(buf)
    return total
