"""Minimal RFC 1350 TFTP server (stdlib socket only).

Why it exists: some Windows hosts have tftp.exe but no certutil/PowerShell
egress, and some appliances only speak TFTP. Read (RRQ) is always served;
write (WRQ) is opt-in via --tftp-write so the toolkit dir can't be clobbered
by accident.

Port 69 needs root/admin. Use --tftp-port for an unprivileged test.
"""
from __future__ import annotations

import os
import socket
import struct
import threading

BLOCK = 512
OP_RRQ, OP_WRQ, OP_DATA, OP_ACK, OP_ERROR = 1, 2, 3, 4, 5

ERR_NOT_FOUND = 1
ERR_ACCESS = 2
ERR_ILLEGAL = 4


class TftpServer:
    def __init__(self, root: str, bind: str = "0.0.0.0", port: int = 69,
                 allow_write: bool = False, upload_dir: str = "", log=None):
        self.root = os.path.realpath(root)
        self.bind = bind
        self.port = int(port)
        self.allow_write = allow_write
        self.upload_dir = upload_dir or os.path.join(self.root, "uploads")
        self.log = log
        self._sock = None
        self._stop = threading.Event()
        self._thread = None

    # ── lifecycle ────────────────────────────────────────────────────────────
    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.bind, self.port))
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass

    # ── main loop ────────────────────────────────────────────────────────────
    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(data, addr), daemon=True).start()

    def _handle(self, data: bytes, addr) -> None:
        if len(data) < 4:
            return
        opcode = struct.unpack("!H", data[:2])[0]
        try:
            fields = data[2:].split(b"\0")
            filename = fields[0].decode("utf-8", "replace")
        except Exception:
            return

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(5.0)
        try:
            if opcode == OP_RRQ:
                self._send_file(sock, addr, filename)
            elif opcode == OP_WRQ:
                if not self.allow_write:
                    self._err(sock, addr, ERR_ACCESS, "writes disabled")
                    self._record("PUT", addr, filename, 0, "403")
                else:
                    self._recv_file(sock, addr, filename)
            else:
                self._err(sock, addr, ERR_ILLEGAL, "unsupported opcode")
        finally:
            sock.close()

    # ── read ─────────────────────────────────────────────────────────────────
    def _resolve(self, filename: str) -> str:
        name = filename.replace("\\", "/").lstrip("/")
        full = os.path.realpath(os.path.join(self.root, name))
        if full != self.root and not full.startswith(self.root + os.sep):
            return ""
        return full

    def _send_file(self, sock, addr, filename: str) -> None:
        path = self._resolve(filename)
        if not path or not os.path.isfile(path):
            self._err(sock, addr, ERR_NOT_FOUND, "no such file")
            self._record("GET", addr, filename, 0, "404")
            return
        sent = 0
        try:
            with open(path, "rb") as fh:
                block = 1
                while True:
                    chunk = fh.read(BLOCK)
                    pkt = struct.pack("!HH", OP_DATA, block & 0xFFFF) + chunk
                    if not self._send_await_ack(sock, addr, pkt, block & 0xFFFF):
                        self._record("GET", addr, filename, sent, "timeout")
                        return
                    sent += len(chunk)
                    block += 1
                    if len(chunk) < BLOCK:
                        break
        except OSError:
            self._err(sock, addr, ERR_ACCESS, "read error")
            self._record("GET", addr, filename, sent, "error")
            return
        self._record("GET", addr, filename, sent, "200")

    def _send_await_ack(self, sock, addr, pkt: bytes, block: int) -> bool:
        for _ in range(5):
            try:
                sock.sendto(pkt, addr)
                resp, raddr = sock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                return False
            if len(resp) >= 4 and struct.unpack("!H", resp[:2])[0] == OP_ACK:
                if struct.unpack("!H", resp[2:4])[0] == block:
                    return True
        return False

    # ── write ────────────────────────────────────────────────────────────────
    def _recv_file(self, sock, addr, filename: str) -> None:
        name = os.path.basename(filename.replace("\\", "/")) or "tftp-upload.bin"
        try:
            os.makedirs(self.upload_dir, exist_ok=True)
            dest = os.path.join(self.upload_dir, name)
        except OSError:
            self._err(sock, addr, ERR_ACCESS, "cannot create upload dir")
            return

        received, block = 0, 0
        try:
            with open(dest, "wb") as fh:
                sock.sendto(struct.pack("!HH", OP_ACK, 0), addr)
                while True:
                    try:
                        pkt, _ = sock.recvfrom(2048)
                    except socket.timeout:
                        self._record("PUT", addr, name, received, "timeout")
                        return
                    if len(pkt) < 4 or struct.unpack("!H", pkt[:2])[0] != OP_DATA:
                        break
                    block = struct.unpack("!H", pkt[2:4])[0]
                    payload = pkt[4:]
                    fh.write(payload)
                    received += len(payload)
                    sock.sendto(struct.pack("!HH", OP_ACK, block), addr)
                    if len(payload) < BLOCK:
                        break
        except OSError:
            self._err(sock, addr, ERR_ACCESS, "write error")
            self._record("PUT", addr, name, received, "error")
            return
        self._record("PUT", addr, name, received, "201")

    # ── misc ─────────────────────────────────────────────────────────────────
    def _err(self, sock, addr, code: int, msg: str) -> None:
        try:
            sock.sendto(struct.pack("!HH", OP_ERROR, code) + msg.encode() + b"\0", addr)
        except OSError:
            pass

    def _record(self, direction: str, addr, path: str, size: int, status: str) -> None:
        if self.log:
            self.log.record("tftp", direction, addr[0] if addr else "?", path, size, status)
