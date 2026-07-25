"""Pure-stdlib SOCKS5 client used to prove a tunnel actually carries traffic.

No PySocks dependency. Implements just enough of RFC 1928 (+ RFC 1929 for
username/password auth) to open a CONNECT and report an honest verdict, so a
refused internal port is reported as refused rather than crashing the tool.
"""
from __future__ import annotations

import concurrent.futures
import socket
import struct

from .models import ProbeResult

# SOCKS5 CONNECT reply codes → our state vocabulary.
REPLY_STATE = {
    0x00: ("open",     "succeeded"),
    0x01: ("proxy-error", "general SOCKS server failure"),
    0x02: ("closed",   "connection not allowed by ruleset"),
    0x03: ("filtered", "network unreachable"),
    0x04: ("filtered", "host unreachable"),
    0x05: ("refused",  "connection refused by target"),
    0x06: ("filtered", "TTL expired"),
    0x07: ("proxy-error", "command not supported"),
    0x08: ("proxy-error", "address type not supported"),
}


class SocksError(Exception):
    """The proxy itself misbehaved (as opposed to the target being closed)."""


class ProxyUnreachable(SocksError):
    """We could not even reach the proxy — the tunnel is down, not the target.

    Kept distinct so a dead tunnel is never reported as a filtered target.
    """


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise SocksError(f"proxy closed the connection after {len(buf)}/{n} bytes")
        buf += chunk
    return buf


def socks5_connect(
    proxy_host: str,
    proxy_port: int,
    dest_host: str,
    dest_port: int,
    timeout: float = 5.0,
    username: str = "",
    password: str = "",
) -> socket.socket:
    """Open a CONNECT through the proxy and return the live socket.

    Raises ConnectionRefusedError/OSError for target-side failures and
    SocksError for proxy-side failures, so callers can tell them apart.
    """
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    except OSError as exc:
        raise ProxyUnreachable(
            f"cannot reach proxy {proxy_host}:{proxy_port} — {exc}"
        ) from exc
    try:
        sock.settimeout(timeout)

        # ── greeting: offer no-auth, and user/pass if we were given one
        methods = [0x00]
        if username:
            methods.append(0x02)
        sock.sendall(bytes([0x05, len(methods)] + methods))

        ver, method = _recv_exact(sock, 2)
        if ver != 0x05:
            raise SocksError(f"not a SOCKS5 proxy (version byte 0x{ver:02x})")
        if method == 0xFF:
            raise SocksError("proxy rejected all offered auth methods")
        if method == 0x02:
            if not username:
                raise SocksError("proxy demands username/password but none supplied")
            u = username.encode("utf-8")[:255]
            p = password.encode("utf-8")[:255]
            sock.sendall(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
            _, status = _recv_exact(sock, 2)
            if status != 0x00:
                raise SocksError("SOCKS5 username/password authentication failed")
        elif method != 0x00:
            raise SocksError(f"proxy chose unsupported auth method 0x{method:02x}")

        # ── CONNECT request
        try:
            addr = socket.inet_aton(dest_host)
            req = b"\x05\x01\x00\x01" + addr
        except OSError:
            host_b = dest_host.encode("idna" if dest_host.isascii() else "utf-8")[:255]
            req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b
        req += struct.pack(">H", dest_port)
        sock.sendall(req)

        ver, rep, _rsv, atyp = _recv_exact(sock, 4)
        if ver != 0x05:
            raise SocksError(f"malformed reply (version byte 0x{ver:02x})")

        # drain the bound address so the socket is usable afterwards
        if atyp == 0x01:
            _recv_exact(sock, 4 + 2)
        elif atyp == 0x03:
            ln = _recv_exact(sock, 1)[0]
            _recv_exact(sock, ln + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 16 + 2)
        else:
            raise SocksError(f"unknown address type 0x{atyp:02x} in reply")

        if rep != 0x00:
            state, detail = REPLY_STATE.get(rep, ("proxy-error", f"unknown reply 0x{rep:02x}"))
            if state == "refused":
                raise ConnectionRefusedError(detail)
            if state == "filtered":
                raise TimeoutError(detail)
            if state == "closed":
                raise PermissionError(detail)
            raise SocksError(detail)

        return sock
    except Exception:
        sock.close()
        raise


def probe(
    proxy_host: str,
    proxy_port: int,
    dest_host: str,
    dest_port: int,
    timeout: float = 5.0,
    username: str = "",
    password: str = "",
    grab_banner: bool = False,
) -> ProbeResult:
    """Probe one host:port through the proxy. Never raises."""
    try:
        sock = socks5_connect(proxy_host, proxy_port, dest_host, dest_port,
                              timeout, username, password)
    except ProxyUnreachable as exc:
        # The tunnel is down. Never report this as a target-side verdict.
        return ProbeResult(dest_host, dest_port, "proxy-error", str(exc))
    except ConnectionRefusedError as exc:
        return ProbeResult(dest_host, dest_port, "refused", str(exc) or "refused")
    except PermissionError as exc:
        return ProbeResult(dest_host, dest_port, "closed", str(exc))
    except (TimeoutError, socket.timeout) as exc:
        return ProbeResult(dest_host, dest_port, "filtered", str(exc) or "timed out")
    except SocksError as exc:
        return ProbeResult(dest_host, dest_port, "proxy-error", str(exc))
    except OSError as exc:
        return ProbeResult(dest_host, dest_port, "proxy-error",
                           f"socket error talking to the proxy: {exc}")

    banner = ""
    try:
        if grab_banner:
            sock.settimeout(min(timeout, 2.0))
            try:
                banner = sock.recv(96).decode("utf-8", "replace").strip()
            except Exception:
                banner = ""
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return ProbeResult(dest_host, dest_port, "open", "connect succeeded", banner)


def proxy_alive(proxy_host: str, proxy_port: int, timeout: float = 3.0) -> tuple[bool, str]:
    """Is anything listening on the SOCKS port, and does it speak SOCKS5?"""
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    except ConnectionRefusedError:
        return False, (f"nothing is listening on {proxy_host}:{proxy_port} — "
                       "the tunnel is not up")
    except (TimeoutError, socket.timeout):
        return False, f"connect to {proxy_host}:{proxy_port} timed out"
    except OSError as exc:
        return False, f"{proxy_host}:{proxy_port} — {exc}"

    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        reply = sock.recv(2)
        if len(reply) < 2:
            return False, "port is open but the peer said nothing — not a SOCKS5 proxy"
        if reply[0] != 0x05:
            return False, (f"port is open but replied version 0x{reply[0]:02x} — "
                           "not SOCKS5 (SOCKS4 or another service?)")
        if reply[1] == 0xFF:
            return False, "SOCKS5 proxy requires authentication we cannot satisfy"
        return True, "SOCKS5 proxy responding"
    except (TimeoutError, socket.timeout):
        return False, "port is open but the SOCKS5 greeting timed out"
    except OSError as exc:
        return False, f"SOCKS5 greeting failed: {exc}"
    finally:
        try:
            sock.close()
        except Exception:
            pass


def sweep(
    proxy_host: str,
    proxy_port: int,
    hosts,
    ports,
    timeout: float = 3.0,
    threads: int = 64,
    username: str = "",
    password: str = "",
    on_result=None,
) -> list[ProbeResult]:
    """Concurrently probe hosts x ports through the proxy.

    Only 'open' results are returned; on_result (if given) sees every result
    so a caller can render progress.
    """
    jobs = [(h, p) for h in hosts for p in ports]
    if not jobs:
        return []
    workers = max(1, min(threads, len(jobs), 256))
    found: list[ProbeResult] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(probe, proxy_host, proxy_port, h, p, timeout,
                        username, password): (h, p)
            for h, p in jobs
        }
        for fut in concurrent.futures.as_completed(futures):
            h, p = futures[fut]
            try:
                res = fut.result()
            except Exception as exc:                    # defensive: never crash a sweep
                res = ProbeResult(h, p, "proxy-error", str(exc))
            if on_result:
                on_result(res)
            if res.is_open:
                found.append(res)

    found.sort(key=lambda r: (tuple(int(o) for o in r.host.split(".")
                                    if o.isdigit()) or (0,), r.port))
    return found
