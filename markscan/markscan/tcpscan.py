"""Pure-Python TCP connect scanner — the fallback when nmap is absent.

This machine has no nmap, so this path is not a curiosity: it is the one that
actually runs here. Design notes:
  * ThreadPoolExecutor with per-task return values — no shared mutable state,
    results are collected in the calling thread
  * one socket per task, always closed
  * a light banner grab so services still get named without -sV
"""
from __future__ import annotations

import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed

from .constants import DEFAULT_CONNECT_TIMEOUT, DEFAULT_WORKERS, TOP_PORTS
from .models import Host, Port, ScanResult

# Minimal port→name table so output is readable without nmap-services.
COMMON = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 79: "finger",
    80: "http", 88: "kerberos-sec", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
    445: "microsoft-ds", 464: "kpasswd5", 465: "smtps", 512: "rexec",
    513: "rlogin", 514: "shell", 515: "printer", 548: "afp", 587: "submission",
    593: "http-rpc-epmap", 623: "ipmi", 631: "ipp", 636: "ldapssl",
    873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s", 1099: "java-rmi",
    1433: "ms-sql-s", 1521: "oracle-tns", 1723: "pptp", 2049: "nfs",
    2181: "zookeeper", 2375: "docker", 2376: "docker-s", 3000: "http",
    3128: "http-proxy", 3268: "globalcatLDAP", 3269: "globalcatLDAPssl",
    3306: "mysql", 3389: "ms-wbt-server", 4443: "https", 5000: "http",
    5432: "postgresql", 5601: "http", 5900: "vnc", 5985: "wsman",
    5986: "wsmans", 6000: "x11", 6379: "redis", 6443: "https", 6667: "irc",
    7001: "http", 8000: "http", 8008: "http", 8009: "ajp13", 8080: "http",
    8081: "http", 8088: "http", 8090: "http", 8180: "http", 8443: "https",
    8500: "http", 8888: "http", 8983: "http", 9000: "http", 9090: "http",
    9200: "elasticsearch", 9389: "adws", 9443: "https", 10000: "http",
    11211: "memcached", 15672: "http", 27017: "mongodb", 33060: "mysqlx",
    47001: "winrm", 50070: "http",
}

TLS_HINTS = {443, 636, 993, 995, 3269, 4443, 5986, 6443, 8443, 9443, 7443}

# Probes that make a quiet service talk.
HTTP_PROBE = b"GET / HTTP/1.0\r\n\r\n"


def parse_ports(spec: str) -> list[int]:
    """'22,80,8000-8100' → [22, 80, 8000..8100]. Silently drops junk."""
    out: list[int] = []
    if not spec:
        return out
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo, _, hi = chunk.partition("-")
            try:
                lo_i, hi_i = int(lo), int(hi)
            except ValueError:
                continue
            if lo_i > hi_i:
                lo_i, hi_i = hi_i, lo_i
            out.extend(range(max(1, lo_i), min(65535, hi_i) + 1))
        else:
            try:
                n = int(chunk)
            except ValueError:
                continue
            if 1 <= n <= 65535:
                out.append(n)
    return sorted(set(out))


def _grab_banner(sock: socket.socket, port: int) -> str:
    """Best-effort banner. Returns '' when the service simply stays quiet —
    that is a legitimate empty result, distinct from a connection failure."""
    try:
        sock.settimeout(1.2)
        try:
            data = sock.recv(256)
        except (socket.timeout, OSError):
            data = b""
        if not data and (port in (80, 8080, 8000, 8888, 3000, 5000, 8081)
                         or COMMON.get(port) == "http"):
            try:
                sock.sendall(HTTP_PROBE)
                data = sock.recv(256)
            except (socket.timeout, OSError):
                data = b""
        return data.decode("utf-8", "replace").strip().splitlines()[0][:120] if data else ""
    except Exception:
        return ""


def _probe(host: str, port: int, timeout: float, banner: bool):
    """Return (port, open_bool, banner_text). Runs in a worker thread and owns
    every object it touches — nothing shared, so no lock is needed."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if sock.connect_ex((host, port)) != 0:
            return port, False, ""
    except OSError:
        sock.close()
        return port, False, ""
    text = ""
    if banner:
        if port in TLS_HINTS:
            text = _tls_banner(sock, host, port)
        else:
            text = _grab_banner(sock, port)
    try:
        sock.close()
    except OSError:
        pass
    return port, True, text


def _tls_banner(sock: socket.socket, host: str, port: int) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            proto = tls.version() or ""
            cn = ""
            if cert:
                for rdn in cert.get("subject", ()):
                    for key, val in rdn:
                        if key == "commonName":
                            cn = val
            return f"TLS {proto} CN={cn}".strip()
    except Exception:
        return "TLS handshake failed"


def connect_scan(target: str, ports: list[int] | None = None,
                 workers: int = DEFAULT_WORKERS,
                 timeout: float = DEFAULT_CONNECT_TIMEOUT,
                 banner: bool = True, progress=None) -> Host:
    """Concurrent TCP connect scan of one host."""
    port_list = ports or list(TOP_PORTS)
    host = Host(address=target)

    try:
        resolved = socket.gethostbyname(target)
        if resolved != target:
            host.hostnames.append(target)
            host.address = resolved
    except OSError:
        resolved = target

    done = 0
    total = len(port_list)
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 512))) as pool:
        futures = {pool.submit(_probe, host.address, p, timeout, banner): p
                   for p in port_list}
        for fut in as_completed(futures):
            done += 1
            if progress and done % 50 == 0:
                progress(done, total)
            try:
                port, is_open, text = fut.result()
            except Exception:
                continue
            if not is_open:
                continue
            entry = Port(number=port, proto="tcp", state="open",
                         service=COMMON.get(port, ""))
            if text:
                entry.product = text
                if not entry.service:
                    entry.service = _guess_from_banner(text)
            host.ports.append(entry)

    if progress:
        progress(total, total)
    host.ports.sort(key=lambda x: x.number)
    return host


def _guess_from_banner(text: str) -> str:
    low = text.lower()
    for needle, name in (("ssh-", "ssh"), ("http/1", "http"), ("220 ", "ftp"),
                         ("smtp", "smtp"), ("mysql", "mysql"),
                         ("-err", "redis"), ("rfb ", "vnc"), ("imap", "imap"),
                         ("pop3", "pop3"), ("tls ", "ssl/http")):
        if needle in low:
            return name
    return "unknown"


def discover(targets: list[str], timeout: float = 0.5,
             probe_ports=(80, 443, 22, 445, 3389, 135, 139, 21, 8080),
             workers: int = 64) -> list[str]:
    """TCP-ping style host discovery: a host answering on ANY probe port is up.

    ICMP needs raw sockets (root), so this deliberately uses TCP connects — the
    same reason nmap's -PS exists.
    """
    alive: list[str] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {}
        for t in targets:
            for p in probe_ports:
                futures[pool.submit(_probe, t, p, timeout, False)] = t
        hits: set[str] = set()
        for fut in as_completed(futures):
            t = futures[fut]
            try:
                _, is_open, _ = fut.result()
            except Exception:
                continue
            if is_open:
                hits.add(t)
    alive = sorted(hits)
    return alive


def to_result(host: Host) -> ScanResult:
    res = ScanResult(source="connect")
    res.add(host)
    res.notes.append("pure-Python TCP connect scan — no version detection, "
                     "no UDP, no NSE. Re-run with nmap when available.")
    return res


def expand_targets(spec: str) -> list[str]:
    """Expand 'a,b' and a simple 'x.y.z.1-20' range. CIDR is left to nmap."""
    out: list[str] = []
    for chunk in (spec or "").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if chunk.count(".") == 3 and "-" in chunk.rsplit(".", 1)[-1]:
            prefix, last = chunk.rsplit(".", 1)
            lo, _, hi = last.partition("-")
            try:
                for n in range(int(lo), int(hi) + 1):
                    out.append(f"{prefix}.{n}")
                continue
            except ValueError:
                pass
        out.append(chunk)
    return out
