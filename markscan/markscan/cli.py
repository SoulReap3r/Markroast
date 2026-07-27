"""markscan CLI — subcommands: scan, suggest, ports, tools.

Non-interactive by design. Every subcommand runs to completion from flags; there
is no prompt loop and nothing waits on stdin.
"""
from __future__ import annotations

import argparse
import sys

from . import display as d
from .constants import (BANNED_NOTE, DEFAULT_CONNECT_TIMEOUT, DEFAULT_WORKERS,
                        VERSION, default_outdir)
from .models import Host, Port, ScanResult

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="markscan",
        description="Staged nmap orchestration that ends in ranked NEXT COMMANDS. "
                    "Enumeration only — markscan never exploits anything.",
        epilog="examples:\n"
               "  markscan scan -t 10.10.10.5\n"
               "  markscan scan -t 10.10.10.0/24 --exam --no-full\n"
               "  markscan suggest --import top-10.10.10.5.xml\n"
               "  markscan suggest -t 10.10.10.5 --ports 22,80,445\n"
               "  markscan ports -t 10.10.10.5\n"
               "  markscan tools\n\n"
               + BANNED_NOTE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"markscan {VERSION}")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colour.")
    p.add_argument("--no-banner", action="store_true", help="Suppress the banner.")
    p.add_argument("--exam", action="store_true",
                   help="Low-noise exam mode: gentler timing, terser output.")
    p.add_argument("--lhost", default="",
                   help="Your IP, used in generated commands. Default: auto-detected.")
    p.add_argument("--domain", default="",
                   help="AD/DNS domain for generated commands. Default: inferred "
                        "from hostnames/NSE output.")
    p.add_argument("--no-loot", action="store_true",
                   help="Do not write findings to the shared loot store.")

    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    # ── scan ─────────────────────────────────────────────────────────────────
    s = sub.add_parser("scan", help="Staged scan: discovery → top-1000 → -p- → -sCV.",
                       description="Wraps nmap through four stages and degrades to a "
                                   "pure-Python connect scanner when nmap is absent.")
    s.add_argument("-t", "--target", required=True,
                   help="Target IP, hostname, CIDR, or comma-separated list.")
    s.add_argument("-o", "--outdir", default=default_outdir(),
                   help=f"Where XML/JSON output lands. Default: {default_outdir()}.")
    s.add_argument("--ports", default="",
                   help="Explicit port spec, e.g. '22,80,8000-8100'. "
                        "Default: nmap top-1000 (or the built-in list when nmap is absent).")
    s.add_argument("--no-full", dest="full", action="store_false",
                   help="Skip the background -p- sweep.")
    s.add_argument("--no-script", dest="script", action="store_false",
                   help="Skip the -sCV stage.")
    s.add_argument("--no-wait", dest="wait_full", action="store_false",
                   help="Do not block waiting for the background -p- sweep.")
    s.add_argument("--no-nmap", action="store_true",
                   help="Force the pure-Python connect scanner even if nmap exists.")
    s.add_argument("--stage-timeout", type=float, default=0.0, metavar="SEC",
                   help="Override the per-stage nmap timeout. 0 = per-stage defaults.")
    s.add_argument("--workers", type=int, default=DEFAULT_WORKERS,
                   help=f"Fallback scanner threads. Default: {DEFAULT_WORKERS}.")
    s.add_argument("--connect-timeout", type=float, default=DEFAULT_CONNECT_TIMEOUT,
                   help=f"Fallback per-port timeout. Default: {DEFAULT_CONNECT_TIMEOUT}s.")
    s.add_argument("--json", dest="json_out", default="",
                   help="Write the parsed result to this JSON path.")
    s.add_argument("--no-suggest", action="store_true",
                   help="Print the results but not the suggested next commands.")
    s.add_argument("-v", "--verbose", action="store_true",
                   help="Show the exact nmap command lines and scan progress.")

    # ── suggest ──────────────────────────────────────────────────────────────
    g = sub.add_parser("suggest", help="Map known services to ranked next commands.",
                       description="Takes an imported nmap XML, a markscan JSON, or a "
                                   "hand-typed port list, and prints what to do next.")
    g.add_argument("-t", "--target", default="",
                   help="Target IP (required when using --ports).")
    g.add_argument("--import", dest="import_path", default="",
                   help="Parse a previously-saved nmap XML or markscan JSON "
                        "(e.g. one produced on Kali) instead of scanning.")
    g.add_argument("--ports", default="",
                   help="Known open ports, e.g. '22,80,445' or '80:http,445:smb'.")
    g.add_argument("--max-rank", type=int, default=5,
                   help="Only show actions at or above this rank (1 = do first).")
    g.add_argument("--board-only", action="store_true",
                   help="Print just the per-host attack board.")

    # ── ports ────────────────────────────────────────────────────────────────
    q = sub.add_parser("ports", help="Quick pure-Python TCP connect scan (no nmap).",
                       description="Concurrent stdlib connect scan with banner grabs. "
                                   "Useful when nmap is unavailable.")
    q.add_argument("-t", "--target", required=True, help="Target IP or hostname.")
    q.add_argument("--ports", default="",
                   help="Port spec. Default: the built-in exam-weighted list.")
    q.add_argument("--workers", type=int, default=DEFAULT_WORKERS,
                   help=f"Threads. Default: {DEFAULT_WORKERS}.")
    q.add_argument("--connect-timeout", type=float, default=DEFAULT_CONNECT_TIMEOUT,
                   help=f"Per-port timeout. Default: {DEFAULT_CONNECT_TIMEOUT}s.")
    q.add_argument("--no-banner-grab", action="store_true",
                   help="Do not read banners (faster, quieter).")
    q.add_argument("--json", dest="json_out", default="", help="Write JSON here.")
    q.add_argument("-v", "--verbose", action="store_true", help="Show progress.")

    # ── tools ────────────────────────────────────────────────────────────────
    sub.add_parser("tools", help="Report which scanning tools are available here.",
                   description="Checks nmap and the sibling toolkit binaries so you "
                               "know what will actually run.")

    return p


# ── helpers ──────────────────────────────────────────────────────────────────
def parse_port_spec_with_services(spec: str) -> list[Port]:
    """'80:http,445' → [Port(80,'http'), Port(445)]"""
    from .tcpscan import COMMON
    out: list[Port] = []
    for chunk in (spec or "").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        num_s, _, svc = chunk.partition(":")
        try:
            num = int(num_s)
        except ValueError:
            continue
        out.append(Port(number=num, service=svc.strip() or COMMON.get(num, "")))
    return out


def emit_for_host(host: Host, args, board_only: bool = False,
                  max_rank: int = 5) -> None:
    from .suggest import attack_board, print_suggestions, suggest
    from .netinfo import detect_lhost

    lhost, _ = detect_lhost(getattr(args, "lhost", ""))
    actions = suggest(host, lhost=lhost, domain=getattr(args, "domain", ""),
                      exam=getattr(args, "exam", False))
    attack_board(host, actions)
    if not board_only:
        print_suggestions(host, actions, exam=getattr(args, "exam", False),
                          max_rank=max_rank)

    if not getattr(args, "no_loot", False):
        from . import lootlink
        store = lootlink.open_store(host.address)
        if store is not None:
            n = lootlink.record_host(store, host, actions)
            if n:
                d.info(f"loot: recorded {n} port(s) for {host.address}")
        elif lootlink.available():
            d.info("loot store could not be opened — continuing without it")


# ── subcommands ──────────────────────────────────────────────────────────────
def cmd_scan(args) -> int:
    from .orchestrator import Orchestrator
    from .reports import save_json
    from .tcpscan import expand_targets

    targets = expand_targets(args.target) if "," in args.target else [args.target]

    d.section("MARKSCAN")
    d.kv("targets", ", ".join(targets))
    d.kv("outdir", args.outdir)
    d.kv("mode", "exam (low noise)" if args.exam else "full")

    from .nmapx import nmap_path, nmap_version
    if args.no_nmap:
        d.warn("nmap disabled by --no-nmap — using the pure-Python connect scanner")
    elif nmap_path():
        d.kv("nmap", d.GRN(nmap_version()))
    else:
        d.warn("nmap NOT FOUND on PATH — falling back to the pure-Python connect "
               "scanner (TCP only, no version detection, no NSE)")

    orch = Orchestrator(
        targets=targets, outdir=args.outdir, exam=args.exam,
        use_nmap=not args.no_nmap, full=args.full, script=args.script,
        ports_spec=args.ports, workers=args.workers,
        connect_timeout=args.connect_timeout, verbose=args.verbose,
        stage_timeout=args.stage_timeout, wait_full=args.wait_full,
    )
    result = orch.run()

    if args.json_out:
        save_json(result, args.json_out)
        d.ok(f"JSON report: {args.json_out}")

    live = [h for h in result.hosts if h.open_ports]
    if not live:
        d.section("RESULT")
        timed_out = any(s.timed_out for s in orch.stages)
        if timed_out:
            d.warn("no open ports recorded, BUT at least one stage timed out — "
                   "this is an INCOMPLETE scan, not a clean host. Re-run with "
                   "--stage-timeout larger before concluding anything.")
        else:
            d.info("no open TCP ports found. Next: UDP (snmp/tftp/nfs) and a full "
                   "-p- sweep before you accept that.")
            d.cmd_block("do not stop here", [
                f"sudo nmap -sU --top-ports 20 {args.target}",
                f"markscan scan -t {args.target} --ports 1-65535",
            ])
        return 0

    for host in live:
        emit_for_host(host, args)
    return 0


def cmd_suggest(args) -> int:
    result = ScanResult(source="import")

    if args.import_path:
        path = args.import_path
        if path.lower().endswith(".json"):
            from .reports import load_json
            result, err = load_json(path)
        else:
            from .nmapx import parse_xml_file
            result, err = parse_xml_file(path)
        if err:
            d.bad(err)
            return 2
        if not result.hosts:
            d.warn(f"{path} parsed cleanly but contained no hosts")
            return 0
        d.ok(f"imported {len(result.hosts)} host(s) from {path}")
    elif args.ports:
        if not args.target:
            d.bad("--ports needs -t/--target")
            return 2
        host = Host(address=args.target)
        host.ports = parse_port_spec_with_services(args.ports)
        if not host.ports:
            d.bad("could not parse any port from --ports")
            return 2
        result.add(host)
    else:
        d.bad("suggest needs either --import <file> or --ports <list> with -t")
        d.cmd_block("examples", [
            "markscan suggest --import ~/loot/markscan/top-10.10.10.5.xml",
            "markscan suggest -t 10.10.10.5 --ports 22,80,445",
        ])
        return 2

    for host in result.hosts:
        if not host.open_ports:
            continue
        emit_for_host(host, args, board_only=args.board_only,
                      max_rank=args.max_rank)
    return 0


def cmd_ports(args) -> int:
    from .reports import save_json
    from .tcpscan import connect_scan, parse_ports, to_result

    ports = parse_ports(args.ports) or None
    d.section("TCP CONNECT SCAN (stdlib)")
    d.kv("target", args.target)
    d.kv("ports", args.ports or "built-in exam list")
    d.kv("workers", str(args.workers))

    def progress(done, total):
        pct = int(done * 100 / max(1, total))
        print(f"\r    {d.DIM(f'{pct:3d}%  {done}/{total}')}", end="", flush=True)
        if done >= total:
            print()

    host = connect_scan(args.target, ports=ports, workers=args.workers,
                        timeout=args.connect_timeout,
                        banner=not args.no_banner_grab,
                        progress=progress if args.verbose else None)

    if not host.open_ports:
        d.warn("no open ports answered. With a connect scan this means "
               "'no TCP handshake completed' — filtered and closed look identical, "
               "so this is not proof the host is clean.")
        return 0

    rows = [[d.WHT(str(p.number)), p.service or "?", (p.product or "")[:60] or d.DIM("-")]
            for p in host.open_ports]
    print()
    d.table(rows, ["port", "service", "banner"])

    if args.json_out:
        save_json(to_result(host), args.json_out)
        d.ok(f"JSON report: {args.json_out}")

    emit_for_host(host, args)
    return 0


def cmd_tools(args) -> int:
    import shutil

    from .nmapx import nmap_path, nmap_version

    d.section("TOOL AVAILABILITY")
    if nmap_path():
        d.ok(f"nmap: {nmap_version()}  ({nmap_path()})")
    else:
        d.bad("nmap: NOT FOUND — markscan will use its pure-Python connect scanner")
        d.cmd_block("install", ["sudo apt install nmap",
                                "# on the exam VM nmap is already present"])

    externals = [
        ("feroxbuster", "web content discovery"), ("gobuster", "web content discovery"),
        ("ffuf", "fuzzing / vhosts"), ("smbclient", "SMB share listing"),
        ("smbmap", "SMB share permissions"), ("crackmapexec", "credential validation"),
        ("netexec", "crackmapexec successor"), ("enum4linux-ng", "SMB/LDAP enumeration"),
        ("rpcclient", "MSRPC enumeration"), ("ldapsearch", "LDAP dumps"),
        ("kerbrute", "Kerberos user enumeration"),
        ("impacket-GetNPUsers", "AS-REP roasting"),
        ("impacket-secretsdump", "post-compromise dumps"),
        ("evil-winrm", "WinRM shells"), ("xfreerdp", "RDP"),
        ("snmpwalk", "SNMP enumeration"), ("onesixtyone", "SNMP community brute"),
        ("showmount", "NFS exports"), ("redis-cli", "Redis"),
        ("mysql", "MySQL client"), ("psql", "PostgreSQL client"),
        ("searchsploit", "exploit lookup"), ("hydra", "credential spraying"),
        ("hashcat", "hash cracking"), ("john", "hash cracking"),
    ]
    print()
    rows = []
    for name, why in externals:
        path = shutil.which(name)
        rows.append([d.GRN("[+]") if path else d.DIM("[-]"),
                     d.WHT(name) if path else d.DIM(name),
                     d.DIM(why)])
    d.table(rows, ["", "tool", "purpose"])

    print()
    d.section("SIBLING TOOLKIT")
    siblings = [("webrecon", "web vector classifier"),
                ("lfirecon", "file-inclusion recon"),
                ("marksploit", "SMB enumeration"),
                ("markpeas", "Linux privesc"),
                ("markpeas-win", "Windows privesc"),
                ("markserve", "file transfer hub"),
                ("markreport", "report assembly")]
    rows = [[d.GRN("[+]") if shutil.which(n) else d.DIM("[-]"),
             d.WHT(n) if shutil.which(n) else d.DIM(n), d.DIM(w)]
            for n, w in siblings]
    d.table(rows, ["", "tool", "purpose"])
    print(f"\n  {d.DIM('note:')} {d.DIM(BANNED_NOTE)}")
    return 0


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    d.set_color(d.auto_color(args.no_color))

    if not args.command:
        parser.print_help()
        return 1

    if not args.no_banner and not args.exam:
        d.banner(VERSION)

    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "suggest":
        return cmd_suggest(args)
    if args.command == "ports":
        return cmd_ports(args)
    if args.command == "tools":
        return cmd_tools(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
