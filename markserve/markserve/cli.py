"""markserve CLI — subcommands: serve, cheatsheet, smb, inventory, log, lhost.

Non-interactive by design: every subcommand does its job from flags alone.
There is no prompt loop anywhere.
"""
from __future__ import annotations

import argparse
import sys

from . import display as d
from .constants import (VERSION, DEFAULT_BIND, DEFAULT_HTTP_PORT,
                        DEFAULT_SMB_SHARE, DEFAULT_TFTP_PORT,
                        default_logfile, default_root, default_upload_dir)
from .models import ServeConfig

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def _split_auth(value: str) -> tuple[str, str]:
    if not value:
        return "", ""
    user, sep, pwd = value.partition(":")
    if not sep:
        return user, ""
    return user, pwd


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="markserve",
        description="OSCP file-transfer hub: serve tools to targets, pull loot back, "
                    "and print the one-liner that does it.",
        epilog="examples:\n"
               "  markserve serve --upload\n"
               "  markserve cheatsheet --os windows --file winPEASx64.exe\n"
               "  markserve inventory\n"
               "  markserve smb\n"
               "  markserve log --tail 20",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"markserve {VERSION}")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colour.")
    p.add_argument("--no-banner", action="store_true", help="Suppress the banner.")
    p.add_argument("--exam", action="store_true",
                   help="Low-noise exam mode: essentials only.")
    p.add_argument("--lhost", default="",
                   help="Attacker IP. Default: auto-detected from tun0/VPN, then route.")

    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    # ── serve ────────────────────────────────────────────────────────────────
    s = sub.add_parser("serve", help="Start the HTTP (and optional TFTP) transfer server.",
                       description="Hardened HTTP server rooted at the toolkit dir, "
                                   "with optional basic auth, upload endpoint and TFTP.")
    s.add_argument("-r", "--root", default=default_root(),
                   help=f"Directory to serve. Default: {default_root()} "
                        "(override with $MARKSERVE_ROOT).")
    s.add_argument("-p", "--port", type=int, default=DEFAULT_HTTP_PORT,
                   help=f"HTTP port. Default: {DEFAULT_HTTP_PORT}.")
    s.add_argument("-b", "--bind", default=DEFAULT_BIND,
                   help=f"Bind address. Default: {DEFAULT_BIND}.")
    s.add_argument("--auth", metavar="USER:PASS", default="",
                   help="Enable HTTP basic auth.")
    s.add_argument("--upload", action="store_true",
                   help="Enable the upload endpoint (PUT /name, POST /upload) for loot exfil.")
    s.add_argument("--upload-dir", default="",
                   help=f"Where uploads land. Default: {default_upload_dir()}.")
    s.add_argument("--tftp", action="store_true",
                   help="Also start a TFTP server (udp/69 needs root).")
    s.add_argument("--tftp-port", type=int, default=DEFAULT_TFTP_PORT,
                   help=f"TFTP port. Default: {DEFAULT_TFTP_PORT}.")
    s.add_argument("--tftp-write", action="store_true",
                   help="Allow TFTP WRQ (uploads). Off by default.")
    s.add_argument("--log", dest="logfile", default=default_logfile(),
                   help=f"Transfer log path. Default: {default_logfile()}.")
    s.add_argument("--no-log", action="store_true", help="Do not write a transfer log.")
    s.add_argument("--duration", type=float, default=0.0, metavar="SEC",
                   help="Serve for SEC seconds then stop. 0 = until Ctrl-C.")

    # ── cheatsheet ───────────────────────────────────────────────────────────
    c = sub.add_parser("cheatsheet", help="Print download/exfil one-liners with LHOST filled in.",
                       description="Paste-ready transfer commands per target OS and direction.")
    c.add_argument("-p", "--port", type=int, default=DEFAULT_HTTP_PORT,
                   help=f"Port used in the generated URLs. Default: {DEFAULT_HTTP_PORT}.")
    c.add_argument("-f", "--file", default="linpeas.sh",
                   help="Filename used in the examples. Default: linpeas.sh.")
    c.add_argument("--os", dest="os_filter", choices=("all", "linux", "windows"),
                   default="all", help="Restrict to one target OS. Default: all.")
    c.add_argument("--direction", choices=("all", "download", "exfil"), default="all",
                   help="download = tools onto target, exfil = loot back. Default: all.")

    # ── smb ──────────────────────────────────────────────────────────────────
    m = sub.add_parser("smb", help="Print the exact impacket-smbserver invocation.",
                       description="Detects impacket and prints authenticated + "
                                   "anonymous smbserver commands.")
    m.add_argument("-r", "--root", default=default_root(),
                   help="Directory to share. Default: the toolkit dir.")
    m.add_argument("-s", "--share", default=DEFAULT_SMB_SHARE,
                   help=f"Share name. Default: {DEFAULT_SMB_SHARE}.")
    m.add_argument("--auth", metavar="USER:PASS", default="m:m",
                   help="Credentials for the authenticated invocation. Default: m:m.")

    # ── inventory ────────────────────────────────────────────────────────────
    i = sub.add_parser("inventory", help="Check the toolkit dir for the standard payload set.",
                       description="Reports present/missing payloads with source URLs.")
    i.add_argument("-r", "--root", default=default_root(),
                   help="Toolkit dir to check. Default: $MARKSERVE_ROOT or ~/toolkit.")
    i.add_argument("--os", dest="os_filter", choices=("all", "linux", "windows"),
                   default="all", help="Only payloads for one target OS. Default: all.")

    # ── log ──────────────────────────────────────────────────────────────────
    lg = sub.add_parser("log", help="Show the recorded transfer log.",
                        description="Replays the transfer log so the exam report can cite "
                                    "exactly when each tool landed on each host.")
    lg.add_argument("--file", dest="logfile", default=default_logfile(),
                    help=f"Log file. Default: {default_logfile()}.")
    lg.add_argument("--tail", type=int, default=50, help="Show the last N entries. Default: 50.")
    lg.add_argument("--client", default="", help="Filter by client IP.")

    # ── lhost ────────────────────────────────────────────────────────────────
    sub.add_parser("lhost", help="Show detected interfaces and the chosen LHOST.",
                   description="Interface/IP discovery — no value is ever hardcoded.")

    return p


def cmd_lhost(args) -> int:
    from .netinfo import detect_lhost, local_candidates
    ip, how = detect_lhost(args.lhost)
    d.section("LHOST DETECTION")
    cands = local_candidates()
    if cands:
        rows = [[d.WHT(name), ip_] for name, ip_ in cands]
        d.table(rows, ["interface", "address"])
        print()
    else:
        d.warn("no interfaces enumerated (no `ip`/`ifconfig` on this host)")
    d.kv("chosen", f"{d.GRN(ip)}  {d.DIM('(' + how + ')')}")
    if how == "fallback":
        d.warn("fell back to loopback — pass --lhost explicitly")
    return 0


def cmd_log(args) -> int:
    from .translog import read_log
    records = read_log(args.logfile)
    d.section("TRANSFER LOG")
    d.kv("file", args.logfile)
    if args.client:
        records = [r for r in records if r.client == args.client]
    if not records:
        d.info("no transfers recorded yet")
        return 0
    tail = records[-args.tail:] if args.tail > 0 else records
    rows = [[d.DIM(r.when), r.proto, r.direction, d.WHT(r.client),
             r.path, str(r.size), r.status] for r in tail]
    print()
    d.table(rows, ["when", "proto", "dir", "client", "path", "bytes", "status"])
    print(f"\n  {d.DIM(f'{len(records)} record(s) total')}")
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

    from .netinfo import detect_lhost
    lhost, how = detect_lhost(args.lhost)

    if args.command == "lhost":
        return cmd_lhost(args)

    if args.command == "serve":
        cfg = ServeConfig(
            root=args.root,
            bind=args.bind,
            port=args.port,
            lhost=lhost,
            upload_dir=args.upload_dir or (default_upload_dir() if args.upload else ""),
            allow_upload=args.upload,
            logfile="" if args.no_log else args.logfile,
            tftp=args.tftp,
            tftp_port=args.tftp_port,
            tftp_write=args.tftp_write,
            exam=args.exam,
        )
        cfg.username, cfg.password = _split_auth(args.auth)
        if how != "explicit":
            d.info(f"LHOST auto-detected: {d.GRN(lhost)} ({how}) — override with --lhost")
        from .runner import run_serve
        return run_serve(cfg, duration=args.duration)

    if args.command == "cheatsheet":
        from .cheatsheet import print_cheatsheet
        print_cheatsheet(lhost, args.port, args.file,
                         os_filter=args.os_filter, direction=args.direction,
                         exam=args.exam)
        return 0

    if args.command == "smb":
        from .smb import print_smb
        user, pwd = _split_auth(args.auth)
        print_smb(lhost, args.share, args.root, user, pwd, exam=args.exam)
        return 0

    if args.command == "inventory":
        from .inventory import print_report, scan
        print_report(scan(args.root), exam=args.exam, os_filter=args.os_filter)
        return 0

    if args.command == "log":
        return cmd_log(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
