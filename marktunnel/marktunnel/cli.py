"""marktunnel CLI — argparse wiring, LHOST auto-detection, loot integration."""
from __future__ import annotations

import argparse
import os
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# optional loot module — gracefully absent if not installed (markpeas convention)
try:
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
    from loot.loot import Loot as _Loot
    _LOOT_AVAILABLE = True
except ImportError:
    _LOOT_AVAILABLE = False
    _Loot = None

from . import display
from .commands import cmd_ifaces, cmd_plan, cmd_proxychains, cmd_stage, cmd_verify
from .constants import (
    DEFAULT_CHISEL_PORT, DEFAULT_LIGOLO_PORT, DEFAULT_LPORT,
    DEFAULT_THREADS, DEFAULT_TIMEOUT, VERSION,
)
from .models import State
from .netinfo import detect_lhost, normalise_subnet
from .techniques import technique_keys
from .wizard import interactive, run_wizard


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--lhost", default="", help="your VPN IP (default: auto-detected tun0/tap0)")
    p.add_argument("--port", "--lport", dest="port", default=DEFAULT_LPORT,
                   help=f"local SOCKS port. Default: {DEFAULT_LPORT}.")
    p.add_argument("--pivot", default="", help="the pivot host you already own")
    p.add_argument("--subnet", default="", help="discovered internal subnet, e.g. 172.16.5.0/24")
    p.add_argument("--target", default="", help="target key for the loot file")
    p.add_argument("--payload-dir", default="", help="where pivot binaries live. Default: ~/toolkit")
    p.add_argument("--exam", action="store_true", help="terse exam-mode output")
    p.add_argument("--auto", action="store_true", help="never prompt; use defaults for everything")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    p.add_argument("--no-banner", action="store_true", help="suppress the banner")
    p.add_argument("--wizard", action="store_true", help="interactive guided mode")


def _add_plan_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--chisel-port", default=DEFAULT_CHISEL_PORT,
                   help=f"chisel server port on the attacker. Default: {DEFAULT_CHISEL_PORT}.")
    p.add_argument("--ligolo-port", default=DEFAULT_LIGOLO_PORT,
                   help=f"ligolo-ng proxy port. Default: {DEFAULT_LIGOLO_PORT}.")
    p.add_argument("--ssh-user", default="USER", help="username for the ssh/plink examples")
    p.add_argument("--forward-port", default="445",
                   help="internal port used in single-port forward examples. Default: 445.")
    p.add_argument("--only", default="",
                   help="comma-separated technique keys: " + ", ".join(technique_keys()))


def _add_verify_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--proxy-host", default="127.0.0.1", help="SOCKS proxy host. Default: 127.0.0.1.")
    p.add_argument("--target-host", "--through", dest="target_host", default="",
                   help="single host to connect to through the proxy")
    p.add_argument("--target-port", default="", help="port for --target-host. Default: 445.")
    p.add_argument("--sweep", default="", help="CIDR to sweep through the proxy, e.g. 172.16.5.0/24")
    p.add_argument("--ports", default="",
                   help="comma/range port list. Default: a common-services set.")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                   help=f"per-connect timeout seconds. Default: {DEFAULT_TIMEOUT}.")
    p.add_argument("--threads", type=int, default=DEFAULT_THREADS,
                   help=f"concurrent probes. Default: {DEFAULT_THREADS}.")
    p.add_argument("--max-hosts", type=int, default=1024, help="cap on hosts swept. Default: 1024.")
    p.add_argument("--socks-user", default="", help="SOCKS5 username, if the proxy needs auth")
    p.add_argument("--socks-pass", default="", help="SOCKS5 password")
    p.add_argument("--banner", action="store_true", help="grab a banner from open ports")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="marktunnel",
        description="Pivoting / tunnelling orchestrator for OSCP-style AD sets. "
                    "Emits paired attacker/target commands for chisel, ligolo-ng, "
                    "ssh, plink and sshuttle; writes proxychains config; and proves "
                    "the tunnel actually forwards traffic.",
        epilog="examples:\n"
               "  marktunnel plan --subnet 172.16.5.0/24 --pivot 10.10.1.7\n"
               "  marktunnel proxychains --port 1080 --write\n"
               "  marktunnel verify --port 1080 --sweep 172.16.5.0/24\n"
               "  marktunnel wizard --auto\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"marktunnel {VERSION}")
    _add_common(parser)
    _add_plan_opts(parser)
    _add_verify_opts(parser)

    subs = parser.add_subparsers(dest="command", metavar="COMMAND")

    p = subs.add_parser("plan", help="print paired attacker/target pivot commands",
                        description="Emit every pivot technique as a labelled "
                                    "ATTACKER / TARGET command pair, LHOST pre-filled.")
    _add_common(p); _add_plan_opts(p)

    p = subs.add_parser("proxychains", help="generate / validate proxychains4.conf",
                        description="Detect the real proxychains config path, show a "
                                    "unified diff, and write it only when told to.")
    _add_common(p)
    p.add_argument("--config", default="", help="explicit config path to target")
    p.add_argument("--proxy-host", default="127.0.0.1", help="proxy host. Default: 127.0.0.1.")
    p.add_argument("--proxy-type", default="socks5", choices=("socks5", "socks4", "http"),
                   help="proxy type. Default: socks5.")
    p.add_argument("--add", action="append", default=[], metavar="TYPE:HOST:PORT",
                   help="append another proxy to the chain (repeatable)")
    p.add_argument("--dynamic", action="store_true",
                   help="use dynamic_chain instead of strict_chain")
    p.add_argument("--proxy-dns", action="store_true", help="enable proxy_dns")
    p.add_argument("--check", action="store_true", help="validate the existing file only")
    p.add_argument("--write", action="store_true", help="actually write the config")
    p.add_argument("--force", action="store_true", help="overwrite an existing config (backs it up)")
    p.add_argument("--dry-run", action="store_true", help="show the diff and stop")

    p = subs.add_parser("verify", help="prove a running SOCKS tunnel forwards traffic",
                        description="SOCKS5 handshake + CONNECT through a live proxy. "
                                    "Reports open/closed/refused honestly and sweeps a "
                                    "CIDR concurrently to list live internal hosts.")
    _add_common(p); _add_verify_opts(p)

    p = subs.add_parser("stage", help="check ~/toolkit for chisel/ligolo binaries",
                        description="Report which pivot binaries are present or missing, "
                                    "with download URLs for the gaps.")
    _add_common(p)

    p = subs.add_parser("ifaces", help="show local interfaces and the chosen LHOST",
                        description="Parse ip addr / ifconfig and rank interfaces as "
                                    "LHOST candidates, preferring tun0/tap0.")
    _add_common(p)

    p = subs.add_parser("wizard", help="interactive guided mode (--auto to run unattended)",
                        description="Ask for LHOST/pivot/subnet, recommend a technique, "
                                    "print the commands, offer to verify.")
    _add_common(p); _add_plan_opts(p); _add_verify_opts(p)

    return parser


def _defaults_for(args: argparse.Namespace) -> argparse.Namespace:
    """Ensure attributes from other subparsers exist, so handlers can be shared."""
    fallbacks = {
        "chisel_port": DEFAULT_CHISEL_PORT, "ligolo_port": DEFAULT_LIGOLO_PORT,
        "ssh_user": "USER", "forward_port": "445", "only": "",
        "proxy_host": "127.0.0.1", "target_host": "", "target_port": "",
        "sweep": "", "ports": "", "timeout": DEFAULT_TIMEOUT,
        "threads": DEFAULT_THREADS, "max_hosts": 1024,
        "socks_user": "", "socks_pass": "", "banner": False,
        "pivot_inner": "",
    }
    for key, val in fallbacks.items():
        if not hasattr(args, key):
            setattr(args, key, val)
    return args


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    args = _defaults_for(args)

    display.init_color((not args.no_color) and sys.stdout.isatty())

    # ── LHOST: auto-detect, never hardcode
    note = ""
    if args.lhost:
        lhost, note = args.lhost, "(from --lhost)"
    else:
        detected, iface, err = detect_lhost()
        if detected:
            lhost, note = detected, f"(auto-detected from {iface})"
        else:
            lhost = "LHOST"
            note = f"(auto-detect failed: {err or 'no interface'} — pass --lhost)"
    args._lhost_note = note

    _loot = None
    if _LOOT_AVAILABLE and args.target:
        try:
            _loot = _Loot(args.target)
        except Exception:
            _loot = None

    state = State(
        lhost=lhost,
        lport=str(args.port),
        pivot=args.pivot,
        subnet=normalise_subnet(args.subnet) if args.subnet else "",
        target=args.target,
        exam=args.exam,
        auto=args.auto or not interactive(),
        payload_dir=args.payload_dir,
        _loot=_loot,
    )

    command = args.command or ("wizard" if args.wizard else "plan")
    if args.wizard and command != "wizard":
        command = "wizard"

    if not args.no_banner and not args.exam:
        display.banner()

    if lhost == "LHOST" and command in ("plan", "wizard"):
        display.warn(note.strip("()"))

    handlers = {
        "plan": cmd_plan,
        "proxychains": cmd_proxychains,
        "verify": cmd_verify,
        "stage": cmd_stage,
        "ifaces": cmd_ifaces,
        "wizard": run_wizard,
    }
    try:
        return handlers[command](args, state)
    except KeyboardInterrupt:
        print()
        display.warn("interrupted")
        return 130
    finally:
        if state._loot and state.hosts:
            try:
                state._loot.save()
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
