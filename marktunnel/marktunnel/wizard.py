"""Interactive guided mode.

Hard rule: the wizard is a convenience, never the only path. If stdin is not a
TTY, or --auto was passed, every prompt falls back to its default and the whole
flow runs start-to-finish unattended.
"""
from __future__ import annotations

import sys

from . import socks, staging
from .commands import _port_list, cmd_verify
from .constants import VERIFY_PORTS
from .display import (
    DIM, GRN, WHT, YEL,
    cmd_block, fail, info, kv, ok, paired_block, section, sub, table, warn,
)
from .models import State
from .netinfo import guess_subnet_from, is_ipv4, normalise_subnet
from .techniques import build_plan, recommend


def interactive() -> bool:
    """Can we actually prompt the user?"""
    try:
        return sys.stdin is not None and sys.stdin.isatty()
    except Exception:
        return False


def ask(prompt: str, default: str = "", allow: tuple = (), auto: bool = False) -> str:
    """Prompt with a default. Returns the default unattended."""
    shown = f"  {DIM('>')} {prompt}"
    if default:
        shown += f" {DIM('[' + default + ']')}"
    shown += " > "

    if auto or not interactive():
        if not auto:
            print(shown + DIM(f"{default}   (non-interactive, using default)"))
        return default

    while True:
        try:
            raw = input(shown).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return default
        if not raw:
            return default
        if allow and raw.lower() not in allow:
            warn(f"choose one of: {', '.join(allow)}")
            continue
        return raw


def ask_yes(prompt: str, default: bool = False, auto: bool = False) -> bool:
    d = "y" if default else "n"
    return ask(prompt, d, ("y", "n", "yes", "no"), auto).lower().startswith("y")


def run_wizard(args, state: State) -> int:
    auto = state.auto or not interactive()

    section("MARKTUNNEL WIZARD")
    if auto:
        info("non-interactive mode — using defaults for every prompt")

    # ── 1. LHOST
    sub("1/5  ATTACKER")
    kv("detected", f"{WHT(state.lhost)}  {DIM(args._lhost_note)}")
    state.lhost = ask("LHOST (your VPN/tun0 IP)", state.lhost, auto=auto)
    state.lport = ask("local SOCKS port", state.lport, auto=auto)
    if not is_ipv4(state.lhost):
        warn(f"LHOST {state.lhost!r} is not an IPv4 address — commands will still "
             "print, but check it before you paste them")

    # ── 2. pivot + internal subnet
    sub("2/5  PIVOT")
    state.pivot = ask("pivot host (the box you already own)", state.pivot, auto=auto)
    default_subnet = state.subnet or (guess_subnet_from(args.pivot_inner)
                                      if args.pivot_inner else "")
    raw_subnet = ask("internal subnet discovered on the pivot (e.g. 172.16.5.0/24)",
                     default_subnet, auto=auto)
    state.subnet = normalise_subnet(raw_subnet) if raw_subnet else ""
    if raw_subnet and not state.subnet:
        warn(f"{raw_subnet!r} is not a valid subnet — falling back to a placeholder")

    # ── 3. situation → recommendation
    sub("3/5  SITUATION")
    has_ssh = ask_yes("do you have SSH credentials on the pivot?",
                      False, auto=auto)
    os_hint = ask("pivot OS", "linux", ("linux", "windows", "l", "w"), auto=auto)
    need = ask("do you need the whole subnet or one port?",
               "subnet", ("subnet", "port", "s", "p"), auto=auto)
    need = "port" if need.lower().startswith("p") else "subnet"

    picks = recommend(has_ssh, os_hint, need)
    print()
    ok("recommended, best first: " + ", ".join(WHT(p) for p in picks))

    # ── 4. staging check
    sub("4/5  STAGING")
    results, root, cands = staging.scan(state.payload_dir)
    if root is None:
        warn("no payload directory found — " + ", ".join(str(c) for c in cands[:3]))
    else:
        ok(f"payload dir: {root}")
    needed_tools = {"chisel-socks": "chisel", "chisel-forward": "chisel",
                    "ligolo": "ligolo-ng", "plink": "plink"}
    for key in picks:
        tool = needed_tools.get(key)
        if not tool:
            continue
        builds = [r for r in results if r.tool == tool]
        have = [r for r in builds if r.present]
        if have:
            ok(f"{tool}: {len(have)}/{len(builds)} build(s) staged")
        else:
            warn(f"{tool}: NOT staged — you will need it for '{key}'. "
                 f"{builds[0].url if builds else ''}")

    # ── 5. the commands
    sub("5/5  COMMANDS")
    techs = build_plan(
        lhost=state.lhost, socks_port=state.lport, subnet=state.subnet,
        pivot=state.pivot, chisel_port=args.chisel_port,
        ligolo_port=args.ligolo_port, ssh_user=args.ssh_user,
        fwd_port=args.forward_port, only=",".join(picks),
    )
    order = {k: i for i, k in enumerate(picks)}
    techs.sort(key=lambda t: order.get(t.key, 99))
    for t in techs:
        paired_block(t, show_notes=not state.exam)

    cmd_block("wire up proxychains", [
        f"marktunnel proxychains --port {state.lport} --write",
    ])

    # ── verification
    section("VERIFY")
    if not ask_yes("verify the tunnel now? (it must already be running)",
                   False, auto=auto):
        info("skipped. When the tunnel is up, run:")
        cmd_block("", [
            f"marktunnel verify --port {state.lport} --sweep "
            f"{state.subnet or 'INTERNAL/24'}",
        ])
        return 0

    alive, msg = socks.proxy_alive("127.0.0.1", int(state.lport), timeout=3.0)
    if not alive:
        fail(msg)
        info("bring the tunnel up, then re-run: "
             f"marktunnel verify --port {state.lport} --sweep "
             f"{state.subnet or 'INTERNAL/24'}")
        return 1
    ok(msg)

    args.proxy_host = "127.0.0.1"
    args.target_host = ""
    args.target_port = ""
    args.sweep = state.subnet
    args.ports = args.ports or ",".join(str(p) for p in VERIFY_PORTS)
    return cmd_verify(args, state)
