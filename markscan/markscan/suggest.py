"""Map discovered services onto ranked next commands.

markscan suggests; it never runs an attack. Every command here is something the
operator reads, understands and pastes deliberately.
"""
from __future__ import annotations

from . import display as d
from .constants import (AD_PORTS, HTTP_PORTS, HTTP_SERVICES, RANK_COLOR,
                        RANK_LABEL, SERVICE_TO_KEY, TLS_PORTS, render)
from .models import Action, Host
from .playbook import AD_PLAYBOOK, HOST_LEVEL, PLAYBOOK


def playbook_key(port_number: int, service: str) -> int:
    """Which playbook entry covers this port?

    Standard port wins; otherwise fall back to the nmap service name so a
    web app on 8443 or SMB on a forwarded port still gets the right advice.
    """
    if port_number in PLAYBOOK:
        return port_number
    svc = (service or "").lower().strip()
    if svc in SERVICE_TO_KEY:
        return SERVICE_TO_KEY[svc]
    if svc in HTTP_SERVICES or "http" in svc:
        return 443 if port_number in TLS_PORTS else 80
    if port_number in HTTP_PORTS:
        return 443 if port_number in TLS_PORTS else 80
    return 0


def url_for(host: Host, port_number: int, service: str) -> str:
    scheme = "https" if (port_number in TLS_PORTS or "ssl" in (service or "").lower()
                         or "https" in (service or "").lower()) else "http"
    name = host.hostnames[0] if host.hostnames else host.address
    default = 443 if scheme == "https" else 80
    if port_number == default:
        return f"{scheme}://{name}/"
    return f"{scheme}://{name}:{port_number}/"


def guess_domain(host: Host) -> str:
    """Derive the AD/DNS domain from hostnames, never hardcode one."""
    for hn in host.hostnames:
        if "." in hn:
            return hn.split(".", 1)[1]
    for p in host.open_ports:
        for out in p.scripts.values():
            low = out.lower()
            for token in ("domain:", "domain_name:", "dns_domain_name:"):
                if token in low:
                    idx = low.index(token) + len(token)
                    val = out[idx:].strip().split()[0].strip(",;")
                    if "." in val:
                        return val
    return ""


def is_dc(host: Host) -> bool:
    open_nums = {p.number for p in host.open_ports}
    return 88 in open_nums and bool(open_nums & {389, 636, 3268})


def suggest(host: Host, lhost: str = "", domain: str = "",
            exam: bool = False) -> list[Action]:
    """Build the ranked action list for one host."""
    dom = domain or guess_domain(host)
    actions: list[Action] = []
    seen: set[tuple] = set()

    def emit(rank, tool, label, why, cmds, port=0, service=""):
        key = (tool, label, port)
        if key in seen:
            return
        seen.add(key)
        url = url_for(host, port, service) if port else ""
        rendered = [render(c, ip=host.address, port=port, url=url,
                           lhost=lhost, domain=dom,
                           host=host.hostnames[0] if host.hostnames else host.address)
                    for c in cmds]
        actions.append(Action(rank=rank, tool=tool, label=label, why=why,
                              cmds=rendered, port=port, service=service))

    dc = is_dc(host)
    if dc:
        for rank, tool, label, why, cmds in AD_PLAYBOOK:
            emit(rank, tool, label, why, cmds, port=88, service="kerberos")

    for p in host.open_ports:
        key = playbook_key(p.number, p.service)
        entries = PLAYBOOK.get(key, [])
        if not entries:
            emit(4, "nmap", f"unidentified service on {p.number}",
                 "No playbook entry — fingerprint it before spending time.",
                 ["nmap -p {PORT} -sCV {IP}",
                  "nc -nv {IP} {PORT}",
                  "curl -sk http://{IP}:{PORT}/ | head -20"],
                 port=p.number, service=p.service)
            continue
        for rank, tool, label, why, cmds in entries:
            # On a DC the AD playbook already covers Kerberos/LDAP at rank 1.
            if dc and key in AD_PORTS and rank == 1:
                rank = 2
            emit(rank, tool, label, why, cmds, port=p.number, service=p.service)

    if not exam:
        for rank, tool, label, why, cmds in HOST_LEVEL:
            emit(rank, tool, label, why, cmds)

    if host.open_ports:
        emit(3, "loot", "record what you found",
             "Keep the findings store current so the report writes itself.",
             ["# markscan writes open ports to ~/loot/{IP}.json automatically"])

    actions.sort(key=lambda a: (a.rank, a.port, a.tool))
    return actions


def print_suggestions(host: Host, actions: list[Action], exam: bool = False,
                      max_rank: int = 5) -> None:
    d.section(f"NEXT COMMANDS — {host.address}"
              + (f" ({host.hostnames[0]})" if host.hostnames else ""))

    shown = [a for a in actions if a.rank <= max_rank]
    if not shown:
        d.info("no open ports to act on — re-scan with --full before concluding "
               "the host is dead")
        return

    if is_dc(host):
        print(f"  {d.RED('[DC]')} kerberos + ldap + smb → treat this as the domain controller")

    current = None
    for a in shown:
        if a.rank != current:
            current = a.rank
            label = RANK_LABEL.get(a.rank, str(a.rank))
            print(f"\n  {d._c('▍ ' + label, RANK_COLOR.get(a.rank, '0'))}")
        where = f"{a.port}/{a.service}" if a.port else "host"
        print(f"\n  {d.WHT(a.label)}  {d.DIM('[' + a.tool + ' · ' + where + ']')}")
        if not exam:
            print(f"    {d.DIM(a.why)}")
        for c in a.cmds if not exam else a.cmds[:2]:
            if c.startswith("#"):
                print(f"      {d.DIM(c)}")
            else:
                print(f"    {d.DIM('$')} {c}")
    print()


def attack_board(host: Host, actions: list[Action]) -> None:
    """Compact per-host summary: what is open, and the single first move."""
    d.section(f"ATTACK BOARD — {host.address}")
    if host.hostnames:
        d.kv("names", ", ".join(host.hostnames))
    if host.os_guess:
        d.kv("os", host.os_guess)
    d.kv("open", f"{len(host.open_ports)} port(s)")
    if is_dc(host):
        d.kv("role", d.RED("domain controller"))
    print()

    rows = []
    first_by_port: dict[int, Action] = {}
    for a in actions:
        if a.port and a.port not in first_by_port:
            first_by_port[a.port] = a
    for p in sorted(host.open_ports, key=lambda x: x.number):
        a = first_by_port.get(p.number)
        move = a.cmds[0] if a and a.cmds else "nmap -p {} -sCV {}".format(p.number, host.address)
        rank = a.rank if a else 4
        rows.append([
            d._c(str(p.number), RANK_COLOR.get(rank, "0")),
            p.service or "?",
            (p.banner or "")[:38] or d.DIM("-"),
            move[:70],
        ])
    d.table(rows, ["port", "service", "version", "first move"])
    print()
