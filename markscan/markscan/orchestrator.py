"""Staged scan orchestration.

Order (matching how you'd do it by hand, but without the babysitting):
  1. host discovery              — who is actually up
  2. top-1000 TCP                — the fast picture
  3. full -p- in the BACKGROUND  — starts immediately, runs while stage 4 works
  4. -sCV on everything found    — versions and NSE output
  5. second -sCV pass            — only for ports the -p- sweep newly revealed

If nmap is missing, every stage degrades to the pure-Python connect scanner and
says so loudly, because the results are genuinely weaker (no -sV, no NSE, TCP
only).
"""
from __future__ import annotations

import os
import threading
import time

from . import display as d
from . import nmapx, tcpscan
from .models import ScanResult, StageResult


class Orchestrator:
    def __init__(self, targets: list[str], outdir: str, exam: bool = False,
                 use_nmap: bool = True, full: bool = True, script: bool = True,
                 ports_spec: str = "", workers: int = 200,
                 connect_timeout: float = 0.6, verbose: bool = False,
                 stage_timeout: float = 0.0, wait_full: bool = True):
        self.targets = targets
        self.outdir = outdir
        self.exam = exam
        self.full = full
        self.script = script
        self.ports_spec = ports_spec
        self.workers = workers
        self.connect_timeout = connect_timeout
        self.verbose = verbose
        self.stage_timeout = stage_timeout
        self.wait_full = wait_full

        self.have_nmap = bool(nmapx.nmap_path()) and use_nmap
        self.result = ScanResult(source="nmap" if self.have_nmap else "connect")
        self.stages: list[StageResult] = []

        # background -p- state, guarded because a worker thread writes it
        self._lock = threading.Lock()
        self._full_result: ScanResult | None = None
        self._full_stage: StageResult | None = None
        self._full_thread: threading.Thread | None = None

    # ── helpers ──────────────────────────────────────────────────────────────
    def _echo(self, cmd: str) -> None:
        if self.verbose or not self.exam:
            print(f"    {d.DIM('$')} {d.DIM(cmd)}")

    def _record(self, stage: StageResult) -> None:
        self.stages.append(stage)
        colour = d.GRN if stage.ok else (d.RED if stage.timed_out else d.YEL)
        d.kv(stage.name, f"{colour(stage.status)}  {d.DIM(f'{stage.duration:.1f}s')}")
        if stage.timed_out:
            d.warn(f"stage '{stage.name}' hit its timeout — results below are "
                   f"PARTIAL, not empty. Re-run with --stage-timeout larger.")

    def _timeout_for(self, stage: str) -> float | None:
        return self.stage_timeout or None

    # ── stages ───────────────────────────────────────────────────────────────
    def discovery(self) -> list[str]:
        d.section("STAGE 1 — HOST DISCOVERY")
        if not self.have_nmap:
            d.warn("nmap not found — using the pure-Python TCP-ping fallback")
            expanded: list[str] = []
            for t in self.targets:
                expanded.extend(tcpscan.expand_targets(t))
            alive = tcpscan.discover(expanded)
            if not alive:
                d.warn("no host answered a TCP probe. That is not proof they are "
                       "down — firewalls drop probes. Continuing with the named "
                       "targets anyway.")
                return expanded
            d.ok(f"{len(alive)} host(s) responded: {', '.join(alive)}")
            return alive

        stage = nmapx.run_stage("discovery", self.targets, self.outdir,
                                exam=self.exam, timeout=self._timeout_for("discovery"),
                                echo=self._echo)
        self._record(stage)
        parsed, err = nmapx.parse_xml_file(stage.xml_path)
        if err and not stage.timed_out:
            d.warn(f"discovery XML: {err}")
        alive = nmapx.hosts_up(parsed)
        if not alive:
            if stage.timed_out:
                d.warn("discovery timed out before any host replied — scanning the "
                       "named targets directly")
            else:
                d.info("no hosts replied to discovery probes — scanning the named "
                       "targets directly (ICMP/probe filtering is normal)")
            return list(self.targets)
        d.ok(f"{len(alive)} host(s) up: {', '.join(alive)}")
        return alive

    def top_scan(self, hosts: list[str]) -> None:
        d.section("STAGE 2 — TOP 1000 TCP")
        if not self.have_nmap:
            ports = tcpscan.parse_ports(self.ports_spec) or None
            for h in hosts:
                d.info(f"connect-scanning {h} "
                       f"({len(ports) if ports else len(tcpscan.TOP_PORTS)} ports, "
                       f"{self.workers} workers)")
                host = tcpscan.connect_scan(h, ports=ports, workers=self.workers,
                                            timeout=self.connect_timeout,
                                            progress=self._progress if self.verbose else None)
                self.result.add(host)
                d.ok(f"{h}: {len(host.open_ports)} open — "
                     f"{', '.join(str(p.number) for p in host.open_ports) or 'none'}")
            self.result.notes.append(
                "connect-scan fallback: no version detection, no NSE, TCP only")
            return

        extra = ["-p", self.ports_spec] if self.ports_spec else None
        stage = nmapx.run_stage("top", hosts, self.outdir, exam=self.exam,
                                timeout=self._timeout_for("top"), extra=extra,
                                echo=self._echo)
        self._record(stage)
        parsed, err = nmapx.parse_xml_file(stage.xml_path)
        if err and not stage.timed_out:
            d.warn(f"top-1000 XML: {err}")
        self.result.merge(parsed)
        self._summarise()

    def _progress(self, done: int, total: int) -> None:
        pct = int(done * 100 / max(1, total))
        print(f"\r    {d.DIM(f'{pct:3d}%  {done}/{total} ports')}", end="", flush=True)
        if done >= total:
            print()

    def start_full(self, hosts: list[str]) -> None:
        """Kick off the -p- sweep in the background and return immediately."""
        if not self.full:
            return
        d.section("STAGE 3 — FULL -p- SWEEP (background)")
        if not self.have_nmap:
            d.info("skipped: the connect-scan fallback would take too long across "
                   "65535 ports. Use --ports 1-65535 explicitly if you want it.")
            return

        def worker():
            stage = nmapx.run_stage("full", hosts, self.outdir, exam=self.exam,
                                    timeout=self._timeout_for("full") or 1800,
                                    echo=None)
            parsed, _ = nmapx.parse_xml_file(stage.xml_path)
            with self._lock:
                self._full_stage = stage
                self._full_result = parsed

        self._full_thread = threading.Thread(target=worker, daemon=True)
        self._full_thread.start()
        d.info("running in the background while stage 4 does version detection")

    def script_scan(self, hosts: list[str], ports: list[int] | None = None) -> None:
        d.section("STAGE 4 — SERVICE / SCRIPT SCAN (-sCV)")
        if not self.script:
            d.info("skipped (--no-script)")
            return
        if not self.have_nmap:
            d.warn("no nmap: version detection is unavailable. Banners grabbed by "
                   "the fallback scanner are all you get — treat service names as "
                   "guesses.")
            return

        target_ports = ports or sorted({p.number for h in self.result.hosts
                                        for p in h.open_ports})
        if not target_ports:
            d.info("no open ports to script-scan")
            return
        stage = nmapx.run_stage("script", hosts, self.outdir, ports=target_ports,
                                exam=self.exam, timeout=self._timeout_for("script"),
                                echo=self._echo)
        self._record(stage)
        parsed, err = nmapx.parse_xml_file(stage.xml_path)
        if err and not stage.timed_out:
            d.warn(f"script XML: {err}")
        self.result.merge(parsed)
        self._summarise()

    def finish_full(self, hosts: list[str]) -> None:
        if not self._full_thread:
            return
        d.section("STAGE 5 — FULL SWEEP RESULTS")
        if not self.wait_full:
            if self._full_thread.is_alive():
                d.info("-p- sweep still running in the background; XML will appear in "
                       f"{self.outdir}. Re-run 'markscan suggest --import <xml>' later.")
                return
        known_before = {(h.address, p.number)
                        for h in self.result.hosts for p in h.open_ports}
        started = time.time()
        while self._full_thread.is_alive():
            time.sleep(0.5)
            if time.time() - started > 5 and int(time.time() - started) % 30 == 0:
                d.info(f"still waiting on -p- ({int(time.time()-started)}s)")
        self._full_thread.join(timeout=1)

        with self._lock:
            stage, parsed = self._full_stage, self._full_result
        if stage is None:
            d.warn("-p- sweep produced no stage result")
            return
        self._record(stage)
        if parsed:
            self.result.merge(parsed)

        new = [(h.address, p.number) for h in self.result.hosts
               for p in h.open_ports
               if (h.address, p.number) not in known_before]
        if new:
            d.ok(f"{len(new)} port(s) only the full sweep found: "
                 + ", ".join(f"{a}:{p}" for a, p in new[:15]))
            if self.script and self.have_nmap:
                self.script_scan(hosts, ports=sorted({p for _, p in new}))
        else:
            if stage.timed_out:
                d.warn("full sweep timed out before completing — absence of new "
                       "ports here means UNKNOWN, not none")
            else:
                d.info("full sweep found nothing beyond the top 1000")

    # ── output ───────────────────────────────────────────────────────────────
    def _summarise(self) -> None:
        for h in self.result.hosts:
            if not h.open_ports:
                continue
            d.ok(f"{h.address}: " + ", ".join(
                f"{p.number}/{p.service or '?'}" for p in h.open_ports))

    def run(self) -> ScanResult:
        os.makedirs(self.outdir, exist_ok=True)
        hosts = self.discovery()
        self.top_scan(hosts)
        self.start_full(hosts)
        self.script_scan(hosts)
        self.finish_full(hosts)
        return self.result
