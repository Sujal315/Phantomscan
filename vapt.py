#!/usr/bin/env python3
# =============================================================================
#  PhantomScan v1.0.0 — Professional Web Application VAPT Framework
#  Usage: python vapt.py --target https://example.com --output report.html
#  ⚠  FOR AUTHORIZED TESTING ONLY — ILLEGAL USE IS STRICTLY PROHIBITED
# =============================================================================

import argparse
import datetime
import os
import sys
import warnings

# Silence urllib3 SSL warnings for self-signed certs (intentional in VAPT)
warnings.filterwarnings("ignore", category=Warning)
try:
    import urllib3
    urllib3.disable_warnings()
except ImportError:
    pass

# Ensure project root is on path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rich.console import Console
from rich.panel   import Panel
from rich         import box

from modules.logger   import (
    console, print_banner, print_phase_banner, print_section,
    print_summary_table, log_info, log_success, log_warning, log_error,
    setup_file_logger,
)
from modules.utils    import normalize_url, extract_domain
from modules.recon    import run_recon
from modules.enum     import run_enum
from modules.vulns    import run_vulns, calculate_risk_score
from modules.reporter import generate_report
from config           import TOOL_NAME, TOOL_VERSION


# ── CLI Argument Parser ───────────────────────────────────────────────────────
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="vapt.py",
        description=(
            f"{TOOL_NAME} v{TOOL_VERSION} — Professional Web Application VAPT Framework\n"
            "  ⚠  For authorized security testing only."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python vapt.py --target https://example.com
  python vapt.py --target https://example.com --output reports/example.html
  python vapt.py --target https://example.com --phase recon
  python vapt.py --target https://example.com --timeout 15 --threads 20
  python vapt.py --ai
        """,
    )

    parser.add_argument(
        "--target", "-t",
        required=True,
        metavar="URL",
        help="Target URL or domain (e.g. https://example.com or example.com)",
    )
    parser.add_argument(
        "--output", "-o",
        default="reports/report.html",
        metavar="FILE",
        help="Output HTML report path (default: reports/report.html)",
    )
    parser.add_argument(
        "--phase", "-p",
        choices=["recon", "enum", "vulns", "all"],
        default="all",
        metavar="PHASE",
        help="Run a specific phase: recon | enum | vulns | all (default: all)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        metavar="SEC",
        help="HTTP request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=10,
        metavar="N",
        help="Number of concurrent threads (default: 10)",
    )
    parser.add_argument(
        "--log-file",
        default=None,
        metavar="FILE",
        help="Write scan log to a file (optional)",
    )
    parser.add_argument(
        "--ai",
        action="store_true",
        help="Launch the interactive AI Assistant shell",
    )
    parser.add_argument(
        "--version", "-v",
        action="version",
        version=f"{TOOL_NAME} v{TOOL_VERSION}",
    )
    return parser.parse_args()


# ── Main Orchestrator ─────────────────────────────────────────────────────────
def main():
    args      = parse_args()
    scan_start = datetime.datetime.now()

    # ── Banner ────────────────────────────────────────────────────────────────
    print_banner()

    # ── Setup logging ─────────────────────────────────────────────────────────
    logger = setup_file_logger(args.log_file)

    # ── Normalize target ──────────────────────────────────────────────────────
    target_url = normalize_url(args.target)
    domain     = extract_domain(target_url)

    # ── Pre-scan info panel ───────────────────────────────────────────────────
    console.print(
        Panel.fit(
            f"[bold cyan]Target  :[/bold cyan] [white]{target_url}[/white]\n"
            f"[bold cyan]Domain  :[/bold cyan] [white]{domain}[/white]\n"
            f"[bold cyan]Output  :[/bold cyan] [white]{os.path.abspath(args.output)}[/white]\n"
            f"[bold cyan]Phase   :[/bold cyan] [white]{args.phase.upper()}[/white]\n"
            f"[bold cyan]Timeout :[/bold cyan] [white]{args.timeout}s[/white]  "
            f"[bold cyan]Threads :[/bold cyan] [white]{args.threads}[/white]\n"
            f"[bold cyan]Started :[/bold cyan] [white]{scan_start.strftime('%Y-%m-%d %H:%M:%S')}[/white]",
            title="[bold magenta]⚡ Scan Configuration[/bold magenta]",
            border_style="magenta",
            box=box.ROUNDED,
        )
    )

    # ── Empty data containers ─────────────────────────────────────────────────
    recon_data = {"domain": domain, "base_url": target_url,
                  "whois": {}, "dns": {}, "subdomains": [],
                  "http_headers": {}, "technologies": [], "ssl_info": {},
                  "server_info": {}}
    enum_data  = {"open_ports": [], "found_dirs": [], "parameters": [],
                  "crawled_pages": [], "login_forms": []}
    findings   = []

    # ── Phase 1: Recon ────────────────────────────────────────────────────────
    if args.phase in ("recon", "all"):
        try:
            recon_data = run_recon(target_url, timeout=args.timeout)
            if args.log_file:
                logger.info(f"Recon complete for {target_url}")
        except KeyboardInterrupt:
            log_warning("Recon interrupted by user — continuing to next phase")
        except Exception as e:
            log_error(f"Recon phase error: {e}")

    # ── Phase 2: Enumeration ──────────────────────────────────────────────────
    if args.phase in ("enum", "all"):
        try:
            enum_data = run_enum(target_url, timeout=args.timeout)
            if args.log_file:
                logger.info(f"Enumeration complete for {target_url}")
        except KeyboardInterrupt:
            log_warning("Enumeration interrupted by user — continuing to next phase")
        except Exception as e:
            log_error(f"Enumeration phase error: {e}")

    # ── Phase 3: Vulnerability Checks ────────────────────────────────────────
    if args.phase in ("vulns", "all"):
        try:
            findings = run_vulns(
                target_url,
                recon_data=recon_data,
                enum_data=enum_data,
                timeout=args.timeout,
            )
            if args.log_file:
                logger.info(f"Vuln scan complete — {len(findings)} findings")
        except KeyboardInterrupt:
            log_warning("Vulnerability scan interrupted by user")
        except Exception as e:
            log_error(f"Vulnerability phase error: {e}")

    # ── Risk Score ────────────────────────────────────────────────────────────
    risk = calculate_risk_score(findings)

    # ── Terminal Summary ──────────────────────────────────────────────────────
    print_summary_table(findings)

    risk_colors = {
        "Critical": "bold white on red",
        "High":     "bold red",
        "Medium":   "bold yellow",
        "Low":      "bold cyan",
    }
    rcolor = risk_colors.get(risk["level"], "bold white")
    c = risk["counts"]
    console.print(
        Panel(
            f"[bold]Risk Score :[/bold]  [{rcolor}]{risk['score']}/100 — {risk['level'].upper()} RISK[/{rcolor}]\n\n"
            f"  [bold red]Critical[/bold red] {c['Critical']:>4}    "
            f"[bold red]High[/bold red]     {c['High']:>4}    "
            f"[bold yellow]Medium[/bold yellow]   {c['Medium']:>4}    "
            f"[bold cyan]Low[/bold cyan]      {c['Low']:>4}    "
            f"[dim]Info   {c['Info']:>4}[/dim]",
            title="[bold]📊 Risk Summary[/bold]",
            border_style="magenta",
            box=box.ROUNDED,
        )
    )

    # ── Generate Report ───────────────────────────────────────────────────────
    try:
        report_path = generate_report(
            target_url  = target_url,
            recon_data  = recon_data,
            enum_data   = enum_data,
            findings    = findings,
            risk_score  = risk,
            output_path = args.output,
            scan_start  = scan_start,
        )
        scan_end   = datetime.datetime.now()
        total_secs = int((scan_end - scan_start).total_seconds())
        mins, sec  = divmod(total_secs, 60)

        console.print()
        console.print(
            Panel.fit(
                f"[bold green]✔  Report saved to:[/bold green] [white]{os.path.abspath(report_path)}[/white]\n"
                f"[bold green]✔  Findings      :[/bold green] [white]{len(findings)} total[/white]\n"
                f"[bold green]✔  Scan duration :[/bold green] [white]{mins}m {sec}s[/white]\n"
                f"[bold green]✔  Completed     :[/bold green] [white]{scan_end.strftime('%Y-%m-%d %H:%M:%S')}[/white]",
                title="[bold green]✅ Scan Complete[/bold green]",
                border_style="green",
                box=box.ROUNDED,
            )
        )
        if args.log_file:
            logger.info(f"Report generated: {report_path}")

    except Exception as e:
        log_error(f"Report generation failed: {e}")
        sys.exit(1)


# ── Entrypoint ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    # Handle the --ai argument right out of the gate for speed
    if "--ai" in sys.argv:
        try:
            import ai
            sys.exit(ai.main())
        except ImportError as e:
            print(f"Error loading AI module: {e}")
            sys.exit(1)
        except KeyboardInterrupt:
            print("\n\n[bold yellow]⚠  AI shell aborted by user (Ctrl+C)[/bold yellow]")
            sys.exit(0)

    try:
        main()
    except KeyboardInterrupt:
        console.print("\n\n[bold yellow]⚠  Scan aborted by user (Ctrl+C)[/bold yellow]")
        sys.exit(0)
