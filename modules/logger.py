# =============================================================================
#  PhantomScan — Logger: Colorized Rich Console Output
# =============================================================================

from rich.console import Console
from rich.theme import Theme
from rich.panel import Panel
from rich.text import Text
from rich.table import Table
from rich import box
import logging

# Custom color theme
_theme = Theme({
    "info":     "bold cyan",
    "success":  "bold green",
    "warning":  "bold yellow",
    "error":    "bold red",
    "critical": "bold white on red",
    "phase":    "bold magenta",
    "header":   "bold blue",
    "dim":      "dim white",
    "vuln.critical": "bold white on red",
    "vuln.high":     "bold red",
    "vuln.medium":   "bold yellow",
    "vuln.low":      "cyan",
    "vuln.info":     "dim white",
})

console = Console(theme=_theme)


# ── Standard Logging Bridge (for file logging) ────────────────────────────────
def setup_file_logger(log_file: str = None) -> logging.Logger:
    logger = logging.getLogger("phantomscan")
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter("[%(asctime)s] [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
    if log_file:
        fh = logging.FileHandler(log_file)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    return logger


# ── Print Helpers ─────────────────────────────────────────────────────────────
def log_info(msg: str):
    console.print(f"  [info]ℹ  {msg}[/info]")

def log_success(msg: str):
    console.print(f"  [success]✔  {msg}[/success]")

def log_warning(msg: str):
    console.print(f"  [warning]⚠  {msg}[/warning]")

def log_error(msg: str):
    console.print(f"  [error]✘  {msg}[/error]")

def log_critical(msg: str):
    console.print(f"  [critical] ☠  {msg} [/critical]")

def log_dim(msg: str):
    console.print(f"  [dim]·  {msg}[/dim]")

def log_vuln(severity: str, title: str, detail: str = ""):
    sev_key = f"vuln.{severity.lower()}"
    icons = {"critical": "☠", "high": "✘", "medium": "⚠", "low": "ℹ", "info": "·"}
    icon  = icons.get(severity.lower(), "·")
    console.print(f"  [{sev_key}]{icon} [{severity.upper()}] {title}[/{sev_key}]")
    if detail:
        console.print(f"      [dim]↳ {detail}[/dim]")


def print_phase_banner(phase_num: int, phase_name: str):
    console.print()
    console.rule(
        f"[phase] PHASE {phase_num} — {phase_name} [/phase]",
        style="magenta"
    )
    console.print()


def print_section(title: str):
    console.print(f"\n  [header]┌─ {title} ─┐[/header]")


def print_banner():
    banner = r"""
  ██████╗ ██╗  ██╗ █████╗ ███╗   ██╗████████╗ ██████╗ ███╗   ███╗
  ██╔══██╗██║  ██║██╔══██╗████╗  ██║╚══██╔══╝██╔═══██╗████╗ ████║
  ██████╔╝███████║███████║██╔██╗ ██║   ██║   ██║   ██║██╔████╔██║
  ██╔═══╝ ██╔══██║██╔══██║██║╚██╗██║   ██║   ██║   ██║██║╚██╔╝██║
  ██║     ██║  ██║██║  ██║██║ ╚████║   ██║   ╚██████╔╝██║ ╚═╝ ██║
  ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝    ╚═════╝ ╚═╝     ╚═╝

  ███████╗ ██████╗ █████╗ ███╗   ██╗
  ██╔════╝██╔════╝██╔══██╗████╗  ██║
  ███████╗██║     ███████║██╔██╗ ██║
  ╚════██║██║     ██╔══██║██║╚██╗██║
  ███████║╚██████╗██║  ██║██║ ╚████║
  ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
"""
    console.print(f"[bold magenta]{banner}[/bold magenta]")
    console.print(
        "  [bold cyan]PhantomScan v1.0.0[/bold cyan]  [dim]|[/dim]  "
        "[dim]Professional Web Application VAPT Framework[/dim]"
    )
    console.print(
        "  [bold red]⚠  FOR AUTHORIZED TESTING ONLY — ILLEGAL USE IS STRICTLY PROHIBITED ⚠[/bold red]"
    )
    console.print()


def print_summary_table(findings: list):
    """Print a final summary table of all findings."""
    if not findings:
        log_success("No vulnerabilities found!")
        return

    table = Table(
        title="[bold]Vulnerability Summary[/bold]",
        box=box.ROUNDED,
        border_style="magenta",
        show_lines=True,
        header_style="bold cyan",
    )
    table.add_column("#",         style="dim",        width=4)
    table.add_column("Severity",  style="bold",       width=10)
    table.add_column("Category",  style="cyan",       width=18)
    table.add_column("Title",     style="white",      width=45)
    table.add_column("Evidence",  style="dim",        width=40)

    sev_colors = {
        "Critical": "bold white on red",
        "High":     "bold red",
        "Medium":   "bold yellow",
        "Low":      "cyan",
        "Info":     "dim white",
    }

    for i, f in enumerate(findings, 1):
        sev   = f.get("severity", "Info")
        color = sev_colors.get(sev, "white")
        table.add_row(
            str(i),
            f"[{color}]{sev}[/{color}]",
            f.get("category", ""),
            f.get("title", ""),
            (f.get("evidence", "") or "")[:38],
        )

    console.print()
    console.print(table)
    console.print()


def severity_color(severity: str) -> str:
    """Return rich markup color tag for a severity level."""
    colors = {
        "Critical": "bold white on red",
        "High":     "bold red",
        "Medium":   "bold yellow",
        "Low":      "cyan",
        "Info":     "dim white",
    }
    return colors.get(severity, "white")
