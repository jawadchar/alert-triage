"""
CLI entrypoint: fetch Microsoft Defender XDR incidents and display a formatted queue.
Pairs with main.py — use this to find incidents, then main.py to deep-triage one.
"""

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from rich import box
from rich.console import Console
from rich.table import Table

load_dotenv()

from incident_fetcher import fetch_incidents

console = Console()

_SEVERITY_STYLE = {
    "Critical": "bold bright_red",
    "High": "red",
    "Medium": "yellow",
    "Low": "green",
    "Informational": "dim",
}

_STATUS_STYLE = {
    "Active": "bold white",
    "InProgress": "cyan",
    "Resolved": "dim green",
    "Redirected": "dim",
}


def _fmt_time(iso: str | None) -> str:
    """Format ISO timestamp to a readable UTC string."""
    if not iso:
        return "—"
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return iso


def build_table(incidents: list[dict]) -> Table:
    """Build a rich Table from a normalized incident list."""
    table = Table(
        title=f"Defender XDR Incidents  ({len(incidents)} total)",
        box=box.ROUNDED,
        show_lines=True,
        highlight=True,
        title_style="bold blue",
    )

    table.add_column("#", style="dim", width=4, justify="right")
    table.add_column("ID", style="bold", width=8)
    table.add_column("Title", min_width=32)
    table.add_column("Severity", width=12)
    table.add_column("Status", width=11)
    table.add_column("Alerts", width=7, justify="right")
    table.add_column("Created (UTC)", width=17)
    table.add_column("Assigned To", min_width=16)

    for idx, inc in enumerate(incidents, 1):
        severity = inc.get("severity", "Unknown")
        status = inc.get("status", "Unknown")
        assigned = inc.get("assignedTo") or "[dim]Unassigned[/]"

        table.add_row(
            str(idx),
            str(inc.get("incidentId", "")),
            inc.get("displayName", ""),
            f"[{_SEVERITY_STYLE.get(severity, '')}]{severity}[/]",
            f"[{_STATUS_STYLE.get(status, '')}]{status}[/]",
            str(inc.get("alertCount", 0)),
            _fmt_time(inc.get("createdTime")),
            assigned,
        )

    return table


def save_output(incidents: list[dict], output_dir: Path) -> Path:
    """Save incidents to a timestamped JSON file, stripping internal _raw fields."""
    output_dir.mkdir(exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_file = output_dir / f"incidents_{ts}.json"

    clean = [{k: v for k, v in i.items() if k not in ("_raw", "_fetchedAt")} for i in incidents]
    out_file.write_text(json.dumps(clean, indent=2, default=str), encoding="utf-8")
    return out_file


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Fetch and display Defender XDR incidents",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python triage_runner.py
  python triage_runner.py --severity High Critical --status Active
  python triage_runner.py --days 7
  python triage_runner.py --hours 24 --severity High --debug

Then deep-triage a specific incident:
  python main.py --incident <ID> --print
        """,
    )

    parser.add_argument(
        "--severity", nargs="+", metavar="SEV",
        choices=["Critical", "High", "Medium", "Low", "Informational"],
        help="Filter by severity (space-separated, e.g. --severity High Critical)",
    )
    parser.add_argument(
        "--status", nargs="+", metavar="STATUS",
        choices=["Active", "InProgress", "Resolved", "Redirected"],
        help="Filter by status (space-separated)",
    )

    time_grp = parser.add_mutually_exclusive_group()
    time_grp.add_argument("--hours", type=int, metavar="N", help="Incidents from last N hours")
    time_grp.add_argument("--days", type=int, metavar="N", help="Incidents from last N days")

    parser.add_argument("--output", metavar="DIR", default="output",
                        help="Directory to save JSON output (default: output/)")
    parser.add_argument("--no-save", action="store_true", help="Skip saving JSON output")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(levelname)-8s %(message)s",
    )

    console.print("\n[bold blue]Defender XDR Incident Queue[/bold blue]")
    console.print("[dim]" + "─" * 50 + "[/dim]\n")

    try:
        incidents = fetch_incidents(
            severity=args.severity,
            status=args.status,
            lookback_hours=args.hours,
            lookback_days=args.days,
        )
    except EnvironmentError as e:
        console.print(f"[bold red]Configuration error:[/bold red] {e}")
        console.print("[dim]Check your .env file — see .env.example for required vars.[/dim]")
        sys.exit(1)
    except Exception as e:
        console.print(f"[bold red]Error:[/bold red] {e}")
        sys.exit(1)

    if not incidents:
        console.print("[yellow]No incidents found for the specified filters.[/yellow]\n")
        sys.exit(0)

    console.print(build_table(incidents))

    if not args.no_save:
        out_file = save_output(incidents, Path(args.output))
        console.print(f"\n[dim]Full results saved to: {out_file}[/dim]")

    console.print(
        f"\n[dim]Tip: deep-triage an incident with:[/dim] "
        f"[bold]python main.py --incident <ID> --print[/bold]\n"
    )


if __name__ == "__main__":
    main()
