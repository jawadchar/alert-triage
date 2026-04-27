#!/usr/bin/env python3
import argparse
import os
import sys
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv
load_dotenv()

from agent import run_triage


def check_env():
    required = [
        "ANTHROPIC_API_KEY",
        "SENTINEL_WORKSPACE_ID",
        "AZURE_SUBSCRIPTION_ID",
        "AZURE_RESOURCE_GROUP",
        "SENTINEL_WORKSPACE_NAME",
    ]
    missing = [v for v in required if not os.getenv(v)]
    if missing:
        print(f"Error: missing env vars: {', '.join(missing)}", file=sys.stderr)
        print("Copy .env.example to .env and fill in the values.", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Alert Triage Agent — Claude-powered Sentinel incident triage",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --incident 42
  python main.py --json sample_alerts/sample_brute_force.json
  cat incident.json | python main.py --stdin
  python main.py --incident 42 --print
        """,
    )

    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--incident", "-i", metavar="NUM", help="Sentinel incident number to pull and triage")
    src.add_argument("--json", "-j", metavar="FILE", help="Path to exported Sentinel incident JSON")
    src.add_argument("--stdin", "-s", action="store_true", help="Read incident JSON from stdin")

    parser.add_argument("--output", "-o", metavar="DIR", default="output", help="Output directory (default: output/)")
    parser.add_argument("--print", "-p", dest="print_output", action="store_true", help="Also print brief to terminal")

    args = parser.parse_args()
    check_env()

    print("Alert Triage Agent")
    print("=" * 40)

    if args.incident:
        print(f"Incident number : {args.incident}")
        brief = run_triage(args.incident, is_json=False)
        stem = f"incident_{args.incident}"
    elif args.json:
        print(f"Loading JSON    : {args.json}")
        brief = run_triage(Path(args.json).read_text(encoding="utf-8"), is_json=True)
        stem = f"json_{Path(args.json).stem}"
    else:
        print("Reading from stdin...")
        brief = run_triage(sys.stdin.read(), is_json=True)
        stem = "stdin"

    output_dir = Path(args.output)
    output_dir.mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_file = output_dir / f"triage_{stem}_{ts}.md"
    out_file.write_text(brief, encoding="utf-8")

    print(f"\nBrief saved     : {out_file}")

    if args.print_output:
        print("\n" + "=" * 60 + "\n")
        print(brief)


if __name__ == "__main__":
    main()
