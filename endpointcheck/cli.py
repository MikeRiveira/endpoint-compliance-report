"""endpointcheck: one compliance report from any RMM or MDM export."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, report
from .checks import FAIL, WARN, Settings, check_all
from .fields import DESCRIPTIONS
from .loader import load


def parse_map(values: list[str]) -> dict[str, str]:
    mapping = {}
    for value in values:
        if "=" not in value:
            raise SystemExit(f"--map expects field=Column, got '{value}'")
        key, column = value.split("=", 1)
        mapping[key.strip()] = column.strip()
    return mapping


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="endpointcheck", description=__doc__)
    p.add_argument("exports", nargs="+", type=Path, help="CSV or JSON device exports from your RMM or MDM")
    p.add_argument("--map", action="append", default=[], metavar="FIELD=COLUMN",
                   help="map a column the tool didn't recognize, e.g. --map last_seen='Agent Last Ping'")
    p.add_argument("--show-mapping", action="store_true", help="print which column was used for each field, then exit")
    p.add_argument("--offline-days", type=int, default=30, help="warn when a device hasn't checked in for this long (30)")
    p.add_argument("--patch-days", type=int, default=35, help="fail when no updates installed for this long (35)")
    p.add_argument("--max-pending", type=int, default=0, help="warn when more updates than this are waiting (0)")
    p.add_argument("--eol-warn-days", type=int, default=180, help="warn this many days before OS support ends (180)")
    p.add_argument("--windows10-esu", action="store_true", help="you bought Windows 10 ESU: warn instead of fail")
    p.add_argument("--all", action="store_true", help="also list devices that passed every check")
    p.add_argument("--csv", type=Path, help="write a CSV of every device")
    p.add_argument("--json", type=Path, help="write the full results as JSON")
    p.add_argument("--html", type=Path, help="write a self-contained HTML report")
    p.add_argument("--fail-on", choices=["fail", "warn", "never"], default="fail",
                   help="exit code 1 when any device reaches this level (default: fail)")
    p.add_argument("--as-of", metavar="YYYY-MM-DD", help="judge the export as of this date (default: now)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    now = datetime.now(timezone.utc)
    if args.as_of:
        try:
            now = datetime.fromisoformat(args.as_of).replace(hour=12, tzinfo=timezone.utc)
        except ValueError:
            print(f"error: --as-of expects a date like 2026-11-28, got '{args.as_of}'", file=sys.stderr)
            return 2
    overrides = parse_map(args.map)
    devices = []
    for path in args.exports:
        try:
            loaded, mapping = load(path, now, overrides)
        except (OSError, ValueError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        if args.show_mapping:
            print(f"{path.name}:")
            for field, desc in DESCRIPTIONS.items():
                print(f"  {field:<16} {mapping.get(field, '(not found)'):<28} {desc}")
            continue
        devices += loaded
    if args.show_mapping:
        return 0

    settings = Settings(offline_days=args.offline_days, patch_days=args.patch_days, max_pending=args.max_pending,
                        eol_warn_days=args.eol_warn_days, windows10_esu=args.windows10_esu)
    results = check_all(devices, now, settings)
    print(report.text(results, show_all=args.all), end="")
    if args.csv:
        args.csv.write_text(report.to_csv(results), encoding="utf-8", newline="")
    if args.json:
        args.json.write_text(report.to_json(results), encoding="utf-8")
    if args.html:
        args.html.write_text(report.to_html(results, now), encoding="utf-8")

    levels = {"fail": {FAIL}, "warn": {FAIL, WARN}, "never": set()}[args.fail_on]
    return 1 if any(r.status in levels for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
