import asyncio
import re
import sys
from datetime import datetime

import config
from schemas import ScanType, ScanMode
from utils.target_validation import InvalidTargetError
from utils.logging_setup import setup_logging
from core.orchestrator import run_scan


def value_of(value):
    """Return a readable value for enums and optional fields."""
    if value is None:
        return "-"
    return str(getattr(value, "value", value))


def section(title):
    print("\n" + "=" * 90)
    print(f" {title}")
    print("=" * 90)


def print_table(headers, rows):
    """Print a readable text table without external libraries."""
    if not rows:
        print("No results returned.")
        return

    rows = [
        [str(value_of(cell)) for cell in row]
        for row in rows
    ]

    widths = [
        max(
            len(str(header)),
            *(len(row[index]) for row in rows),
        )
        for index, header in enumerate(headers)
    ]

    def print_row(row):
        print(
            " | ".join(
                str(value).ljust(widths[index])
                for index, value in enumerate(row)
            )
        )

    print_row(headers)
    print("-+-".join("-" * width for width in widths))

    for row in rows:
        print_row(row)


from reporting.cli_report import print_report


def save_json_report(report):
    """Save the complete structured report as JSON."""
    reports_dir = config.REPORTS_DIR
    reports_dir.mkdir(parents=True, exist_ok=True)

    safe_target = re.sub(
        r"[^a-zA-Z0-9._-]+",
        "_",
        report.target,
    )

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = reports_dir / f"{safe_target}_{timestamp}.json"

    report_path.write_text(
        report.model_dump_json(indent=2),
        encoding="utf-8",
    )

    print(f"\nJSON report saved to: {report_path}")


async def main() -> int:
    setup_logging(config.LOGS_DIR)

    try:
        target = input("Enter target domain/IP: ").strip()
    except EOFError:
        print("\nNo target provided. Exiting.")
        return 1

    if not target:
        print("Error: target cannot be empty.")
        return 1

    try:
        # Shape validation happens here (mandatory, always on).
        from utils.target_validation import validate_target

        spec = validate_target(target)
        # Preserve the user-supplied host/port/scheme for the scan.
        # ``spec.raw`` is host-only (safe argv); ``display`` is the
        # normalized human form and is what run_scan/reporting need.
        target = spec.display or spec.raw
    except InvalidTargetError as exc:
        print(f"Error: invalid target: {exc}")
        return 1

    # Scan type
    print("\nSelect scan type:")
    print("1. Web reconnaissance")
    print("2. Network scan")
    print("3. Full scan")

    scan_types = {
        "1": ScanType.WEB,
        "2": ScanType.NETWORK,
        "3": ScanType.FULL,
    }

    scan_type = scan_types.get(input("Choice: ").strip())

    if scan_type is None:
        print("Invalid scan type.")
        return 1

    # Scan mode
    print("\nSelect scan mode:")
    print("1. Passive")
    print("2. Active")

    scan_modes = {
        "1": ScanMode.PASSIVE,
        "2": ScanMode.ACTIVE,
    }

    mode = scan_modes.get(input("Mode: ").strip())

    if mode is None:
        print("Invalid scan mode.")
        return 1

    # Authorization confirmation. Passive enumeration still sends DNS
    # queries and consumes third-party data sources, so every CLI scan
    # asks once, regardless of mode.
    confirmation = input(
        "\nConfirm target is authorized and in scope (yes/no): "
    ).strip().lower()

    if confirmation != "yes":
        print("Scan cancelled.")
        return 1

    # Nmap scan depth
    network_deep_scan = False

    if (
        mode == ScanMode.ACTIVE
        and scan_type in (ScanType.NETWORK, ScanType.FULL)
    ):
        print("\nSelect Nmap scan depth:")
        print("1. Standard - Top ports")
        print(
            "2. Deep - All TCP ports, "
            "default scripts and OS detection"
        )

        depth_choice = input("Choice: ").strip()

        if depth_choice == "1":
            network_deep_scan = False
        elif depth_choice == "2":
            network_deep_scan = True
        else:
            print("Invalid scan depth.")
            return 1

    # Summary
    print(f"\nTarget: {target}")
    print(f"Scan type: {value_of(scan_type)}")
    print(f"Scan mode: {value_of(mode)}")

    if (
        mode == ScanMode.ACTIVE
        and scan_type in (ScanType.NETWORK, ScanType.FULL)
    ):
        depth_name = (
            "Deep"
            if network_deep_scan
            else "Standard"
        )
        print(f"Nmap scan depth: {depth_name}")

    print("\nStarting scan. Please wait...\n")

    try:
        report = await run_scan(
            target,
            scan_type,
            mode_override=mode,
            network_deep_scan=network_deep_scan,
            # The interactive confirmation above is this CLI's
            # authorization step. run_scan still enforces a configured
            # scope file and deny_private_targets, and audits the
            # decision; authorize=False prevents a second prompt.
            authorize=False,
        )

        print_report(report)

        try:
            save_json_report(report)
        except (OSError, ValueError) as exc:
            print(f"\nCould not save JSON report: {exc}")

        if report.status.value == "failed":
            return 2

        return 0

    except KeyboardInterrupt:
        print("\nScan interrupted.")
        return 130
    except Exception as exc:
        print(
            f"\nScan failed: {type(exc).__name__}: {exc}"
        )
        return 1


if __name__ == "__main__":
    try:
        exit_code = asyncio.run(main())
    except KeyboardInterrupt:
        print("\nExiting ReconX.")
        exit_code = 130
    sys.exit(exit_code)

