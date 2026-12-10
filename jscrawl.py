#!/usr/bin/env python3
"""
jscrawl — Web Application JavaScript File Crawler & Analyzer

Crawls web applications, downloads all .js files, and scans them
for potential vulnerabilities and sensitive data leaks.

Usage:
    python jscrawl.py -u <URL> [OPTIONS]
    python jscrawl.py --help
"""

import argparse
import json
import os
import sys

from rich.console import Console

from crawler import JSCrawler
from scanner import JSScanner
from reporter import generate_html_report
from utils import (
    print_banner,
    parse_cookie_file,
    parse_cookie_string,
)

console = Console()


def parse_args():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="jscrawl",
        description=(
            "🕷  JSCrawl — Crawl web applications, download JS files, "
            "and scan for vulnerabilities & secrets."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Examples:
  %(prog)s -u https://example.com --scan
  %(prog)s -u https://example.com -d 3 --scan --threads 10
  %(prog)s -u https://example.com --scan --min-confidence 3
  %(prog)s -u https://example.com --scan --only-creds
  %(prog)s -u https://example.com --scan --html-report report.html
  %(prog)s -u https://example.com -c cookies.json --scan
  %(prog)s -u https://example.com -C "session=abc123; token=xyz" --scan
  %(prog)s --scan-only ./js_output/example.com
        """,
    )

    # Target
    parser.add_argument(
        "-u", "--url",
        default=None,
        help="Target URL to crawl (required unless --scan-only is used)",
    )

    # Crawl options
    parser.add_argument(
        "-d", "--depth",
        type=int,
        default=2,
        help="Crawl depth (default: 2)",
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Output directory (default: ./js_output/<domain>)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.5,
        help="Delay between requests in seconds (default: 0.5)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=5,
        metavar="N",
        help="Number of parallel download threads (default: 5)",
    )
    parser.add_argument(
        "--ignore-robots",
        action="store_true",
        help="Ignore robots.txt restrictions",
    )
    parser.add_argument(
        "--no-inline",
        action="store_true",
        help="Skip saving inline <script> blocks",
    )

    # Authentication
    parser.add_argument(
        "-c", "--cookies",
        default=None,
        help="Path to cookie file (JSON or Netscape format)",
    )
    parser.add_argument(
        "-C", "--cookie-string",
        default=None,
        help='Raw cookie string (e.g., "session=abc123; token=xyz")',
    )
    parser.add_argument(
        "-H", "--headers",
        default=None,
        help='Custom headers as JSON string (e.g., \'{"Authorization": "Bearer tok"}\')',
    )

    # Scanner options
    parser.add_argument(
        "--scan",
        action="store_true",
        help="Run vulnerability & secret scanner after download",
    )
    parser.add_argument(
        "--scan-only",
        default=None,
        metavar="DIR",
        help="Skip crawling — scan an existing directory of JS files",
    )
    parser.add_argument(
        "--min-confidence",
        type=int,
        default=0,
        metavar="N",
        choices=range(6),
        help="Only report findings with confidence >= N (0-5, default: 0)",
    )
    parser.add_argument(
        "--only-creds",
        action="store_true",
        help="Only show credential / secret findings",
    )
    parser.add_argument(
        "--only-vulns",
        action="store_true",
        help="Only show vulnerability findings",
    )

    # Report output
    parser.add_argument(
        "--report",
        default=None,
        metavar="FILE",
        help="Export scan results to a JSON report file",
    )
    parser.add_argument(
        "--csv",
        default=None,
        metavar="FILE",
        help="Export scan results to a CSV report (spreadsheet-friendly)",
    )
    parser.add_argument(
        "--html-report",
        default=None,
        metavar="FILE",
        help="Export a standalone HTML report (default: <output_dir>/report.html)",
    )
    parser.add_argument(
        "--no-html",
        action="store_true",
        help="Disable automatic HTML report generation",
    )

    # SSL
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="Disable SSL certificate verification",
    )

    # Misc
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Verbose output",
    )

    return parser.parse_args()


def main():
    """Main entry point."""
    args = parse_args()

    print_banner()

    # ── Scan-only mode ──────────────────────────────────
    if args.scan_only:
        if not os.path.isdir(args.scan_only):
            console.print(f"[bold red]Error:[/bold red] Directory not found: {args.scan_only}")
            sys.exit(1)

        scanner = JSScanner(
            verbose=args.verbose,
            min_confidence=args.min_confidence,
            only_creds=args.only_creds,
            only_vulns=args.only_vulns,
        )
        results = scanner.scan_directory(args.scan_only)

        if args.report:
            scanner.export_json(args.report)

        if args.csv:
            scanner.export_csv(args.csv)

        # HTML report
        if not args.no_html:
            html_path = args.html_report or os.path.join(args.scan_only, "report.html")
            generate_html_report(results, output_path=html_path)
            console.print(f"[bold green]🌐 HTML report:[/bold green] {html_path}")

        if results.severity_counts.get("HIGH", 0) > 0:
            sys.exit(1)
        sys.exit(0)

    # URL is required for crawl mode
    if not args.url:
        console.print("[bold red]Error:[/bold red] -u/--url is required when not using --scan-only")
        sys.exit(1)

    # ── Parse cookies ───────────────────────────────────
    cookies = {}

    if args.cookies:
        try:
            cookies = parse_cookie_file(args.cookies)
            console.print(
                f"[bold green]🍪 Loaded {len(cookies)} cookies from:[/bold green] {args.cookies}\n"
            )
        except (FileNotFoundError, ValueError) as e:
            console.print(f"[bold red]Error loading cookies:[/bold red] {e}")
            sys.exit(1)

    if args.cookie_string:
        str_cookies = parse_cookie_string(args.cookie_string)
        cookies.update(str_cookies)
        console.print(
            f"[bold green]🍪 Loaded {len(str_cookies)} cookies from string[/bold green]\n"
        )

    # ── Parse custom headers ────────────────────────────
    headers = {}
    if args.headers:
        try:
            headers = json.loads(args.headers)
            if not isinstance(headers, dict):
                raise ValueError("Headers must be a JSON object")
            console.print(
                f"[bold green]📋 Loaded {len(headers)} custom headers[/bold green]\n"
            )
        except (json.JSONDecodeError, ValueError) as e:
            console.print(f"[bold red]Error parsing headers:[/bold red] {e}")
            sys.exit(1)

    # ── Crawl ───────────────────────────────────────────
    if args.no_verify:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    crawler = JSCrawler(
        target_url=args.url,
        depth=args.depth,
        output_dir=args.output,
        cookies=cookies if cookies else None,
        headers=headers if headers else None,
        delay=args.delay,
        ignore_robots=args.ignore_robots,
        save_inline=not args.no_inline,
        verbose=args.verbose,
        verify_ssl=not args.no_verify,
        max_workers=args.threads,
    )

    crawl_results = crawler.crawl()

    # ── Scan ────────────────────────────────────────────
    if args.scan:
        output_dir = crawl_results["output_dir"]

        if not os.path.isdir(output_dir):
            console.print("[bold red]No files to scan.[/bold red]")
            sys.exit(1)

        scanner = JSScanner(
            verbose=args.verbose,
            min_confidence=args.min_confidence,
            only_creds=args.only_creds,
            only_vulns=args.only_vulns,
        )
        scan_results = scanner.scan_directory(output_dir)

        # JSON report
        report_path = args.report or os.path.join(output_dir, "scan_report.json")
        full_report = {
            "crawl": crawl_results,
            "scan": scan_results.to_dict(),
        }
        with open(report_path, "w") as f:
            json.dump(full_report, f, indent=2, default=str)
        console.print(f"\n[bold green]📋 JSON report:[/bold green] {report_path}")

        # CSV report
        if args.csv:
            csv_path = args.csv
            scanner.export_csv(csv_path)
        else:
            csv_path = os.path.join(output_dir, "scan_report.csv")
            scanner.export_csv(csv_path)
            console.print(f"[bold green]📊 CSV report:[/bold green] {csv_path}")

        # HTML report (auto unless --no-html)
        if not args.no_html:
            html_path = args.html_report or os.path.join(output_dir, "report.html")
            generate_html_report(scan_results, crawl_results=crawl_results, output_path=html_path)
            console.print(f"[bold green]🌐 HTML report:[/bold green] {html_path}")

        # Exit code based on high-confidence findings
        high_conf = (
            scan_results.confidence_counts.get(5, 0) +
            scan_results.confidence_counts.get(4, 0)
        )
        if high_conf > 0:
            sys.exit(1)

    console.print("\n[bold cyan]Done! 🎉[/bold cyan]\n")


if __name__ == "__main__":
    main()
