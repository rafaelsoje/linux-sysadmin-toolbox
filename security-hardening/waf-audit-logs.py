#!/usr/bin/env python3
"""
Nginx WAF & Suspicious Route Log Auditor
Author: Rafael Soje (https://github.com/rafaelsoje)

Scans Nginx access logs for recurring 403/404/444 probe routes to help feed
WAF rules or Fail2ban filters.
"""

import argparse
from collections import Counter
import glob
import os
from pathlib import Path
import re
import socket
import subprocess
import sys


DEFAULT_IGNORE = ("/favicon.ico", "/robots.txt", "/sitemap.xml", "/_next/")
LOG_PATTERN = re.compile(r'"(?:GET|POST|HEAD) ([^ \?]+)[^"]*" (403|404|444) ')


def scan_logs(log_glob: str, min_hits: int = 2, top_n: int = 12) -> list[tuple[tuple[str, str], int]]:
    """Aggregate recurring (status_code, uri) hits from Nginx access logs."""
    counts: Counter[tuple[str, str]] = Counter()
    for path in glob.glob(log_glob):
        try:
            with open(path, "r", errors="ignore") as handle:
                for line in handle:
                    match = LOG_PATTERN.search(line)
                    if not match:
                        continue
                    uri, code = match.group(1), match.group(2)
                    if not any(uri.startswith(ig) for ig in DEFAULT_IGNORE):
                        counts[(code, uri)] += 1
        except OSError:
            continue
    return [(k, v) for k, v in counts.most_common(top_n) if v >= min_hits]


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Nginx access logs for recurring 403/404/444 routes.")
    parser.add_argument(
        "--log-glob",
        default=os.environ.get("NGINX_LOG_GLOB", "/var/log/nginx/*.access.log"),
        help="Glob pattern for Nginx access logs",
    )
    parser.add_argument("--min-hits", type=int, default=2, help="Minimum hits to report (default: 2)")
    parser.add_argument("--top", type=int, default=12, help="Maximum routes to report (default: 12)")
    parser.add_argument(
        "--alert-script",
        default=os.environ.get("ALERT_SCRIPT", ""),
        help="Optional executable script to receive the summary message",
    )
    args = parser.parse_args()

    top = scan_logs(args.log_glob, min_hits=args.min_hits, top_n=args.top)
    if not top:
        print("No recurring suspicious routes found.")
        return 0

    host = socket.gethostname()
    lines = [f"[WAF Audit - {host}] Recurring suspicious routes (403/404/444):", ""]
    for (code, uri), hits in top:
        lines.append(f" - {hits}x [{code}] {uri}")
    msg = "\n".join(lines)
    print(msg)

    if args.alert_script and Path(args.alert_script).is_file():
        subprocess.run([args.alert_script, msg], timeout=10, check=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
