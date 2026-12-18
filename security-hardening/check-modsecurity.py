#!/usr/bin/env python3
"""Harmless origin WAF checks: public pages and ModSecurity/OWASP CRS probes."""

import argparse
import os
import subprocess
import sys
from urllib.parse import urlencode


def request(host: str, path: str, expected: int, extra: tuple[str, ...] = ()) -> None:
    result = subprocess.run(
        [
            "curl",
            "--silent",
            "--show-error",
            "--insecure",
            "--max-time",
            "15",
            "--resolve",
            f"{host}:443:127.0.0.1",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-H",
            "User-Agent: WAF-Healthcheck/1.0",
            *extra,
            f"https://{host}{path}",
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if result.returncode or result.stdout != str(expected):
        raise RuntimeError(f"{host} {path}: expected {expected}, got {result.stdout}")
    print(f"{host} {path}: {expected}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify local Nginx/ModSecurity WAF behavior.")
    parser.add_argument(
        "--hosts",
        default=os.environ.get("WAF_CHECK_HOSTS", "example.com"),
        help="Comma-separated hostnames to probe against 127.0.0.1:443",
    )
    parser.add_argument("--path", default="/", help="Clean path expected to return 200 (default: /)")
    args = parser.parse_args()

    hosts = [h.strip() for h in args.hosts.split(",") if h.strip()]
    for host in hosts:
        request(host, args.path, 200)
        for payload in ("<script>alert(1)</script>", "1 UNION SELECT password FROM users", "/etc/passwd"):
            request(host, "/?" + urlencode({"waf_probe": payload}), 403)
    return 0


if __name__ == "__main__":
    sys.exit(main())
