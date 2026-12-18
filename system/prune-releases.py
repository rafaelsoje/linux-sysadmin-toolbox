#!/usr/bin/env python3
"""Prune old deployment releases while preserving the active symlink and N recent releases."""

import argparse
import os
from pathlib import Path
import shutil
import sys


def prune_site(base: Path, keep_count: int = 3, dry_run: bool = False) -> None:
    current_link = base / "current"
    releases_dir = base / "releases"
    if not current_link.is_symlink() or not releases_dir.is_dir():
        print(f"[!] {base}: 'current' symlink or 'releases' directory not found")
        return

    active = current_link.resolve()
    all_releases = [p for p in releases_dir.iterdir() if p.is_dir()]
    all_releases.sort(key=lambda p: p.stat().st_mtime, reverse=True)

    keep = {active}
    for rel in all_releases:
        if len(keep) >= keep_count:
            break
        keep.add(rel)

    to_delete = [p for p in all_releases if p not in keep]
    print(f"=== {base.name} ===")
    print(f"Active: {active.name}")
    print(f"Preserving ({len(keep)}): {[p.name for p in keep]}")

    for rel in to_delete:
        if dry_run:
            print(f"[DRY-RUN] Would remove: {rel.name}")
        else:
            print(f"Removing: {rel.name}...")
            shutil.rmtree(rel)
            print(f"Removed: {rel.name}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Prune old deployment releases.")
    parser.add_argument(
        "dirs",
        nargs="*",
        default=[d.strip() for d in os.environ.get("RELEASE_DIRS", "/var/www/app").split(",") if d.strip()],
        help="Base site directories containing 'current' and 'releases' (default: RELEASE_DIRS or /var/www/app)",
    )
    parser.add_argument("--keep", type=int, default=3, help="Number of releases to preserve (default: 3)")
    parser.add_argument("--dry-run", action="store_true", help="Show what would be removed without deleting")
    args = parser.parse_args()

    if not args.dry_run and os.geteuid() != 0:
        raise SystemExit("root required (use --dry-run to preview)")

    for d in args.dirs:
        prune_site(Path(d), keep_count=args.keep, dry_run=args.dry_run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
