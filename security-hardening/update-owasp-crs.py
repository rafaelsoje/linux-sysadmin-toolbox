#!/usr/bin/python3
"""Install signed OWASP CRS 4.25 LTS point releases, with health checks/rollback."""
import argparse
import datetime
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request

BASE = Path('/etc/nginx/modsecurity')
FINGERPRINT = '36006F0E0BA167832158821138EEACA1AB8A6E72'


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=90, **kwargs)


def download(url, path):
    req = urllib.request.Request(url, headers={'User-Agent': 'VPS-CRS-Updater/1.0'})
    with urllib.request.urlopen(req, timeout=45) as response:
        data = response.read(25 * 1024 * 1024 + 1)
    if len(data) > 25 * 1024 * 1024:
        raise RuntimeError('Download exceeds limit')
    path.write_bytes(data)


def link(target):
    temp = BASE / 'current.next'
    temp.unlink(missing_ok=True)
    temp.symlink_to(target)
    temp.replace(BASE / 'current')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--stage-only', action='store_true', help='Initial download, without activation')
    opts = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('root required')
    os.umask(0o022)
    with open('/run/lock/update-owasp-crs.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix='crs-update-') as td:
            temp = Path(td)
            releases = []
            # Pagination avoids losing the LTS release behind newer monthly releases.
            for page in range(1, 6):
                download('https://api.github.com/repos/coreruleset/coreruleset/releases'
                         f'?per_page=100&page={page}', temp / 'releases.json')
                batch = json.loads((temp / 'releases.json').read_text())
                releases.extend(batch)
                if len(batch) < 100:
                    break
            versions = [r['tag_name'][1:] for r in releases
                        if not r['prerelease'] and not r['draft']
                        and re.fullmatch(r'v4\.25\.\d+', r['tag_name'])]
            version = max(versions, key=lambda v: tuple(map(int, v.split('.'))))
            current = BASE / 'current'
            old = current.resolve() if current.is_symlink() else None
            if old and tuple(map(int, old.name.split('.'))) >= tuple(map(int, version.split('.'))):
                print(f'CRS {old.name}: already current on 4.25 LTS', flush=True)
                run(['/usr/local/sbin/check-modsecurity.py'])
                (BASE / 'last-check').write_text(datetime.datetime.now(datetime.timezone.utc).isoformat() + '\n')
                return
            name = f'coreruleset-{version}-minimal.tar.gz'
            url = f'https://github.com/coreruleset/coreruleset/releases/download/v{version}/{name}'
            download(url, temp / name)
            download(url + '.asc', temp / (name + '.asc'))
            result = run(['gpgv', '--status-fd', '1', '--keyring', str(BASE / 'crs-release.gpg'),
                          str(temp / (name + '.asc')), str(temp / name)], capture_output=True, text=True)
            valid = [l for l in result.stdout.splitlines() if l.startswith('[GNUPG:] VALIDSIG ')]
            if not any(FINGERPRINT in l.split() for l in valid):
                raise RuntimeError('Unexpected signing key')
            unpack = temp / 'unpack'
            unpack.mkdir()
            with tarfile.open(temp / name) as archive:
                members = archive.getmembers()
                if sum(m.size for m in members) > 100 * 1024 * 1024:
                    raise RuntimeError('Archive exceeds limit')
                if any(not (m.isfile() or m.isdir()) for m in members):
                    raise RuntimeError('Archive contains links or special files')
                archive.extractall(unpack, filter='data')
            candidates = list(unpack.glob('*/crs-setup.conf.example'))
            if len(candidates) != 1:
                raise RuntimeError('Unexpected archive layout')
            source = candidates[0].parent
            if not list((source / 'rules').glob('*.conf')):
                raise RuntimeError('No CRS rules')
            dest = BASE / 'releases' / version
            if dest.exists():
                if dest == old:
                    raise RuntimeError('Refusing to replace active release')
                shutil.rmtree(dest)
            shutil.copytree(source, dest)
            init_rule = dest / 'rules' / 'REQUEST-901-INITIALIZATION.conf'
            if init_rule.exists():
                c = init_rule.read_text()
                c = re.sub(r"(SecRule TX:crs_xml_attr_inspect.*?id:901181.*?ver:'OWASP_CRS/[^']+'\s*)", r"# \1", c, flags=re.DOTALL)
                init_rule.write_text(c)
            for p in [dest, *dest.rglob('*')]:
                p.chmod(0o755 if p.is_dir() else 0o644)
            (dest / 'release.tar.gz.asc').write_bytes((temp / (name + '.asc')).read_bytes())
            if opts.stage_only:
                print(f'Staged signed CRS {version}: {dest}', flush=True)
                return
            if old is None:
                raise RuntimeError('Initial activation must be performed explicitly')
            link(dest)
            try:
                run(['/usr/sbin/nginx', '-t'])
                run(['systemctl', 'reload', 'nginx'])
                time.sleep(2)
                run(['/usr/local/sbin/check-modsecurity.py'])
            except BaseException:
                link(old)
                run(['/usr/sbin/nginx', '-t'])
                run(['systemctl', 'reload', 'nginx'])
                print(f'ROLLBACK to CRS {old.name}', flush=True)
                raise
            (BASE / 'previous').unlink(missing_ok=True)
            (BASE / 'previous').symlink_to(old)
            (BASE / 'last-check').write_text(datetime.datetime.now(datetime.timezone.utc).isoformat() + '\n')
            print(f'Activated signed CRS {version}; previous {old.name}', flush=True)


if __name__ == '__main__':
    main()
