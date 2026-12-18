#!/usr/bin/python3
import fcntl
import ipaddress
import json
from pathlib import Path
import subprocess

lock = open('/run/lock/cloudflare-update.lock', 'w')
fcntl.flock(lock, fcntl.LOCK_EX)


def run(args):
    return subprocess.run(args, check=True, capture_output=True, text=True)


r = run(['curl', '--fail', '--silent', '--show-error', '--max-time', '30', 'https://api.cloudflare.com/client/v4/ips'])
d = json.loads(r.stdout)
assert d['success']
d = d['result']
assert len(d['ipv4_cidrs']) >= 10 and len(d['ipv6_cidrs']) >= 5
nets = [str(ipaddress.ip_network(x)) for x in d['ipv4_cidrs'] + d['ipv6_cidrs']]
assert all(ipaddress.ip_network(x).prefixlen > 0 for x in nets)

p = Path('/etc/nginx/conf.d/cloudflare-realip.conf')
old = p.read_text() if p.exists() else ''
s = ''.join('set_real_ip_from ' + x + ';\n' for x in nets) + 'real_ip_header CF-Connecting-IP;\nreal_ip_recursive on;\n'
if s != old:
    p.write_text(s)
    try:
        run(['nginx', '-t'])
    except Exception:
        p.write_text(old)
        raise

state = Path('/var/lib/cloudflare-firewall.json')
previous = json.loads(state.read_text()) if state.exists() else []
# Reapply current rules idempotently; add before removing obsolete ranges.
for net in nets:
    run(['ufw', 'allow', 'proto', 'tcp', 'from', net, 'to', 'any', 'port', '443', 'comment', 'Cloudflare HTTPS'])
for net in set(previous) - set(nets):
    run(['ufw', '--force', 'delete', 'allow', 'proto', 'tcp', 'from', net, 'to', 'any', 'port', '443'])
state.write_text(json.dumps(nets, indent=2) + '\n')

if s != old:
    run(['systemctl', 'reload', 'nginx'])
print(f'Cloudflare: {len(nets)} networks synchronized in Nginx and UFW.')
