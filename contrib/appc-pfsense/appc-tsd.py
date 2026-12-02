#!/usr/local/bin/python3.11 -I
"""appc-tsd: receive app-connector IPs from the Unbound appchook module (tailnet clients only)
and advertise them as Tailscale /32 and /128 routes on top of the pfSense package's own routes.

Optional Headplane integration (/usr/local/etc/appc-remote.json: {"url": ".../api/appc", "token": "..."}):
  - every 60s GET <url>/config -> replaces appc.json (the hook hot-reloads it)
  - POST <url>/learned with {app: {ip: last_seen}} whenever the set changes (and every 5 min)
Headplane then decides which devices receive which app's routes (ACL rules).
If Headplane is unreachable, the last good appc.json keeps working."""
import ipaddress, json, os, re, socket, subprocess, syslog, time, urllib.request

CONF = '/usr/local/share/appc/appc.json'
UNBOUND_CONF = '/var/unbound/appc.json'
REMOTE = '/usr/local/etc/appc-remote.json'
STATE = '/var/db/appc-tsd.state'
CONFIG_XML = '/cf/conf/config.xml'
TS = '/usr/local/bin/tailscale'
CHECK_EVERY = 60
REPORT_EVERY = 300
DEBOUNCE = 2
MAX_ROUTES = 1000

seen = {}     # ip -> [last_seen, name]
apps = {}     # app -> (exact names set, suffixes set)
expire = 3 * 86400


def log(m):
    syslog.syslog(syslog.LOG_NOTICE, m)


def parse_conf(c):
    out = {}
    for app, ns in c.get('apps', {}).items():
        names, sufs = set(), set()
        for n in ns:
            n = n.lower().rstrip('.')
            (sufs.add(n[2:]) if n.startswith('*.') else names.add(n))
        out[app] = (names, sufs)
    return out


def load_conf():
    global apps, expire
    with open(CONF) as f:
        c = json.load(f)
    apps = parse_conf(c)
    expire = int(c.get('expire_days', 3)) * 86400


def app_of(name):
    n = name.lower().rstrip('.')
    for app, (names, sufs) in apps.items():
        if n in names or any(n == s or n.endswith('.' + s) for s in sufs):
            return app
    return None


def ok_ip(s):
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if not ip.is_global or ip.is_multicast:
        return None
    return ip


def base_config():
    """Routes + exit-node flag from the pfSense tailscale package config."""
    with open(CONFIG_XML) as f:
        x = f.read()
    m = re.search(r'<tailscale>(.*?)</tailscale>', x, re.S)
    body = m.group(1) if m else ''
    routes = re.findall(r'<advertisedroutevalue>\s*([^<\s]+)\s*</advertisedroutevalue>', body)
    exit_on = bool(re.search(r'<exitnode>on</exitnode>', body))
    return [str(ipaddress.ip_network(r, strict=False)) for r in routes], exit_on


def desired():
    base, exit_on = base_config()
    learned = sorted(seen, key=lambda i: (ipaddress.ip_address(i).version, ipaddress.ip_address(i)))
    learned = learned[:MAX_ROUTES]
    host = ['%s/%d' % (i, 32 if ipaddress.ip_address(i).version == 4 else 128) for i in learned]
    return base, host, exit_on


def current():
    out = subprocess.run([TS, 'debug', 'prefs'], capture_output=True, text=True, timeout=15).stdout
    p = json.loads(out)
    return set(r for r in (p.get('AdvertiseRoutes') or []) if r not in ('0.0.0.0/0', '::/0'))


def apply(force=False):
    base, host, exit_on = desired()
    want = set(base) | set(host)
    try:
        have = current()
    except Exception as e:
        log('prefs read failed: %r' % e)
        return
    if not force and have == want:
        return
    args = [TS, 'set', '--advertise-routes=' + ','.join(base + host),
            '--advertise-exit-node=' + ('true' if exit_on else 'false')]
    r = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        log('tailscale set failed: %s' % (r.stderr.strip() or r.stdout.strip()))
    else:
        log('advertised %d base + %d app routes (was %d)' % (len(base), len(host), len(have)))


def save():
    with open(STATE + '.tmp', 'w') as f:
        for ip, (ts, n) in seen.items():
            f.write('%s %d %s\n' % (ip, ts, n))
    os.replace(STATE + '.tmp', STATE)


def load_state():
    try:
        with open(STATE) as f:
            for line in f:
                ip, ts, n = line.split()
                if ok_ip(ip) and app_of(n):
                    seen[ip] = [int(ts), n]
    except (OSError, ValueError):
        pass


def prune():
    """Expire old IPs and drop IPs whose name no longer belongs to any app."""
    now = time.time()
    dead = [i for i, (ts, n) in seen.items() if now - ts > expire or not app_of(n)]
    for i in dead:
        del seen[i]
    if dead:
        log('dropped %d entries (expired or app removed)' % len(dead))
    return bool(dead)


# MARK: Headplane integration

def remote():
    try:
        with open(REMOTE) as f:
            r = json.load(f)
        return r['url'].rstrip('/'), r['token']
    except (OSError, ValueError, KeyError):
        return None


def http(method, url, token, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode())


def valid_conf(c):
    if not isinstance(c, dict) or not isinstance(c.get('apps'), dict):
        return False
    pat = re.compile(r'^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$')
    for app, ns in c['apps'].items():
        if not isinstance(ns, list) or not all(isinstance(n, str) and pat.match(n) for n in ns):
            return False
    return isinstance(c.get('expire_days', 3), int)


def write_conf(c):
    text = json.dumps(c, indent=2, sort_keys=True) + '\n'
    for p in (CONF, UNBOUND_CONF):
        with open(p + '.tmp', 'w') as f:
            f.write(text)
        os.chmod(p + '.tmp', 0o644)
        os.replace(p + '.tmp', p)


def pull():
    """Returns True if the app config changed."""
    r = remote()
    if not r:
        return False
    try:
        c = http('GET', r[0] + '/config', r[1])
    except Exception as e:
        log('config pull failed (keeping last good): %r' % e)
        return False
    if not valid_conf(c):
        log('config pull returned invalid data; ignored')
        return False
    try:
        with open(CONF) as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = None
    if old == c:
        return False
    write_conf(c)
    load_conf()
    log('config updated from Headplane: %s' % ', '.join(sorted(c['apps'])))
    return True


def report():
    r = remote()
    if not r:
        return True
    learned = {}
    for ip, (ts, n) in seen.items():
        app = app_of(n)
        if app:
            learned.setdefault(app, {})[ip] = ts
    try:
        http('POST', r[0] + '/learned', r[1], {'learned': learned})
        return True
    except Exception as e:
        log('report failed: %r' % e)
        return False


def main():
    load_conf()
    load_state()
    pull()
    prune()
    save()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 5360))
    s.settimeout(1)
    log('started: %d apps, %d learned IPs, headplane %s' % (len(apps), len(seen), 'on' if remote() else 'off'))
    apply()
    report_due = not report()
    last_check = last_report = time.time()
    pending, dirty_save, last_fail = None, False, 0
    while True:
        try:
            data, _ = s.recvfrom(512)
            parts = data.decode('ascii', 'replace').split()
            if len(parts) == 4 and parts[0] in ('A', 'AAAA') and app_of(parts[2]):
                ip = ok_ip(parts[1])
                if ip:
                    k = str(ip)
                    if k not in seen:
                        log('add %s (%s, from %s)' % (k, parts[2], parts[3]))
                        pending = pending or time.time()
                    seen[k] = [int(time.time()), parts[2]]
                    dirty_save = True
        except socket.timeout:
            pass
        now = time.time()
        if pending and now - pending >= DEBOUNCE:
            save(); dirty_save = False
            apply()
            report_due = True
            pending = None
        if now - last_check >= CHECK_EVERY:
            changed = pull()
            if prune() or changed:
                report_due = True
            if report_due or dirty_save:
                save(); dirty_save = False
            apply()  # re-applies if the package reset routes; no DNS lookups here
            last_check = now
        retry_ok = now - last_fail >= 30
        if (report_due and retry_ok) or now - last_report >= REPORT_EVERY:
            if report():
                report_due, last_fail = False, 0
            else:
                last_fail = now
            last_report = now


if __name__ == '__main__':
    syslog.openlog('appc-tsd')
    main()
