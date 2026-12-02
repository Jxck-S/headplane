# Unbound python module (appc): report A/AAAA answers for app-connector names to appc-tsd,
# ONLY when the DNS client is a tailnet address. Uses in-place reply callbacks so answers
# served from cache are seen too. Read-only: never modifies answers.
# NOTE: Unbound python modules share ONE global namespace with nflxhook.py: every global here
# must be appc-prefixed (only init/operate/etc. are bound per module at load).
import json, os, socket, time

APPC_TAILNET = ('100.64.0.0/10', 'fd7a:115c:a1e0::/48')
APPC_DEST = ('127.0.0.1', 5360)
APPC_CONF_PATHS = ('/var/unbound/appc.json', 'appc.json', '/usr/local/share/appc/appc.json')
APPC_NAMES = set()      # exact names
APPC_SUFFIXES = set()   # from '*.example.com' entries: example.com and all subdomains
_appc_sock = None
_appc_conf = {'path': None, 'mtime': 0.0, 'checked': 0.0}
_appc_nets = []


def _appc_load():
    import ipaddress
    global _appc_nets
    _appc_nets = [ipaddress.ip_network(n) for n in APPC_TAILNET]
    for p in APPC_CONF_PATHS:
        try:
            with open(p) as f:
                c = json.load(f)
            APPC_NAMES.clear()
            APPC_SUFFIXES.clear()
            _appc_conf['path'] = p
            _appc_conf['mtime'] = os.stat(p).st_mtime
            for names in c.get('apps', {}).values():
                for n in names:
                    n = n.lower().rstrip('.')
                    if n.startswith('*.'):
                        APPC_SUFFIXES.add(n[2:])
                    else:
                        APPC_NAMES.add(n)
            return p
        except (OSError, ValueError):
            continue
    return None


def _appc_maybe_reload():
    # Re-read appc.json (written by appc-tsd from Headplane) at most every 10s if it changed.
    now = time.time()
    if now - _appc_conf['checked'] < 10:
        return
    _appc_conf['checked'] = now
    p = _appc_conf['path']
    try:
        if p and os.stat(p).st_mtime != _appc_conf['mtime']:
            _appc_load()
            log_info('appchook: reloaded %d names + %d suffixes' % (len(APPC_NAMES), len(APPC_SUFFIXES)))
    except (OSError, ValueError) as e:
        log_err('appchook: reload failed: %r' % e)


def _appc_match(n):
    n = n.lower().rstrip('.')
    if n in APPC_NAMES:
        return True
    return any(n == s or n.endswith('.' + s) for s in APPC_SUFFIXES)


def _appc_from_tailnet(addr):
    import ipaddress
    try:
        a = ipaddress.ip_address(addr.split('%')[0])
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return any(a.version == n.version and a in n for n in _appc_nets)


def _appc_client(kwargs):
    r = kwargs.get('repinfo')
    if r is None:
        return None
    for attr in ('addr', 'client_addr', 'remote_addr'):
        v = getattr(r, attr, None)
        if v:
            return str(v)
    return None


def _appc_report(qinfo, rep, client):
    if rep is None:
        return
    if rep.security == sec_status_bogus:
        return
    rrsets = [rep.rrsets[i] for i in range(rep.an_numrrsets)]
    qn = qinfo.qname_str.lower().rstrip('.')
    hit = _appc_match(qn) or any(_appc_match(rr.rk.dname_str) for rr in rrsets)
    if not hit:
        return
    for rr in rrsets:
        t = rr.rk.type_str  # rk.type is network byte order; use the string form
        if t == 'A':
            fam, ln = socket.AF_INET, 4
        elif t == 'AAAA':
            fam, ln = socket.AF_INET6, 16
        else:
            continue
        d = rr.entry.data
        for j in range(d.count):
            raw = d.rr_data[j]
            if isinstance(raw, str):
                raw = raw.encode('latin-1')
            if len(raw) != ln + 2:
                continue
            ip = socket.inet_ntop(fam, bytes(raw[2:2 + ln]))
            line = '%s %s %s %s\n' % (t, ip, qn, client)
            try:
                _appc_sock.sendto(line.encode(), APPC_DEST)
            except OSError:
                pass


def _appc_cb(qinfo, qstate, rep, rcode, edns, opt_list_out, region, **kwargs):
    try:
        _appc_maybe_reload()
        client = _appc_client(kwargs)
        if client and _appc_from_tailnet(client):
            if rep is None and qstate is not None and qstate.return_msg is not None:
                rep = qstate.return_msg.rep
            _appc_report(qinfo, rep, client)
    except Exception as e:
        log_err('appchook: %r' % e)
    return True


def init_standard(id, env):
    global _appc_sock
    p = _appc_load()
    _appc_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    _appc_sock.setblocking(False)
    if not register_inplace_cb_reply(_appc_cb, env, id):
        log_err('appchook: register_inplace_cb_reply failed')
        return False
    if not register_inplace_cb_reply_cache(_appc_cb, env, id):
        log_err('appchook: register_inplace_cb_reply_cache failed')
        return False
    log_info('appchook: loaded %d names + %d suffixes from %s' % (len(APPC_NAMES), len(APPC_SUFFIXES), p))
    return True


def init(id, cfg):
    return True


def deinit(id):
    return True


def inform_super(id, qstate, superqstate, qdata):
    return True


def operate(id, event, qstate, qdata):
    if event in (MODULE_EVENT_NEW, MODULE_EVENT_PASS):
        qstate.ext_state[id] = MODULE_WAIT_MODULE
        return True
    if event == MODULE_EVENT_MODDONE:
        qstate.ext_state[id] = MODULE_FINISHED
        return True
    qstate.ext_state[id] = MODULE_ERROR
    return True
