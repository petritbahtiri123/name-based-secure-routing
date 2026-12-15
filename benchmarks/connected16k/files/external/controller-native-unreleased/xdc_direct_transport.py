"""Offline qualification SSH frame adapter; does not connect or authorize."""
import hashlib
import json
import stat

from xdc_preflight_source import split

_ROLES = {'source': 'client', 'destination': 'server'}
_ACTIONS = ('start_tls', 'start_endpoint', 'stop_endpoint', 'stop_tls',
            'prepare', 'tls_ready', 'absence', 'mounts', 'snapshot', 'inspect',
            'failure_absence', 'archive', 'prestage', 'verify-stage',
            'verify-armed', 'prep-baseline')

def _pinned(path, sha):
    with path.open('rb') as f:
        raw = f.read(8193)
    if len(raw) > 8192 or hashlib.sha256(raw).hexdigest() != sha:
        raise ValueError('direct transport inventory pin')
    return raw

def _prefix(role, stage, pins, tty):
    if role not in _ROLES:
        raise ValueError('fixed role')
    base = stage / 'candidate'
    key = _pinned(base / 'guest-public-pin.txt',
                  'b4b49612bbb0bc57fe0fb2832fea9b52729fdc19be5fde63e23147df1c5be1d9')
    facts = json.loads(_pinned(base / 'role-facts.json',
                              '7e65fc26cd67a92b6298ec5466b88eef4babb47d0c7d62bed032d8fae8cb1566'))
    st = pins.path.lstat()
    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (pins.identity.st_dev, pins.identity.st_ino):
        raise ValueError('direct transport pin ownership')
    expected = b'client ' + key.strip() + b'\nserver ' + key.strip() + b'\n'
    with pins.path.open('rb') as f:
        if f.read(len(expected) + 1) != expected:
            raise ValueError('direct transport pin drift')
    name = _ROLES[role]
    return ['/usr/bin/ssh', '-F', '/dev/null', tty, '-i',
            '/nonexistent/benchmark/identity', '-o', 'IdentitiesOnly=yes',
            '-o', 'IdentityAgent=none', '-o', 'BatchMode=yes', '-o',
            'ConnectionAttempts=1', '-o', 'ConnectTimeout=5', '-o',
            'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no', '-o',
            'ForwardAgent=no', '-o', 'ClearAllForwardings=yes', '-o',
            'ProxyCommand=none', '-o', 'ProxyJump=none', '-o',
            'GlobalKnownHostsFile=/dev/null', '-o', 'UserKnownHostsFile='+str(pins.path),
            '-o', 'HostKeyAlias='+name, '-o', 'HostKeyAlgorithms=ssh-ed25519',
            '-o', 'Hostname='+facts[role]['management'], '-l', 'example_operator', name]

def _frame(role, stage, pins, tty, remote):
    argv = _prefix(role, stage, pins, tty) + [remote]
    if sum(len(x.encode()) + 1 for x in argv) > 8192:
        raise ValueError('fixed SSH argv bound')
    return argv

def preflight(role, stage, pins):
    remote, data = split(role, stage=stage)
    return _frame(role, stage, pins, '-T', remote), data

def action(role, operation, stage, pins, sealed):
    if role not in _ROLES:
        raise ValueError('fixed role')
    if operation not in _ACTIONS:
        raise ValueError('fixed operation only')
    old = sealed.command(role, operation)
    if old[3] not in ('-T', '-tt') or old[-2] != 'nbsr-'+_ROLES[role]:
        raise ValueError('sealed action frame')
    return _frame(role, stage, pins, old[3], old[-1])

def observer(role, stage, pins):
    return _frame(role, stage, pins, '-T',
                  '/usr/bin/timeout --kill-after=1s 7s /usr/bin/python3 -B -')
