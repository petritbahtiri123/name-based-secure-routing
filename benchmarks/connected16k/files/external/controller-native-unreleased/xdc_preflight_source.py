"""Platform-neutral producer for the read-only qualification preflight.

Only builds the guest request; does not open an SSH connection or admit a run.
"""
import json
import re
import shlex


def split(role, *, stage):
    if role not in ('source', 'destination'):
        raise ValueError('fixed role')
    candidate = stage / 'candidate'
    admin = stage / 'connected16k-disabled-package01/contracts/ADMIN-FRESH.json'

    def read(path, limit):
        with path.open('rb') as f:
            data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError('preflight source extent')
        return data

    run_spec = json.loads(read(admin, 65536))
    run = run_spec['run']
    if not re.fullmatch('[a-f0-9]{32}', run):
        raise ValueError('run')
    source = read(candidate / 'readonly-template.py', 16384).decode()
    source = source.replace('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', run)
    if role == 'destination':
        source = source.replace('client.infra.', 'server.infra.').replace('-source', '-destination')
    spec = run_spec['roles'][role]
    if spec['unit'] not in source or spec['control'] not in source:
        raise ValueError('producer scope')
    pins = json.loads(read(candidate / 'EXECUTABLE-PINS.json', 16384))[role]
    if not pins or any(v is None for v in pins.values()):
        raise ValueError('EXPECTED_EXECUTABLE_PINS_MISSING')
    aliases = json.loads(read(candidate / 'ALIAS-PINS.json', 8192))
    source = source.replace('EXECUTABLE_PATHS', repr(pins))
    payload = source.replace('ALIAS_BINDING', repr(aliases[role])).encode()
    if len(payload) > 23446:
        raise ValueError('fixed preflight input bound')
    return shlex.join(['/usr/bin/timeout', '--kill-after=2s', '15s', '/usr/bin/python3', '-B', '-']), payload
