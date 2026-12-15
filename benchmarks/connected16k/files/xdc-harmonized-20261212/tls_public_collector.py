"""Read-only public TLS evidence component; not a start action or a permit."""
if __name__ == '__main__':
    raise SystemExit('NATIVE_DISABLED: collector component only')

import hashlib
import os
import re
import stat

LIMIT = 16_384
LIFETIME = 75_000_000_000
IDENTITY = {'unit', 'invocation', 'directory', 'origin_ns', 'runtime_ns'}


def collect_public(role, pinned, expected_digests, snapshot, read_public):
    if role not in ('source', 'destination'):
        raise ValueError('invalid role')
    names = ('ca.der', role + '.der')
    pinned, expected_digests = dict(pinned), dict(expected_digests)
    if (set(pinned) != IDENTITY or pinned['runtime_ns'] != LIFETIME
            or type(pinned['origin_ns']) is not int or pinned['origin_ns'] < 0
            or not re.fullmatch('[0-9a-f]{32}', pinned['invocation'])
            or pinned['invocation'] == '0'*32
            or set(expected_digests) != set(names)):
        raise ValueError('invalid holder or public pins')

    def observe():
        row = dict(snapshot())
        t = row.pop('observed_ns', None)
        if (row != pinned or type(t) is not int
                or not pinned['origin_ns'] <= t < pinned['origin_ns']+LIFETIME):
            raise ValueError('holder identity or deadline')
        return t

    before = observe()
    digests = {}
    for name in names:
        raw = read_public(name, pinned['directory'])
        if type(raw) is not bytes or not 0 < len(raw) <= LIMIT:
            raise ValueError('public TLS file extent')
        digests[name] = hashlib.sha256(raw).hexdigest()
        if digests[name] != expected_digests[name]:
            raise ValueError('public TLS digest')
    after = observe()
    if after <= before:
        raise ValueError('missing post-read observation')
    return {'role': role, 'before': dict(pinned, observed_ns=before),
            'after': dict(pinned, observed_ns=after), 'digests': digests,
            'native_admission': False}


def linux_public_reader(role, directory_fd, *, uid=60002, gid=60002):
    """Bind to the pinned directory descriptor already opened by the caller."""
    if role not in ('source', 'destination'):
        raise ValueError('invalid role')

    def read(name, expected_dir):
        if name not in ('ca.der', role + '.der'):
            raise ValueError('not fixed public TLS data')
        d = os.fstat(directory_fd)
        if (not stat.S_ISDIR(d.st_mode) or (d.st_dev, d.st_ino) != expected_dir
                or (d.st_uid, d.st_gid, stat.S_IMODE(d.st_mode)) != (uid,gid,0o700)):
            raise ValueError('TLS directory descriptor')
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(name, flags, dir_fd=directory_fd)
        with os.fdopen(fd, 'rb') as f:
            a = os.fstat(f.fileno())
            if (not stat.S_ISREG(a.st_mode) or a.st_uid != uid or a.st_gid != gid
                    or a.st_nlink != 1 or not 0 < a.st_size <= LIMIT):
                raise ValueError('public TLS file metadata')
            raw = f.read(LIMIT + 1)
            b = os.fstat(f.fileno())
            if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns) != (
                    b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns) or len(raw) != a.st_size:
                raise ValueError('public TLS file changed')
            return raw

    return read
