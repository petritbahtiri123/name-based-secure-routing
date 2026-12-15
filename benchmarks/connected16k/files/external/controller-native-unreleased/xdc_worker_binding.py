"""Qualification-only XDC controller context. No execution or admission here."""
import os
from pathlib import Path
import re
import stat
import time

import xdc_clock_gate
import xdc_direct_transport

_HOST = 'controller.example.invalid'
_USER = 'example_operator'
_UID = 60001
_ID = Path('/nonexistent/benchmark/identity')
_BOOT = Path('/proc/sys/kernel/random/boot_id')

def local_context(facts, *, expected_boot):
    if (facts['uid'], facts['user'], facts['host']) != (_UID, _USER, _HOST):
        raise ValueError('XDC controller identity')
    boot, now, key = facts['boot'], facts['now_ns'], facts['key']
    if (not re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', boot)
            or boot != expected_boot or type(now) is not int or now <= 0):
        raise ValueError('XDC controller boot/clock')
    if (not stat.S_ISREG(key.st_mode) or stat.S_IMODE(key.st_mode) != 0o600
            or key.st_uid != _UID or key.st_size != -1 or not facts['readable']):
        raise ValueError('XDC SSH identity metadata')
    return boot, now, (key.st_dev, key.st_ino)

class Worker:
    def __init__(self, expected_boot):
        self._boot, self._last, self._key = local_context(
            self._sample(), expected_boot=expected_boot)

    @staticmethod
    def _sample():
        if os.name != 'posix' or os.getuid() != _UID or os.uname().nodename != _HOST:
            raise ValueError('XDC controller identity')
        import pwd
        with _BOOT.open('r', encoding='ascii') as f:
            boot = f.read(40).strip()
        return dict(uid=os.getuid(), user=pwd.getpwuid(_UID).pw_name,
                    host=os.uname().nodename, boot=boot, now_ns=time.monotonic_ns(),
                    key=_ID.lstat(), readable=os.access(_ID, os.R_OK))

    def check(self):
        _, now, key = local_context(self._sample(), expected_boot=self._boot)
        if key != self._key or now < self._last:
            raise ValueError('XDC worker continuity')
        self._last = now
        return now

    def preflight(self, role, stage, pins):
        self.check()
        return xdc_direct_transport.preflight(role, stage, pins)

    def action(self, role, operation, stage, pins, sealed):
        self.check()
        return xdc_direct_transport.action(role, operation, stage, pins, sealed)

    def observer(self, role, stage, pins):
        self.check()
        return xdc_direct_transport.observer(role,stage,pins)

    def clock(self, receipt, scope):
        return xdc_clock_gate.validate(receipt, scope, controller_boot=self._boot,
                                       now_ns=self.check())
