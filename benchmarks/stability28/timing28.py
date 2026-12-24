"""Offline scheduling and close checks. No manager connection or placement."""
import threading

from stability import NS, ROLES, require


def read_shift(role,origin,stamp_row):
    # A one-time phase hint from the already checked boot/realtime pair.
    # The hint has no authority over workload timing or the watch deadline.
    require(role in ROLES)
    # Account for stagger's extra half-cycle on the destination.
    # Use the same base on both guests. With the half-cycle offset, the
    # ordinary UTC phases modulo 125 ms are 90 ms and 27.5 ms.
    base=90_000_000
    return (base-(origin+stamp_row[3]-stamp_row[2]))%125_000_000


def stagger(role,now,deadline,shift=0):
    """Advance an ordinary pulse to separate the two guests' read bursts."""
    require(role in ROLES and now<deadline)
    phase=now%(20*NS)
    if not (0<=now<1800*NS and 100_000_000<=phase<19*NS):
        return deadline
    offset=0 if role=='source' else 62_500_000
    ahead=(offset+shift-now)%125_000_000
    if ahead<10_000_000:return deadline
    return min(deadline,now+ahead)


def next_sample(role, sampled, origin):
    require(role in ROLES)
    final = role == 'destination' and sampled - origin >= 1800 * NS + 650_000_000
    return sampled + (125_000_000 if final else 500_000_000)


def confirm_close(reader, boot, sleep):
    require(reader.thread==threading.get_ident())
    require(reader.conn.close_sync(None) is True)
    # Only observe this connection. No second close, query or new
    # authorization. This runs inside the same 250 ms snapshot budget.
    start=boot()
    for _ in range(41):
        closed=reader.conn.is_closed()
        require(0<=boot()-start<=2_000_000)
        if closed is True:return
        sleep(.00005)
    require(False)
