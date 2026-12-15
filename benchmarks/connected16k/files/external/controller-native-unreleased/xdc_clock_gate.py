"""Offline prototype: verify clock brackets in the owning XDC boot only."""

def validate(receipt, scope, *, controller_boot, now_ns):
    if not isinstance(receipt,dict) or not controller_boot or type(now_ns) is not int:
        raise ValueError('clock context')
    if receipt.get('origin')!='xdc-monotonic' or receipt.get('controller_boot')!=controller_boot:
        raise ValueError('controller origin or boot')
    if any(not scope.get(k) or receipt.get(k)!=scope[k] for k in ('run','role','boot')):
        raise ValueError('clock scope')
    rows=receipt.get('samples')
    if not isinstance(rows,list) or len(rows)!=3:
        raise ValueError('clock count')
    prev=-1
    last_m=last_u=0
    for row in rows:
        if not isinstance(row,list) or len(row)!=4 or any(type(v) is not int for v in row):
            raise ValueError('clock fields')
        a,m,u,b=row
        if not 0<a<=b<=now_ns or b-a>250_000_000 or now_ns-b>60_000_000_000 or a<=prev or m<=last_m or u<=last_u:
            raise ValueError('clock bracket/freshness')
        prev,last_m,last_u=b,m,u
    return receipt
