"""Before-allocation logical parser reservation. Not interpreter RSS/stack quota."""
import json,stat
CAP=2097152
DEPTH=16
NODES=8192
TOKEN=65536

def scan(raw):
    depth=nodes=token=scalar=0;quoted=escaped=False
    for b in raw:
        if quoted:
            if b==34 and not escaped:quoted=False;token=0
            else:
                token+=1
                if token>TOKEN:raise ValueError('archive token bound')
                if escaped:escaped=False
                elif b==92:escaped=True
            continue
        if b in (123,91,34) or (b not in b' \t\r\n,:}]' and scalar==0):
            nodes+=1
            if nodes>NODES:raise ValueError('archive node bound')
        if b==34:quoted=True;scalar=0
        elif b in (123,91):
            depth+=1;scalar=0
            if depth>DEPTH:raise ValueError('archive depth bound')
        elif b in (125,93):
            depth-=1;scalar=0
            if depth<0:raise ValueError('archive nesting')
        elif b in b' \t\r\n,:':scalar=0
        else:
            scalar+=1
            if scalar>32:raise ValueError('archive scalar bound')
    if quoted or depth:raise ValueError('archive incomplete')
    return nodes

def load(path,backing,name):
    try:return _load(path,backing,name)
    except BaseException:
        backing.unknown=True
        raise

def _load(path,backing,name):
    import os
    st=path.lstat()
    if path.is_symlink() or not stat.S_ISREG(st.st_mode) or not 0<st.st_size<=CAP:raise ValueError('archive input type/extent')
    # Raw + UTF text + decoded string data/temporaries; structural graph charged later.
    backing.claim(name+':wire',8*(st.st_size+1)+4096)
    with path.open('rb') as f:
        actual=os.fstat(f.fileno())
        if (actual.st_dev,actual.st_ino,actual.st_size,actual.st_mtime_ns)!=(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns):raise ValueError('archive input changed')
        raw=f.read(st.st_size+1)
    if len(raw)!=st.st_size:raise ValueError('archive input growth/short read')
    nodes=scan(raw)
    # Declared logical per-node allowance covers container slots/pair lists/scalars.
    # No assertion that it limits CPython arena fragmentation or native thread stacks.
    backing.claim(name+':graph',512*nodes+4096)
    def pairs(rows):
        result={}
        for key,value in rows:
            if key in result:raise ValueError('duplicate archive key')
            result[key]=value
        return result
    def nonfinite(_):raise ValueError('nonfinite archive number')
    def finite(text):
        import math
        value=float(text)
        if not math.isfinite(value):raise ValueError('archive finite float')
        return value
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=nonfinite,parse_float=finite)
