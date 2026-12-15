"""Fixed validation operation inside the existing single I/O owner."""
import os,json,stat,hashlib
from pathlib import Path

def read(root,name):
    path=root/name;st=path.lstat()
    if path.is_symlink() or not stat.S_ISREG(st.st_mode) or not 0<st.st_size<=2097152:raise ValueError('parser file bound')
    with path.open('rb') as f:
        actual=os.fstat(f.fileno())
        if (actual.st_dev,actual.st_ino,actual.st_size,actual.st_mtime_ns)!=(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns):raise ValueError('parser identity')
        raw=f.read(st.st_size+1)
    if len(raw)!=st.st_size:raise ValueError('parser extent')
    return json.loads(raw)

def validate(root):
    from process_limit import require_current_limit
    require_current_limit() # before any parser or archived data imports
    from scripts.performance import linux_native_finite_run as finite
    from scripts.performance import linux_native_pair as pair
    from scripts.performance.linux_native_finite_control import FiniteLedger
    from scripts.performance.recv_error_collection import Session
    from scripts.performance.recv_error_handoff import collector_config
    from load_finalize import independent,complete_counts
    scope=read(root,'validation-input.json')
    if set(scope)!={'config','pins','events','cleanup','expected','observation'}:raise ValueError('fixed validation input')
    independent(scope['expected'],scope['observation'])
    config=scope['config'];ledger=FiniteLedger()
    for role in ('source','destination'):
        for event in scope['events'][role]:ledger.accept(role,json.dumps(event,separators=(',',':')).encode())
        ledger.eof(role)
    def finalizer(output,result):
        session=Session(scope['pins'],collector_config(config))
        for role in ('source','destination'):session.capture(role,output/role)
        result['recv_errors']=session.finish()
    # This worker serializes all operations; no concurrent validator uses these bindings.
    old_pair,old_finite=pair.read,finite.read
    pair.read=finite.read=read
    try:
        result=finite.validate_collected_pair(config,root,ledger=ledger,cleanup=scope['cleanup'],recv_errors_finalize=finalizer)
        counts=complete_counts(root)
    finally:pair.read,finite.read=old_pair,old_finite
    raw=json.dumps(result,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    if len(raw)>65536:raise ValueError('validator result extent')
    return dict(status='PAIRED_VALIDATORS_ACCEPTED',result_sha256=hashlib.sha256(raw).hexdigest(),result_bytes=len(raw),completed=counts['completed'],worker_pid=os.getpid(),result=result)

def require_prior_settlement(manager):
    # Require the actual Manager owner object, not a supplied boolean receipt.
    from scripts.performance.linux_native_lifecycle_coordinator import Manager,require_relay_cleanup
    if type(manager) is not Manager or manager.close_result is None:raise ValueError('actual prior Manager settlement required')
    require_relay_cleanup(manager.close_result)
    if set(manager.children)!={'source','destination'} or any(c.poll() is None for c in manager.children.values()):raise ValueError('prior child pending')
    threads=[*manager.readers.values(),*manager.writers,*manager.close_tasks,*[x[0] for x in manager.capture_budget.pumps]]
    if any(t.is_alive() for t in threads):raise ValueError('prior worker pending')
    if any(not f.closed for f in manager.capture_budget.files):raise ValueError('prior capture pending')
