"""Load-specific evidence gate; no transport, no admission, no native dispatch."""
import json,re
from shared_reservation import shape_size
ROLES=('source','destination')
def independent(expected,observed):
 if set(expected)!=set(ROLES) or set(observed)!=set(ROLES):raise ValueError('both independent roles')
 for role in ROLES:
  e=expected[role];o=observed[role]
  if set(e)!={'run','boot','unit','invocation','pid','start_ticks','cgroup','tls_unit','tls_invocation'}:raise ValueError('exact original scope')
  if any(o.get(k)!=v for k,v in e.items()):raise ValueError('independent identity mismatch')
  if not re.fullmatch('[a-f0-9]{32}',e['invocation']) or type(e['pid'])!=int or e['pid']<=0 or type(e['start_ticks'])!=int or e['start_ticks']<=0:raise ValueError('original process identity')
  if any(o.get(k)!=v for k,v in {'original_pid_absent':True,'cgroup_absent':True,'tls_runtime_absent':True,'pending_jobs':[],'tls_pids':[],'endpoint_pids':[],'mounts_restored':True}.items()):raise ValueError('independent cleanup incomplete')
  if any(type(o.get(k))!=int or not 0<o[k]<2**63 for k in ('observed_monotonic_ns','lifecycle_deadline_ns')) or o['observed_monotonic_ns']>o['lifecycle_deadline_ns']:raise ValueError('cleanup deadline')
 return True

def verify_role(root,frame,role):
 if type(frame)!=bytes or len(frame)>65536:raise ValueError('load binding extent')
 value=json.loads(frame);shape_size(value)
 required={'role','run','unit','invocation','index_sha256','events'}
 if set(value)!=required or value['role']!=role or not re.fullmatch('[a-f0-9]{32}',value['invocation']):raise ValueError('load binding identity')
 from scripts.performance.linux_native_finite_run import check_endpoint
 row=check_endpoint(root,role)
 if row['index_sha256']!=value['index_sha256'] or row['events']!=value['events']:raise ValueError('load live/archive binding')
 env=json.loads((root/'peer/environment.json').read_bytes())
 cell=env['cell']
 if any(cell.get(k)!=v for k,v in {'path':'nbsr','payload_bytes':1024,'streams':8,'outstanding':1,'benchmark_seconds':20,'diagnostic_rate':[16000,1]}.items()) or env.get('warmup_seconds')!=3 or env.get('duration_seconds')!=20:raise ValueError('single standalone16k shape')
 return {'binding':value},{'endpoint':row}

def finalize(config,root,ledger,relay_cleanup,expected,observation,*,recv_errors_finalize=None):
 independent(expected,observation)
 from scripts.performance.linux_native_finite_run import validate_collected_pair
 from scripts.performance.linux_native_paced import read_paced
 result=validate_collected_pair(config,root,ledger=ledger,cleanup=relay_cleanup,recv_errors_finalize=recv_errors_finalize)
 cell=json.loads((root/'source/peer/environment.json').read_bytes())['cell']
 final=read_paced(root/'source/peer/stdout',cell)['final']
 if any(final.get(k)!=v for k,v in {'offered':320000,'issued':320000,'completed':320000,'missed':0,'errors':0,'timeouts':0}.items()):raise ValueError('complete standalone16k accounting')
 return {'status':'CONNECTED_SINGLE16K_EVIDENCE_VERIFIED','strict16k_qualified':False,'result':result}

def complete_counts(root):
 from scripts.performance.linux_native_paced import read_paced
 env=json.loads((root/'source/peer/environment.json').read_bytes());cell=env['cell']
 if env.get('warmup_seconds')!=3 or env.get('duration_seconds')!=20:raise ValueError('warmup/measurement contract')
 final=read_paced(root/'source/peer/stdout',cell)['final']
 if any(final.get(k)!=v for k,v in {'offered':320000,'issued':320000,'completed':320000,'missed':0,'errors':0,'timeouts':0}.items()):raise ValueError('complete standalone16k accounting')
 return final
