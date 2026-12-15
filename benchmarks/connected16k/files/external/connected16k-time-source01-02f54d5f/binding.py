"""Inactive clock join and fixed no-load proposal; no network/dispatch API."""
import pathlib,json,hashlib,re
P=pathlib.Path(__file__).resolve().parent
BASE=P.parent/'connected16k-disabled-package01'
BASE_PIN='30ca7a93c787a336fdc9019ed59ff12542dbb0ec238fb9abf357e74524615744'
# Empty until independently reviewed source documentation AND qualification
# observation are pinned. A caller-supplied grant cannot populate this registry.
APPROVED_SOURCES={}
NS=1000000000

def unique(pairs):
 row={}
 for k,v in pairs:
  if k in row:raise ValueError('duplicate field')
  row[k]=v
 return row

def integer(v):
 if type(v)!=int or not 0<=v<2**63:raise ValueError('bounded integer')
 return v

def interval(rows):
 if type(rows)!=list or len(rows)!=3:raise ValueError('three serial brackets')
 lo,hi=-2**63,2**63;previous=-1
 for row in rows:
  if type(row)!=dict or set(row)!={'send_ns','remote_ns','receive_ns'}:raise ValueError('bracket schema')
  s,r,a=(integer(row[k]) for k in ('send_ns','remote_ns','receive_ns'))
  if not previous<=s<=a or a-s>250000000:raise ValueError('serial bracket250ms')
  lo=max(lo,r-a);hi=min(hi,r-s);previous=a
 if lo>hi:raise ValueError('inconsistent intervals')
 return lo,hi

def compose(raw,expected,source):
 return _compose(raw,expected,source,APPROVED_SOURCES)

def _compose(raw,expected,source,registry):
 # registry injection is solely the offline test boundary, never native authority.
 if type(raw)!=bytes or len(raw)>16384:raise ValueError('shared16KiB input')
 row=json.loads(raw,object_pairs_hook=unique)
 if type(row)!=dict or set(row)!={'identity','t0_ns','now_ns','controller_xdc','roles'}:raise ValueError('measurement schema')
 if set(expected)!={'run','controller','xdc','source','destination','route_pin'} or row['identity']!=expected or any(type(v)!=str or not v for v in expected.values()):raise ValueError('fresh clocks/run/route')
 if type(source)!=dict or source.get('document_sha256') not in registry or registry[source['document_sha256']]!=source:raise ValueError('approved qualified time source unavailable')
 if set(source)!={'document_sha256','contract','clock_ids','from_ns','through_ns','limits_ns','observation_sha256'} or source['contract']!='offset-excursion-over-original-horizon' or source['clock_ids']!=expected:raise ValueError('qualified source contract')
 if any(not re.fullmatch('[0-9a-f]{64}',source[k]) for k in ('document_sha256','observation_sha256')):raise ValueError('document/observation pin')
 t0=integer(row['t0_ns']);now=integer(row['now_ns']);end=t0+127*NS
 if not t0<=now<t0+20*NS or not integer(source['from_ns'])<=t0 or integer(source['through_ns'])<end:raise ValueError('original readiness/source horizon')
 limits=source['limits_ns']
 if type(limits)!=dict or set(limits)!={'controller_xdc','xdc_source','xdc_destination'}:raise ValueError('documented excursion bounds')
 for v in limits.values():integer(v)
 cx=interval(row['controller_xdc']);dx=limits['controller_xdc']
 if any(not t0<=r['send_ns']<=r['receive_ns']<=now for r in row['controller_xdc']):raise ValueError('controller bracket freshness')
 if set(row['roles'])!={'source','destination'}:raise ValueError('both roles')
 out={}
 for role in ('source','destination'):
  rows=row['roles'][role];xg=interval(rows)
  # Require the entire inferred Windows interval of each XDC event to be fresh.
  if any(r['send_ns']-cx[1]-dx<t0 or r['receive_ns']-cx[0]+dx>now for r in rows):raise ValueError('XDC to original controller freshness')
  drift=dx+limits['xdc_'+role]
  out[role]=dict(run=expected['run'],boot=expected[role],role=role,t0_ns=t0,offset_lo_ns=cx[0]+xg[0],offset_hi_ns=cx[1]+xg[1],drift_ns=drift,valid_through_ns=end)
 return out

def select_holder(run):
 if type(run)!=str or not re.fullmatch('[0-9a-f]{32}',run):raise ValueError('fresh run syntax')
 raw=(BASE/'MANIFEST.json').read_bytes()
 if hashlib.sha256(raw).hexdigest()!=BASE_PIN:raise ValueError('base seal')
 manifest=json.loads(raw);path=BASE/'contracts/ACTIONS.PROPOSED.json';raw=path.read_bytes()
 if hashlib.sha256(raw).hexdigest()!=manifest['contracts/ACTIONS.PROPOSED.json']['sha256']:raise ValueError('action pin')
 actions=json.loads(raw)['actions'];old='0367b5f0da8a4f73ae22384fbbd15cd6'
 if run==old:raise ValueError('historical run cannot be reused')
 for role,ops in actions.items():
  tls=ops['start_tls']
  if tls.count('--property=RuntimeMaxSec=75')!=1 or tls.count('--property=TimeoutStopSec=5')!=1 or tls[-2:]!=['/usr/bin/sleep','600']:raise ValueError('frozen holder shape')
  tls[tls.index('--property=RuntimeMaxSec=75')]='--property=RuntimeMaxSec=600'
  for op,argv in ops.items():ops[op]=[x.replace(old,run) for x in argv]
  if ops['start_endpoint'][-3:]!=['--qualification-only','--role',role]:raise ValueError('no-load only')
 pins={r:{op:hashlib.sha256(('\0'.join(argv)).encode()).hexdigest() for op,argv in ops.items()} for r,ops in actions.items()}
 return dict(purpose='NOLOAD_PROPOSAL_ONLY',native_enabled=False,run=run,actions=actions,action_pins=pins,required_initial_remaining=570,required_peer_remaining=420,requires='fresh staged scope and qualified clock/lease records; reviewed paired action release')

if __name__=='__main__':raise SystemExit('NATIVE_DISABLED: no approved qualified time source; proposal only')
