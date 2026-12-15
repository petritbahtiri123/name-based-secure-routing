import sphere16k_archive_second as a
from pathlib import Path
from sphere16k_attempt import retry_path,TWENTYEIGHTH
from sphere16k_once import store
import base64,zlib
d=retry_path(a.ATTEMPT,TWENTYEIGHTH)/'xdc'
stages=a.json.loads((d/'deployment.json').read_bytes())
blob=base64.b64encode(zlib.compress(Path('sphere16k_observe.py').read_bytes(),9)).decode()
a.GUEST="import sys,zlib,base64;sys.argv.append(sys.stdin.read());exec(compile(zlib.decompress(base64.b64decode("+repr(blob)+")),'sphere16k_observe.py','exec'))"
def read(n):return a.json.loads((d/n).read_bytes())
assert a.sha256((d/'attempt.json').read_bytes()).hexdigest()=='57fae5f600b8312fea2fca31a9dc71fd3ecc78c952da79515e7a04a7a8dc00ea'
record=read("attempt.json")
assert record["attempt"]==29 and record["pair_sha256"]=="f997c4d5b516a7037d27da562303aff049cf79cf64a5cbbd1048fb19ee917ba7"
def scope(r):
 h,b=a.TARGETS[r]
 c=record["claims"][r]
 unit=c["service"]
 assert unit=="nbsr-load-"+a.RUN+"-"+r+".service"
 expected=dict(run=a.RUN,boot=b,unit=unit,tls_unit=unit[:-8]+"-tls-expiry.service",cgroup="/system.slice/"+unit,pid=c["pid"],invocation=c["invocation"])
 return dict(role=r,host=h,boot=b,stage=stages[r],op="observe",expected=expected,deadline=c["active_ns"],mounts=read('baseline.json')[r]['mounts'])
def fetch(r,s):
 p=a.direct(r,s)
 assert not p.stderr and p.returncode==0 and 0<len(p.stdout)<=2097152,p.stderr[-300:]
 return a.json.loads(p.stdout)

def post(r):
 s=scope(r)
 del s["stage"]
 row=fetch(r,s)
 assert all(row[k] for k in ('units_absent','cgroup_absent','tls_runtime_absent','original_pid_absent','mounts_restored'))
 assert not any(row[k] for k in ('endpoint_pids','tls_pids','pending_jobs'))
 store(r+"-post.json",a.encode(row),root=d.parent)
 print(r,"clean")
