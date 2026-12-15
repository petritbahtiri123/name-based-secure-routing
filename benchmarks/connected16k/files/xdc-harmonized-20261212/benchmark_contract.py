"""Pure six-cell benchmark contract; no remote calls or workload launch."""
if __name__ == '__main__': raise SystemExit('USER_PROFILE_NATIVE_DISABLED: offline review copy')
import math
MIB=1024**2
LEVELS=(1,2,4,8,16,32)
ERRORS=('errors','corrupt','missing','duplicates','wrong_request')
def duration(seconds):
 if type(seconds) is not int or seconds not in (20,300):raise ValueError('explicit20s smoke or300s measurement only')
 return seconds
class Deadline:
 def __init__(self,t0,seconds):
  self.t0=t0;self.seconds=duration(seconds)
  if not isinstance(t0,(int,float)) or not math.isfinite(t0):raise ValueError('monotonic origin')
 def remaining(self,stage,now):
  bounds={'work':330,'collection':370,'finalization':410,'coordinator':420,'wrapper':430} if self.seconds==300 else {'work':60,'collection':80,'finalization':110,'coordinator':120,'wrapper':120}
  if not math.isfinite(now) or now<self.t0:raise ValueError('clock')
  remaining=self.t0+bounds[stage]-now
  if remaining<=0:raise TimeoutError(stage+' cutoff')
  return remaining
 def can_measure(self,now):
  if self.remaining('work',now)<3+self.seconds:raise TimeoutError('full warmup and measurement cannot fit')
def tls_remaining(remaining,*,endpoint=False):
 if type(remaining) not in (int,float) or not math.isfinite(remaining) or remaining<(420 if endpoint else 450):raise ValueError('nonrenewable TLS lease insufficient')
class Guard:
 def __init__(self,*,connections,t0,monitor_progress=True, artifact_mib=406):
  if type(connections) is not int or connections not in LEVELS:raise ValueError('unauthorized connection count')
  if artifact_mib not in (406,600):raise ValueError("artifact cap")
  self.artifact_mib=artifact_mib
  self.monitor_progress=monitor_progress
  self.n=connections;self.prior=None;self.high_since=None;self.net_streak=0;self.last_progress=[t0]*connections;self.completed=[0]*connections
 def progress(self,pair,total,now):
  if type(pair) is not int or not 0<=pair<self.n or type(total) is not int or total<=self.completed[pair]:raise ValueError('invalid/nonadvancing progress')
  if not math.isfinite(now) or now<self.last_progress[pair]:raise ValueError('progress clock')
  self.last_progress[pair]=now;self.completed[pair]=total
 def sample(self,*,now,memory,tasks,available,disk_free,task_bytes,tx,rx,drops,errors,oom,pids_denied,route):
  if not math.isfinite(now):raise ValueError('sample clock')
  if any(type(x) is not int or x<0 for x in [memory,tasks,available,disk_free,task_bytes,tx,rx,drops,errors,oom,pids_denied]):raise ValueError('invalid resource sample')
  if available<2*1024**3 or disk_free<2*1024**3 or task_bytes>self.artifact_mib*MIB:raise RuntimeError('remote reserve/budget')
  if tasks>112 or oom or pids_denied or route!='eth1':raise RuntimeError('aggregate task/OOM/route guard')
  if memory>460*MIB:
   if self.high_since is None:self.high_since=now
   if now-self.high_since>=5:raise RuntimeError('memory above460MiB for5s')
  else:self.high_since=None
  if self.prior:
   p=self.prior;dt=now-p['now']
   if not 0<dt<=2:raise RuntimeError('supervision gap')
   if min(tx-p['tx'],rx-p['rx'],drops-p['drops'],errors-p['errors'])<0:raise RuntimeError('interface counters reset')
   if drops>p['drops'] or errors>p['errors']:raise RuntimeError('interface errors/drops')
   high=max(tx-p['tx'],rx-p['rx'])*8/dt>300_000_000
   self.net_streak=self.net_streak+1 if high else 0
   if self.net_streak>=2:raise RuntimeError('network300Mbit/s two samples')
  if self.monitor_progress and any(now-p>=10 for p in self.last_progress):raise RuntimeError('no application progress10s')
  self.prior={'now':now,'tx':tx,'rx':rx,'drops':drops,'errors':errors}
def validate_cell(rows,*,connections,seconds,cleanup):
 duration(seconds)
 if len(rows)!=connections or connections not in LEVELS or cleanup is not True:raise ValueError('cardinality/cleanup')
 for r in rows:
  if r.get('streams')!=4 or r.get('payload_bytes')!=1024 or r.get('outstanding_per_stream')!=1:raise ValueError('cell shape')
  if any(r.get(k)!=0 for k in ERRORS) or r.get('completed_operations',0)<=0:raise ValueError('integrity')
  if not seconds*1e9<=r.get('measured_ns',-1)<=(seconds+5)*1e9:raise ValueError('full measured duration missing')
def next_level(index,*,previous_goodput,current_goodput,previous_p99,current_p99):
 if type(index) is not int or not 0<=index<len(LEVELS):raise ValueError('cell index')
 if index==len(LEVELS)-1:return None
 for x in [previous_goodput,current_goodput,previous_p99,current_p99]:
  if type(x) not in (int,float) or not math.isfinite(x) or x<=0:raise ValueError('comparison metric')
 if current_goodput<previous_goodput*1.05 or (current_p99>2*previous_p99 and current_goodput<=previous_goodput):return None
 return LEVELS[index+1]
