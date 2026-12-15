"""Fixed local capture reservation. No remote dispatch or process authority."""
import os,time,threading,json
CHUNK=4096
MANAGER_CAP=1048576
PEER_CAP=1048576
class CaptureLimit(RuntimeError):pass
class Budget:
 def __init__(self,root,limit):
  if type(limit)!=int or not 0<limit<=1048576:raise ValueError('capture reservation')
  self.root=root.resolve();self.limit=limit;self.used=0;self.failed=None;self.lock=threading.Lock();self.files=[];self.pumps=[]
 def fail(self,reason):
  with self.lock:self.failed=self.failed or reason
 def check(self):
  if self.failed:raise CaptureLimit(self.failed)
 def open(self,path):
  if path.parent.resolve()!=self.root or path.is_symlink():raise ValueError('capture path')
  if len(self.files)>=5:raise ValueError('fixed capture file count')
  f=path.open('xb',buffering=0);self.files.append(f);return f
 def write(self,f,raw):
  if type(raw)!=bytes or len(raw)>65536:raise ValueError('capture chunk')
  with self.lock:
   remaining=self.limit-self.used;n=min(remaining,len(raw))
   if n:
    self.used+=n # debit BEFORE side effect; no refunds after short/uncertain writes
    try:
     if f.write(memoryview(raw)[:n])!=n:raise OSError('short capture write')
    except BaseException:self.failed=self.failed or 'capture write unknown';raise
   if n<len(raw):self.failed=self.failed or 'aggregate capture overflow';raise CaptureLimit(self.failed)
 def record(self,f,value):
  # Conservatively reserve representation before encoding; exact write charge follows.
  nodes=[0]
  def bound(v,d=0):
   nodes[0]+=1
   if d>8 or nodes[0]>8192:raise CaptureLimit('record structure')
   if isinstance(v,str):
    if len(v)>65536:raise CaptureLimit('record token')
    return 2+12*len(v)
   if v is None or type(v) in (bool,int,float):return 32
   if type(v) in (list,tuple):return 2+sum(1+bound(x,d+1) for x in v)
   if type(v)==dict:return 2+sum(2+bound(k,d+1)+bound(x,d+1) for k,x in v.items())
   raise CaptureLimit('record type')
  if bound(value)>65536:self.fail('record encoding bound');self.check()
  raw=(json.dumps(value,allow_nan=False,separators=(',',':'))+'\n').encode()
  self.write(f,raw)
 def attach(self,stream,f):
  if len(self.pumps)>=2:raise ValueError("fixed two-stream reservation")
  done=threading.Event()
  def drain():
   try:
    while True:
     raw=stream.read(CHUNK)
     if not raw:break
     try:self.write(f,raw)
     except BaseException:self.fail('capture rejected') # keep draining; owner must settle exact child
   except BaseException:self.fail('capture reader unknown')
   finally:done.set()
  t=threading.Thread(target=drain,daemon=True);self.pumps.append((t,done,stream));t.start()
 def settle(self,deadline):
  for t,done,stream in self.pumps:
   t.join(max(0,deadline-time.monotonic()))
   if t.is_alive() or not done.is_set():self.fail('capture EOF unknown');continue
   stream.close()
  if any(t.is_alive() for t,_,_ in self.pumps):raise CaptureLimit('capture EOF unknown') # do not close underneath an unsettled writer
 def close(self,deadline):
  self.settle(deadline)
  for f in self.files:
   if not f.closed:f.flush();os.fsync(f.fileno());f.close()
  self.check()
