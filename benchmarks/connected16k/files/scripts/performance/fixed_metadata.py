"""Single fixed endpoint metadata account. No binary-write interception."""
import os,json,hashlib,threading
from pathlib import Path
SMALL=16384;LIMIT=524288;EMERGENCY=65536
ROOT_NAMES=('controller.json','events.ndjson','result.json','transferred-readiness.json','completion.ack','failure.json','checksums.sha256')
PEER_NAMES=('command.json','environment.json','executed-binary.json','exit.json','input-readiness.json','pid.json','result.json','validated-result.json','failure.json','forced-cleanup.json','checksums.sha256')
CAPS={**{n:SMALL for n in ROOT_NAMES},**{'peer/'+n:SMALL for n in PEER_NAMES},'peer/build-manifest.json':65536,'peer/resources.ndjson':262144,'peer/recv-errors-sockets.ndjson':65536}
SIDE={'peer/cleanup.json':16384,'peer/ready.json':16384,'peer/server-result.json':16384}
EMERGENCY_NAMES={'failure.json','checksums.sha256','peer/failure.json','peer/checksums.sha256'}
CURRENT=None
class ExtentError(RuntimeError):pass
class Ledger:
 def __init__(self,root):
  self.root=Path(root).resolve();self.used={};self.identities={};self.total=0;self.emergency=0;self.lock=threading.Lock()
 def name(self,path):
  path=Path(path)
  if path.is_symlink() or not path.resolve().is_relative_to(self.root):raise ExtentError('metadata path')
  n=path.resolve().relative_to(self.root).as_posix()
  if n not in CAPS:raise ExtentError('undeclared writer')
  return n
 def debit(self,n,size):
  with self.lock:
   ordinary=n not in EMERGENCY_NAMES;total=self.total if ordinary else self.emergency;cap=LIMIT-EMERGENCY if ordinary else EMERGENCY
   if type(size)!=int or size<0 or self.used.get(n,0)+size>CAPS[n] or total+size>cap:raise ExtentError('metadata extent before write')
   self.used[n]=self.used.get(n,0)+size
   if ordinary:self.total+=size
   else:self.emergency+=size
 def open(self,path,append=False):
  n=self.name(path)
  if not append and n in self.used:raise ExtentError('one-use metadata')
  if append and n in self.used:
   s=path.lstat()
   if path.is_symlink() or (s.st_dev,s.st_ino)!=self.identities[n] or s.st_size!=self.used[n]:raise ExtentError('append identity/size')
  fd=os.open(path,os.O_WRONLY|os.O_CREAT|(os.O_APPEND if append and n in self.used else os.O_EXCL)|getattr(os,'O_NOFOLLOW',0),0o600)
  st=os.fstat(fd);self.identities[n]=(st.st_dev,st.st_ino)
  return Writer(self,n,os.fdopen(fd,'wb',buffering=0))
class Writer:
 def __init__(self,ledger,name,file):self.ledger=ledger;self.name=name;self.file=file
 def write(self,value):
  if type(value)==str:
   if len(value)>CAPS[self.name]:raise ExtentError('text before encoding')
   n=sum(1 if ord(c)<128 else 2 if ord(c)<2048 else 3 if ord(c)<65536 else 4 for c in value)
   self.ledger.debit(self.name,n);raw=value.encode('utf-8')
  elif type(value)==bytes:self.ledger.debit(self.name,len(value));raw=value
  else:raise ExtentError('metadata value')
  if self.file.write(raw)!=len(raw):raise ExtentError('uncertain short write')
  return len(value)
 def flush(self):self.file.flush()
 def close(self):
  if not self.file.closed:self.file.flush();os.fsync(self.file.fileno());self.file.close()
 def __enter__(self):return self
 def __exit__(self,*args):self.close()
def install(root):
 global CURRENT
 if CURRENT is not None:raise ExtentError('one fixed metadata account')
 CURRENT=Ledger(root);return CURRENT
def account():
 if CURRENT is None:raise ExtentError('metadata not reserved before effects')
 return CURRENT
def open_text(path,append=False):return account().open(path,append)
def write_bytes(path,raw):
 with open_text(path) as f:f.write(raw)
def write_json(path,value):
 # Reject representation size before JSON encoder allocation.
 nodes=[0]
 def bound(v,d=0):
  nodes[0]+=1
  if d>8 or nodes[0]>8192:raise ExtentError('JSON structure')
  if type(v)==str:
   if len(v)>SMALL:raise ExtentError('JSON string')
   return 2+sum(2 if c in '\"\\\b\f\n\r\t' else 6 if ord(c)<32 or 127<=ord(c)<=65535 else 12 if ord(c)>65535 else 1 for c in v)
  if v is None:return 4
  if type(v)==bool:return 4 if v else 5
  if type(v)==int:
   if not -(2**63)<=v<2**64:raise ExtentError('JSON integer')
   return len(str(v))
  if type(v)==float:
   import math
   if not math.isfinite(v):raise ExtentError('JSON float')
   return len(repr(v))
  if type(v) in (list,tuple):return 2+max(0,len(v)-1)+sum(bound(x,d+1) for x in v)
  if type(v)==dict:return 2+max(0,len(v)-1)+sum(bound(k,d+1)+1+bound(x,d+1) for k,x in v.items())
  raise ExtentError('JSON type')
 if bound(value)+1>CAPS[account().name(path)]:raise ExtentError('JSON extent before encoding')
 with open_text(path) as f:
  for chunk in json.JSONEncoder(ensure_ascii=True,allow_nan=False,separators=(',',':')).iterencode(value):f.write(chunk)
  f.write('\n')
def copy_readiness(source,target):
 with source.open('rb') as f:raw=f.read(SMALL+1)
 if len(raw)>SMALL:raise ExtentError('readiness input extent')
 write_bytes(target,raw)
def seal_output(root):
 rows=[]
 for f in sorted(root.rglob('*')):
  if f.is_symlink():raise ExtentError('symlink evidence')
  if not f.is_file() or f==root/'checksums.sha256':continue
  n=f.resolve().relative_to(account().root).as_posix()
  allowed={**CAPS,**SIDE,'peer/stdout':1048576,'peer/stderr':1048576}
  if n not in allowed or f.stat().st_size>allowed[n]:raise ExtentError('unqualified side-file extent')
  with f.open('rb') as stream:h=hashlib.file_digest(stream,'sha256').hexdigest()
  rows.append(h+'  '+f.relative_to(root).as_posix()+'\n')
 with open_text(root/'checksums.sha256') as out:
  for row in rows:out.write(row)
