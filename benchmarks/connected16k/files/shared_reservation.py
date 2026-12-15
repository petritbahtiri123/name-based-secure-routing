"""Fixed connected-flow logical backing/file ledger. Not Python heap or RSS.
All slots are reserved together before caller effects; none are refunded, even
on failure. Exact immutable inputs are inventoried, never a sampled occupancy.
"""
import os,json,math,hashlib,stat,threading
from pathlib import Path
STAGED_TREE=1184893
STAGED_ZIP=1228532
CAP=2097152
RECEIPT=16384
LAPTOP_CAP=26642782
FILE_DATA_CAP=11534336
FILES={'wire':CAP,'expanded':CAP,'extracted':CAP,'stderr':RECEIPT,'archive_receipt':RECEIPT,'cleanup_receipt':RECEIPT,'transfer_receipt':RECEIPT,'role_receipt':RECEIPT,'failure_receipt':RECEIPT}

def shape_size(v,depth=0,counter=None):
 # Count before JSON text or encoded bytes exist. Matches ASCII dumps below.
 if counter is None:counter=[0]
 counter[0]+=1
 if depth>8 or counter[0]>8192:raise ValueError('receipt structure bound')
 if v is None:return 4
 if type(v)==bool:return 4 if v else 5
 if type(v)==int:
  if not -(2**63)<=v<2**64:raise ValueError('receipt integer')
  return len(str(v))
 if type(v)==float:
  if not math.isfinite(v):raise ValueError('receipt finite float')
  return len(repr(v))
 if type(v)==str:
  if len(v)>RECEIPT:raise ValueError('receipt token')
  n=2
  for c in v:
   x=ord(c);n+=2 if c in '\"\\\b\f\n\r\t' else 6 if x<32 or 127<=x<=65535 else 12 if x>65535 else 1
  return n
 if type(v)==dict:
  if len(v)>64 or any(type(k)!=str for k in v):raise ValueError('receipt fields')
  return 2+max(0,len(v)-1)+sum(shape_size(k,depth+1,counter)+1+shape_size(x,depth+1,counter) for k,x in v.items())
 if type(v) in (list,tuple):
  if len(v)>64:raise ValueError('receipt items')
  return 2+max(0,len(v)-1)+sum(shape_size(x,depth+1,counter) for x in v)
 raise ValueError('receipt type')

def profile(source_bytes,source_zip_bytes):
 if type(source_bytes)!=int or type(source_zip_bytes)!=int or source_bytes<=0 or source_zip_bytes<source_bytes:raise ValueError('measured source census')
 # Existing pinned staged inventory plus its measured ZIP_STORED representation.
 native_tree=STAGED_TREE;native_zip=STAGED_ZIP
 from owned_io import RESERVE as io_reserve, RECEIPT_RESERVE
 slots={**FILES,'staged_tree':native_tree,'staged_zip':native_zip,'controller_tree':source_bytes,'controller_zip':source_zip_bytes,
 'startup_session':262144,'capture_lanes':393216+352256,'operator_publication':524288,
 'archive_owner':2*108544, # Both transfer records survive serial worker use.
 'promotion_receipts':2*16384, # Fixed transfer collector; filesystem buffers charged in owned_io.
 'inflate_and_copy':0,
 # Three unpacked small-receipt byte strings. Parsed result backing is in owned_io.
 'nested_readback':2*65536, # Both role frames remain retained.

 'manager_decoded':8*13*RECEIPT+2*4*9*RECEIPT,
 'ustar_metadata':1000*256*4*4+65536,
 # Text, bytes and independent readback, pessimistic UTF-32 text.
 'nested_encoding':6*RECEIPT,
 # Fixed metadata manifests, slots, counters, command and path representations.
 'orchestration_metadata':40960,'preparation_files':16384,'inventory_and_slots':262144,
 'owned_io':io_reserve,'emergency_io':RECEIPT_RESERVE,'failure_probe_backing':8192,'snapshot_owner':0 # Both snapshots are retained in the single 655360 B producer owner.
,'small_receipt_files':131072}
 return slots

def file_data_admission(slots):
 total=sum(FILES.values())+slots['promotion_receipts']+sum(slots[k] for k in ('staged_tree','staged_zip','controller_tree','controller_zip'))+14*(16384+1024+128)+(4096+1024+128)+1024+slots['operator_publication']+slots['inventory_and_slots']+slots['preparation_files']+slots['small_receipt_files']+slots['orchestration_metadata']
 if total>FILE_DATA_CAP:raise ValueError('file-data admission before effects')
 return total

class Reservation:
 def __init__(self,capacity,source_bytes,source_zip_bytes):
  self.slots=profile(source_bytes,source_zip_bytes);self.required=sum(self.slots.values());self.file_data=file_data_admission(self.slots)
  if type(capacity)!=int or not self.required<=capacity<=LAPTOP_CAP:raise ValueError('shared aggregate refusal before effects: '+str(self.required))
  self.capacity=capacity;self.held=self.required;self.peak=self.required;self.claims={};self.lock=threading.Lock();self.failed=False;self.reads=0;self.encoding=False
 def claim(self,name,path):
  with self.lock:
   if name not in FILES or name in self.claims:
    self.failed=True;raise ValueError('fixed one-use reservation slot')
   resolved=os.path.abspath(path)
   if len(resolved)>1024:raise ValueError('owned path extent')
   self.claims[name]={'path':resolved,'used':0,'settled':False}
 def before_write(self,name,n):
  with self.lock:
   c=self.claims[name]
   if type(n)!=int or n<0 or c['used']+n>self.slots[name]:self.failed=True;raise ValueError('shared file extent before write')
   c['used']+=n
 def settle(self,name):
  with self.lock:self.claims[name]['settled']=True
 def publish(self,name,path,row):
  if self.failed and name!='failure_receipt':raise ValueError('retired publication')
  self.claim(name,path)
  with self.lock:
   if self.encoding:
    self.failed=True;raise ValueError('single nested publication owner')
   self.encoding=True
  try:
   size=shape_size(row)
   if size>RECEIPT:raise ValueError('nested receipt cap before serialization')
   self.before_write(name,size)
   raw=json.dumps(row,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
   if len(raw)!=size:raise ValueError('serialization reconciliation')
   from evidence_budget import verified
   digest=verified(Path(path),raw,RECEIPT)
   if self.failed and name!='failure_receipt':raise ValueError('publication retired before ACK')
   self.settle(name);self.claims[name]['sha256']=digest
   return digest
  except BaseException:self.failed=True;raise
  finally:
   # Representation may be retained by exception traceback; its reservation is NOT refunded.
   with self.lock:self.encoding=False
 def report(self):
  return dict(required=self.required,held=self.held,peak=self.peak,capacity=self.capacity,failed=self.failed,claims=self.claims,slots=self.slots,reads=self.reads,refunds=0)


def census(directory,names):
 rows={}
 for name in names:
  if type(name)!=str or len(name)>64 or Path(name).name!=name:raise ValueError('source inventory name')
  p=Path(directory)/name;s=p.lstat()
  if p.is_symlink() or not stat.S_ISREG(s.st_mode) or s.st_size>65536:raise ValueError('source inventory extent')
  h=hashlib.sha256();n=0
  with p.open('rb') as f:
   for block in iter(lambda:f.read(4096),b''):
    n+=len(block)
    if n>65536:raise ValueError('source growth')
    h.update(block)
  if n!=s.st_size:raise ValueError('source size changed')
  rows[name]=dict(bytes=n,sha256=h.hexdigest())
 total=sum(v['bytes'] for v in rows.values())
 # ZIP_STORED: local header30 + name, central46 + name, EOCD22; no extras/comments.
 zip_bytes=total+sum(76+2*len(n.encode('ascii')) for n in names)+22
 return rows,total,zip_bytes

def precheck_ustar(path):
 with Path(path).open('rb') as f:return precheck_ustar_stream(f,Path(path).stat().st_size)

def precheck_ustar_stream(f,size):
 if type(size)!=int or not 0<=size<=CAP:raise ValueError('expanded extent')
 pos=0;count=0
 while pos+512<=size:
  h=f.read(512);pos+=512
  if h==bytes(512):return count
  count+=1
  if count>1000 or h[257:263]!=b'ustar\0' or h[156:157] not in (b'0',b'\0',b'5'):raise ValueError('fixed USTAR format/entry extent')
  try:n=int(h[124:136].rstrip(b'\0 ').lstrip(b' ') or b'0',8)
  except ValueError:raise ValueError('USTAR size') from None
  if n<0 or pos+((n+511)//512)*512>size:raise ValueError('USTAR payload extent')
  pos+=((n+511)//512)*512;f.seek(pos)
 raise ValueError('USTAR termination missing')



def verify_staged_inputs(*,inventory=False):
 base=Path(__file__).resolve().parent
 with (base/'CANDIDATE-INVENTORY.json').open('rb') as f:raw=f.read(32769)
 if len(raw)>32768 or hashlib.sha256(raw).hexdigest()!='d79d07f36e355e3cac0dfe661b67a5abd14e4597f972bae532efd723a1d77716':raise ValueError('staged inventory pin')
 rows=json.loads(raw);root=(base/'candidate').resolve();total=0
 if len(rows)!=159:raise ValueError('staged inventory count')
 for name,item in rows.items():
  p=root/name
  if len(name)>256 or p.is_symlink() or not p.resolve().is_relative_to(root):raise ValueError('staged input path')
  s=p.lstat()
  if not stat.S_ISREG(s.st_mode) or not 0<=s.st_size<=65536 or s.st_size!=item['bytes']:raise ValueError('staged input extent')
  h=hashlib.sha256();seen=0
  with p.open('rb') as f:
   for block in iter(lambda:f.read(4096),b''):
    seen+=len(block)
    if seen>item['bytes']:raise ValueError('staged input growth')
    h.update(block)
  if seen!=item['bytes'] or h.hexdigest()!=item['sha256']:raise ValueError('staged input digest')
  total+=seen
 zipped=total+sum(76+2*len(n.encode('utf-8')) for n in rows)+22
 if (total,zipped)!=(1179444,1202530):raise ValueError('staged input census')
 return rows if inventory else (total,zipped)
