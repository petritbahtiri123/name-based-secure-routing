"""One fixed attempt-scoped I/O owner. No commands, native dispatch or retry."""
import base64,hashlib,json,multiprocessing,threading,time
from pathlib import Path
# Logical application backing, not interpreter heap/RSS or a kernel I/O guarantee.
IO_TERMS={'parent_base64':87384*5,'parent_request':6*131072,
 'parent_response':9*131072,'worker_request':9*131072+87384+65536,
 'worker_response':10*131072,'previous_response':5*131072,'previous_request':5*131072,
 'retained_records':1024*512,'archive_chunks':3*65536}
IO_REQUIRED=sum(IO_TERMS.values())
RESERVE=((IO_REQUIRED+65535)//65536)*65536
RECEIPT_TERMS={'parent_base64':21848*5,'parent_request':6*32768,'parent_response':9*1024,'worker_request':9*32768+21848+16384,'worker_response':10*1024,'previous_response':5*1024,'previous_request':5*32768,'retained_records':32*512,'raw_and_readback':3*16384+8192}
RECEIPT_RESERVE=((sum(RECEIPT_TERMS.values())+65535)//65536)*65536
WIRE=131072
class IOUnknown(RuntimeError):pass

def worker(conn,root,receipt_only=False):
 import os,stat
 if conn.recv_bytes(6)!=b'BOUND\n':raise ValueError('OS reservation before worker release')
 from process_limit import require_current_limit
 require_current_limit()
 import evidence_budget as disk
 root=Path(root).resolve();archive=None;roles_done=[];validated=False;published=set();normal_bytes=0;failure_bytes=0
 while True:
  raw=conn.recv_bytes(32768 if receipt_only else WIRE);q=json.loads(raw);op=q['op']
  if receipt_only and (op not in ('verified','close') or len(raw)>32768):raise ValueError('receipt-only operation')
  if receipt_only and op=='verified' and (type(q.get('cap'))!=int or not 0<=q['cap']<=16384 or len(q.get('data',''))>21848):raise ValueError('receipt-only input')
  if op not in ('close','verified','archive_begin','archive_chunk','archive_finish','paired_validate','controller_seal'):raise ValueError('fixed paired archive phase only')
  if op=='close':conn.send_bytes(b'{"ok":true}');break
  path=Path(q['path'])
  if not path.resolve().is_relative_to(root):raise ValueError('I/O path outside attempt')
  if op=='verified':
   from controller_files import NAMES
   if path.parent!=root or path.name not in NAMES or path.name in published or q.get('cap')!=16384:raise ValueError('fixed publication slot')
   data=base64.b64decode(q['data'],validate=True)
   if len(data)>16384:raise ValueError('fixed receipt extent')
   if path.name in ('failure.json','driver-failure.json'):
    if failure_bytes+len(data)>32768:raise ValueError('failure file aggregate')
    failure_bytes+=len(data)
   else:
    if normal_bytes+len(data)>131072:raise ValueError('normal file aggregate')
    normal_bytes+=len(data)
   published.add(path.name)
  if op=='controller_seal' and path!=root:raise ValueError('exact controller seal')
  if op=='archive_begin' and path!=root/(q['kind']+'-archive'):raise ValueError('fixed role archive path')
  try:
   if op=='paired_validate':
    if archive is not None or roles_done!=['source','destination'] or validated or path!=root:raise ValueError('fixed completed archive pair')
    validated=True
    from paired_validation import validate
    v=validate(root)
   elif op=='controller_seal':
    from controller_files import seal_local
    v=seal_local(path)
   elif op=='publish_snapshot':
    import receipt_binding
    path.mkdir();v=receipt_binding.publish(base64.b64decode(q['data'],validate=True),path)
   elif op=='archive_begin':
    from archive_io import Archive
    if archive is not None:raise ValueError('one archive')
    if len(roles_done)>=2 or q['kind']!=('source','destination')[len(roles_done)]:raise ValueError('fixed two-role archive order')
    archive=Archive(path,q['kind'],profile='connected-load');v=None
   elif op=='archive_promote':raise ValueError('connected load retains both original archives and extracted trees')
   elif op in ('archive_chunk','archive_finish','archive_promote'):
    if archive is None or path!=archive.root:raise ValueError('archive identity')
    data=base64.b64decode(q['data'],validate=True)
    if op=='archive_chunk':v=archive.append(data)
    else:
     v=archive.finish(data);roles_done.append(archive.role);archive=None
   elif op=='verified':
    data=base64.b64decode(q['data'],validate=True)
    if len(data)>q['cap']:raise ValueError('decoded receipt extent')
    v=disk.verified(path,data,q['cap'])
   elif op=='exclusive':disk.exclusive(path,base64.b64decode(q['data'],validate=True));v=None
   elif op=='claim':v=disk.claim_capture(path,q['kind'],q['cap'])
   elif op=='check':disk.check_dir(path);v=None
   else:raise ValueError('fixed I/O operation')
   reply={'ok':True,'value':v}
  except BaseException as e:reply={'ok':False,'error':type(e).__name__}
  encoded=json.dumps(reply,separators=(',',':')).encode()
  if len(encoded)>(1024 if receipt_only else 131072):raise ValueError('I/O response cap')
  conn.send_bytes(encoded)
 conn.close()

class OwnedIO:
 def __init__(self,root,available,deadline,*,backing,receipt_only=False):
  self.receipt_only=receipt_only
  if type(receipt_only)!=bool or available<(RECEIPT_RESERVE if receipt_only else RESERVE):raise ValueError('I/O reservation before process')
  self.root=str(root);self.deadline=deadline;self.cutoff=deadline;self.failed=False;self.records=[];self.thread=None;self.pending=None;self.lock=threading.Lock()
  self.backing=backing;self.held_name="owned-io";self.backing.claim(self.held_name,RECEIPT_RESERVE if receipt_only else RESERVE)
  try:self._launch()
  except BaseException:
   self.backing.settle(self.held_name,process_exited=False,thread_exited=False,eof=False);raise
 def _launch(self):
  ctx=multiprocessing.get_context('spawn');self.conn,child=ctx.Pipe()
  self.process=ctx.Process(target=worker,args=(child,self.root,self.receipt_only));self.process.start();child.close()
  from process_limit import WindowsJob
  from types import SimpleNamespace
  if __import__('os').name!='nt':
   self.process.terminate();self.process.join(1);raise IOUnknown('Linux ownership qualification pending')
  try:
   self.job=WindowsJob(SimpleNamespace(_handle=self.process.sentinel))
   self.effective=self.job.readback()
   self.conn.send_bytes(b'BOUND\n')
  except BaseException:
   if self.process.is_alive():self.process.terminate()
   self.process.join(1)
   raise
 def validate_pair(self,prior_manager):
  from paired_validation import require_prior_settlement
  try:require_prior_settlement(prior_manager)
  except BaseException:
   if getattr(prior_manager,'close_result',None) is not None:self.failed=True;self.backing.unknown=True
   raise
  self.validation_authorized=True
  try:return self.call('paired_validate',Path(self.root))
  finally:self.validation_authorized=False
 def call(self,op,path=None,*,raw=None,cap=65536,kind=None,deadline=None):
  if op=='paired_validate' and not getattr(self,'validation_authorized',False):raise IOUnknown('prior ownership guard required')
  limit=min(self.deadline,self.cutoff,deadline if deadline is not None else self.deadline)
  if not self.lock.acquire(timeout=max(0,limit-time.monotonic())):
   self.failed=True;raise IOUnknown("I/O serialization deadline")
  try:return self._call(op,path,raw=raw,cap=cap,kind=kind,limit=limit)
  finally:self.lock.release()
 def _call(self,op,path=None,*,raw=None,cap=65536,kind=None,limit):
  if self.failed or len(self.records)>=(32 if self.receipt_only else 1024) or self.thread is not None and self.thread.is_alive():raise IOUnknown('retired/pending I/O')
  if time.monotonic()>=limit:raise IOUnknown('I/O deadline')
  if self.receipt_only and (op not in ('verified','close') or raw is not None and len(raw)>16384 or cap>16384 and op!='close'):raise ValueError('receipt-only request')
  q={'op':op}
  if op!='close':
   if op not in ('verified','exclusive','claim','check','publish_snapshot','archive_begin','archive_chunk','archive_finish','archive_promote','controller_seal','paired_validate') or len(str(path))>1024:raise ValueError('fixed I/O request')
   q['path']=str(path)
  if raw is not None:
   if type(raw)!=bytes or len(raw)>65536 or not 0<=cap<=65536 or len(raw)>cap:raise ValueError('I/O raw extent')
   q.update(data=base64.b64encode(raw).decode('ascii'),cap=cap)
  if op=='archive_begin':
   if kind not in ('source','destination'):raise ValueError('fixed role')
   q['kind']=kind
  if op=='claim':
   if kind not in ('git','manager') or cap>16384:raise ValueError('claim extent')
   q.update(kind=kind,cap=cap)
  # Fixed raw/path limits above reserve the encoding before its allocation.
  encoded=json.dumps(q,separators=(',',':'),ensure_ascii=True).encode()
  if len(encoded)>(32768 if self.receipt_only else WIRE):raise ValueError('I/O wire extent')
  record={'op':op,'sha256':hashlib.sha256(encoded).hexdigest(),'status':'PENDING'};self.records.append(record)
  event=threading.Event();result={};self.pending=record
  def exchange():
   try:self.conn.send_bytes(encoded);result['reply']=json.loads(self.conn.recv_bytes(1024 if self.receipt_only else 131072))
   except BaseException as e:result['error']=type(e).__name__
   finally:event.set()
  self.thread=threading.Thread(target=exchange,daemon=True);self.thread.start()
  if not event.wait(max(0,limit-time.monotonic())):
   self.failed=True;record['status']='UNKNOWN';raise IOUnknown('I/O deadline; ownership retained')
  self.thread.join(0)
  reply=result.get('reply',{})
  if time.monotonic()>=limit or not reply.get('ok'):
   self.failed=True;record['status']='UNKNOWN';raise IOUnknown(result.get('error') or reply.get('error','late I/O'))
  record['status']='VERIFIED';self.pending=None
  return reply.get('value')
 def set_cutoff(self,deadline):
  if self.failed or self.pending is not None or not time.monotonic()<deadline<=self.deadline:raise IOUnknown("I/O stage deadline")
  self.cutoff=deadline
 def phase_two(self,deadline):
  if self.failed or self.pending is not None or getattr(self,'phase2',False) or not time.monotonic()<deadline<=time.monotonic()+60:raise IOUnknown('phase-two owner admission')
  self.phase2=True;self.deadline=deadline;self.cutoff=deadline
 def close(self,deadline):
  if hasattr(self,"terminal_close"):return self.terminal_close
  if not self.failed:
   self.deadline=min(self.deadline,deadline)
   try:self.call('close')
   except IOUnknown:self.failed=True
  if self.failed and self.process.is_alive():self.process.terminate()
  self.process.join(max(0,deadline-time.monotonic()))
  if self.thread is not None:self.thread.join(max(0,deadline-time.monotonic()))
  settled=not self.process.is_alive() and (self.thread is None or not self.thread.is_alive())
  eof=False;eof_error=None
  self.os_peak=self.job.readback()
  if settled:
   try:
    if self.conn.poll(max(0,deadline-time.monotonic())):self.conn.recv_bytes(1)
   except EOFError:eof=True
   except BrokenPipeError as error:
    # CPython PipeConnection._recv_bytes maps ERROR_BROKEN_PIPE to EOF; _poll does not.
    if __import__("os").name=="nt" and getattr(error,"winerror",None)==109:eof=True
    else:eof_error=type(error).__name__
   except (OSError,ValueError) as error:eof_error=type(error).__name__+":"+str(getattr(error,"winerror",None))
   self.conn.close()
  proven=settled and eof and not self.failed and self.process.exitcode==0 and time.monotonic()<deadline
  state=self.backing.settle(self.held_name,process_exited=proven,thread_exited=proven,eof=proven)
  self.terminal_close={'settled':settled,'exit':self.process.exitcode,'uncertain':state!='SETTLED','eof':eof,'eof_error':eof_error,'reservation_state':state}
  if settled:self.job.close()
  return self.terminal_close
 def install(self):
  import evidence_budget,publisher
  evidence_budget.verified=lambda p,b,c:self.call('verified',p,raw=b,cap=c)
  evidence_budget.exclusive=lambda p,b:self.call('exclusive',p,raw=b)
  evidence_budget.claim_capture=lambda p,k,c:self.call('claim',p,kind=k,cap=c)
  evidence_budget.check_dir=lambda p:self.call('check',p)
  publisher.exclusive=evidence_budget.exclusive;publisher.check_dir=evidence_budget.check_dir
