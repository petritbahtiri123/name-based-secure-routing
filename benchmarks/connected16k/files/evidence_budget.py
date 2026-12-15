"""One per-role disk evidence allocation; claims survive failures/restarts."""
import os,json,hashlib,stat
CAP=2097152
# 18 fixed manager operations, 5 Git streams; 32 bounded named receipts.
# Each capture has two raw files + metadata + exclusive claim marker.
# Reserve every tar header, padded body, root entry, EOF and record padding.
def tar_bound(sizes):
 n=512+sum(512+((s+511)//512)*512 for s in sizes)+1024
 return ((n+10239)//10240)*10240
SIZES=[1024]+18*[16384,0,1024,128]+5*[4096,0,1024,128]+32*[16384,128]
# stdout/stderr split can add one extra padding block per operation.
BOUND=tar_bound(SIZES)+23*512
assert BOUND<CAP
BODY=json.dumps({'version':1,'cap':CAP,'reserved_ustar':BOUND},sort_keys=True).encode()
def check_dir(root):
 s=root.lstat()
 if root.is_symlink() or not stat.S_ISDIR(s.st_mode) or (os.name=='posix' and s.st_uid!=os.getuid()):raise ValueError('owned evidence directory')
def exclusive(path,raw):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
 with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
 if os.name=='posix':
  fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
  try:os.fsync(fd)
  finally:os.close(fd)
def verified(path,raw,cap):
 if len(raw)>cap:raise ValueError('publication extent')
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
 with os.fdopen(fd,'wb') as f:
  f.write(raw);f.flush();os.fsync(f.fileno());identity=os.fstat(f.fileno())
 fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0));digest=hashlib.sha256();seen=0
 with os.fdopen(fd,'rb') as f:
  st=os.fstat(f.fileno())
  if not stat.S_ISREG(st.st_mode) or (st.st_dev,st.st_ino)!=(identity.st_dev,identity.st_ino):raise ValueError('publication identity')
  while True:
   block=f.read(4096)
   if not block:break
   seen+=len(block)
   if seen>len(raw):raise ValueError('publication growth')
   digest.update(block)
 if seen!=len(raw) or digest.digest()!=hashlib.sha256(raw).digest():raise ValueError('publication readback')
 if os.name=='posix':
  fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
  try:os.fsync(fd)
  finally:os.close(fd)
 return digest.hexdigest()

def initialize(root):
 check_dir(root);p=root/'evidence-budget.json'
 try:exclusive(p,BODY)
 except FileExistsError:
  if p.is_symlink() or p.stat().st_size!=len(BODY) or p.read_bytes()!=BODY:raise ValueError('budget identity')
def claim_capture(root,kind,cap):
 initialize(root)
 count,limit=(5,4096) if kind=='git' else (18,16384)
 if cap>limit:raise ValueError('capture exceeds role allocation before spawn')
 for i in range(count):
  name='claim-'+kind+'-'+str(i)
  try:exclusive(root/name,b'RESERVED; no refund on failure\n');return name
  except FileExistsError:continue
 raise ValueError('role capture slots exhausted before spawn')
