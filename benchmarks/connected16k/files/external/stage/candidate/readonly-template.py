import os,pathlib,stat,json,hashlib,subprocess,select,time,socket,resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_AS,(67108864,67108864))
assert os.getuid()==60002
assert socket.gethostname()=='client.example.invalid'
boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
assert len(boot)==36
names=['nbsr-noload-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-source.service', 'nbsr-noload-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-source-tls-expiry.service']
def capture(argv,cap,seconds):
 p=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 b=bytearray();end=time.monotonic()+seconds
 try:
  while True:
   if time.monotonic()>=end:raise RuntimeError('fixed query timeout')
   ready,_,_=select.select([p.stdout],[],[],min(.02,max(0,end-time.monotonic())))
   if ready:
    x=os.read(p.stdout.fileno(),min(1024,cap+1-len(b)))
    if not x:break
    b.extend(x)
    if len(b)>cap:raise RuntimeError('fixed query output cap')
  if p.wait(timeout=max(.01,end-time.monotonic()))!=0:raise RuntimeError('fixed query exit')
  return bytes(b)
 finally:
  if p.poll() is None:p.kill();p.wait(timeout=1)
  p.stdout.close()
b=capture(['/usr/bin/systemctl','--system','show','--property=UnitPath,Version'],8192,3)
props=dict(line.split('=',1) for line in b.decode().strip().splitlines());version=props['Version'];paths=props['UnitPath'].split();assert 0<len(paths)<=32
assert all(x.startswith('/') and len(x)<256 for x in paths)
dirs={'service.d'}
for name in names:
 dirs.add(name+'.d');stem=name[:-8]
 for i,ch in enumerate(stem):
  if ch=='-':dirs.add(stem[:i+1]+'.service.d')
rows=[];errors=[];seen=0;total=0
for root in paths:
 for rel in sorted(dirs|set(names)):
  q=pathlib.Path(root)/rel
  try:st=q.lstat()
  except FileNotFoundError:continue
  except OSError as e:errors.append({'path':str(q),'error':type(e).__name__});continue
  row={'path':str(q),'uid':st.st_uid,'gid':st.st_gid,'mode':oct(stat.S_IMODE(st.st_mode)),'dev':st.st_dev,'inode':st.st_ino,'bytes':st.st_size}
  if stat.S_ISLNK(st.st_mode):row.update(kind='symlink',review=True);rows.append(row);continue
  if rel in names:row.update(kind='existing_unit',review=True);rows.append(row);continue
  if not stat.S_ISDIR(st.st_mode):row.update(kind='unexpected',review=True);rows.append(row);continue
  row.update(kind='directory');rows.append(row)
  try:
   with os.scandir(q) as it:
    for entry in it:
     seen+=1
     if seen>256:raise RuntimeError('entry cap')
     if not entry.name.endswith('.conf'):continue
     z=pathlib.Path(entry.path);fd=os.open(z,os.O_RDONLY|os.O_NOFOLLOW)
     try:
      a=os.fstat(fd)
      if not stat.S_ISREG(a.st_mode) or a.st_size>32768:raise RuntimeError('file bound/type')
      data=b''
      while True:
       chunk=os.read(fd,min(4096,32769-len(data)))
       if not chunk:break
       data+=chunk
       if len(data)>32768:raise RuntimeError('file growth')
      after=os.fstat(fd)
      if (a.st_size,a.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):raise RuntimeError('file changed')
      total+=len(data)
      if total>262144:raise RuntimeError('aggregate read cap')
      rows.append({'path':str(z),'kind':'dropin','uid':a.st_uid,'gid':a.st_gid,'mode':oct(stat.S_IMODE(a.st_mode)),'dev':a.st_dev,'inode':a.st_ino,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'review':True})
     finally:os.close(fd)
  except OSError as e:errors.append({'path':str(q),'error':type(e).__name__})
result={'schema':'readonly-system-dropin-closure-v1','uid':os.getuid(),'boot_id':boot,'names':names,'unit_paths':paths,'candidate_dropin_names':sorted(dirs),'present':rows,'errors':errors,'content_bytes_read':total,'closure':'REVIEW_REQUIRED' if errors or any(x.get('review') for x in rows) else 'EMPTY_APPLICABLE_CLOSURE'}
result['manager_version']=version
result['filesystems']=[]
for name in ['/run','/run/systemd/transient','/nonexistent/benchmark/guest']:
 q=pathlib.Path(name);st=q.stat();v=os.statvfs(q)
 result['filesystems'].append({'path':name,'dev':st.st_dev,'inode':st.st_ino,'uid':st.st_uid,'gid':st.st_gid,'mode':oct(stat.S_IMODE(st.st_mode)),'f_bsize':v.f_bsize,'f_frsize':v.f_frsize,'available_blocks':v.f_bavail,'available_bytes':v.f_bavail*v.f_frsize,'free_inodes':v.f_favail,'name_max':v.f_namemax})
result['allocation_statement']='statvfs fragment/block sizes observed; per-file physical metadata allocation is not measured by this read-only check'
result['proposed_control_absent']=not os.path.lexists('/nonexistent/benchmark/guest/controlnoload-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')
import pathlib,stat
result['prestage_identity']=None
stagepath=pathlib.Path('/nonexistent/benchmark/guest/controlnoload-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')
if not result['proposed_control_absent']:
 ds=stagepath.lstat()
 if not stagepath.is_symlink() and stagepath.is_dir() and ds.st_uid==60002 and stat.S_IMODE(ds.st_mode)==0o700:
  stage_names=[]
  for x in stagepath.iterdir():
   stage_names.append(x.name)
   if len(stage_names)>1:break
  if stage_names==['.stage.zip']:
   st=(stagepath/'.stage.zip').lstat()
   if stat.S_ISREG(st.st_mode) and st.st_uid==60002 and stat.S_IMODE(st.st_mode)==0o600:
    result['prestage_identity']={'directory_dev':ds.st_dev,'directory_inode':ds.st_ino,'dev':st.st_dev,'inode':st.st_ino,'bytes':st.st_size,'mtime_ns':st.st_mtime_ns}
result['tls_path_absent']=not os.path.lexists('/run/nbsr-noload-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-source-tls')
result['gid']=os.getgid()
assert result['gid']==60002
result['initial_units']=[]
for unit in names:
 b=capture(['/usr/bin/systemctl','--system','show',unit,'--property=Id,LoadState,ActiveState,SubState,MainPID,ControlPID,ControlGroup,Job'],4096,3)
 fields=dict(line.split('=',1) for line in b.decode().splitlines())
 result['initial_units'].append({'unit':unit,'fields':fields,'cgroup_absent':not os.path.lexists('/sys/fs/cgroup/system.slice/'+unit)})
result['observed_unix']=time.time()
result['privileged_executables']=[]
for name in ['/usr/bin/sudo','/usr/bin/systemd-run','/usr/bin/systemctl']:
 q=pathlib.Path(name);a=q.lstat();assert stat.S_ISREG(a.st_mode) and a.st_uid==0 and not a.st_mode&0o022
 fd=os.open(q,os.O_RDONLY|os.O_NOFOLLOW);h=hashlib.sha256();count=0
 try:
  while True:
   chunk=os.read(fd,65536)
   if not chunk:break
   count+=len(chunk);assert count<=4194304;h.update(chunk)
  b=os.fstat(fd);assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns)
 finally:os.close(fd)
 for parent in [q.parent,q.parent.parent]:
  st=parent.stat();assert st.st_uid==0 and not st.st_mode&0o022
 result['privileged_executables'].append({'path':name,'uid':a.st_uid,'mode':oct(stat.S_IMODE(a.st_mode)),'dev':a.st_dev,'inode':a.st_ino,'bytes':count,'sha256':h.hexdigest()})

b=capture(['/usr/bin/systemctl','--system','list-units','--all','--no-pager','--no-legend','--plain','--state=active,activating,deactivating','nbsr-*','dig-*','stage4-*'],4096,3)
result['active_benchmark_units']=b.decode().splitlines()
result['hostname']=socket.gethostname()
seen=0
for p in pathlib.Path('/proc').iterdir():
 if not p.name.isdigit() or int(p.name)==os.getpid():continue
 seen+=1
 if seen>4096:raise ValueError('owner scan bound')
 try:
  if p.stat().st_uid!=60002:continue
  with (p/'cmdline').open('rb') as stream:cmd=stream.read(8193)
  if len(cmd)>8192:raise ValueError('owner extent')
  args=cmd.lower().split(b'\0')
  if args[0].split(b'/')[-1] in (b'perf_rust_source',b'wp8_interop_server') or any(b'dig-demo' in x or b'dig_demo' in x or b'stage4' in x or b'nbsr-noload-' in x for x in args):raise ValueError('other owner active')
 except FileNotFoundError:continue
result['foreign_processes_absent']=True


# Fixed role tuple and installed-platform facts; no private credentials.
import pwd
binding=ALIAS_BINDING
def stable(a):return (a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid,a.st_size,a.st_mtime_ns,a.st_ctime_ns)
if pwd.getpwuid(os.getuid()).pw_shell!=binding['shell']:raise ValueError('login shell changed')
for name,link in binding['links'].items():
 q=pathlib.Path(name)
 for parent in q.parents:
  a=parent.lstat()
  if not stat.S_ISDIR(a.st_mode) or a.st_uid not in (0,60002) or a.st_mode&0o022:raise ValueError('alias parent')
 a=q.lstat()
 if not stat.S_ISLNK(a.st_mode) or a.st_uid not in (0,60002) or os.readlink(q)!=link or stable(q.lstat())!=stable(a):raise ValueError('exact alias changed')
q=pathlib.Path('/nonexistent/benchmark/guest/venv/pyvenv.cfg')
fd=os.open(q,os.O_RDONLY|os.O_NOFOLLOW)
with os.fdopen(fd,'rb') as stream:
 a=os.fstat(stream.fileno());raw=stream.read(4097);z=os.fstat(stream.fileno())
 if not stat.S_ISREG(a.st_mode) or a.st_uid!=60002 or a.st_mode&0o022 or stable(a)!=stable(z) or len(raw)>4096 or hashlib.sha256(raw).hexdigest()!=binding['venv_config_sha256']:raise ValueError('venv config changed')
result['alias_binding']=binding
result['executables']={}
expected_executables=EXECUTABLE_PATHS
for name in expected_executables:
 q=pathlib.Path(name);a=q.lstat()
 if not stat.S_ISREG(a.st_mode) or a.st_uid not in (0,60002) or a.st_mode&0o022:raise ValueError('executable ownership')
 for parent in q.parents:
  st=parent.lstat()
  if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0,60002) or st.st_mode&0o022:raise ValueError('executable parent')
 fd=os.open(q,os.O_RDONLY|os.O_NOFOLLOW);h=hashlib.sha256();count=0
 with os.fdopen(fd,'rb') as stream:
  while True:
   b=stream.read(65536)
   if not b:break
   count+=len(b)
   if count>16777216:raise ValueError('executable extent')
   h.update(b)
  z=os.fstat(stream.fileno())
  if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns):raise ValueError('executable changed')
 result['executables'][name]={'bytes':count,'sha256':h.hexdigest()}
 if result['executables'][name]!=expected_executables[name]:raise ValueError('executable content mismatch')
b=capture(['/usr/sbin/ip','-j','address','show'],8192,2)
result['interfaces']=[{'mac':x.get('address',''),'ips':[v['local'] for v in x.get('addr_info',[]) if 'local' in v]} for x in json.loads(b)]
def regular(path,cap):
 q=pathlib.Path(path)
 for parent in reversed(q.parents):
  st=parent.lstat()
  if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:raise ValueError('OS parent')
 fd=os.open(q,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,'rb') as stream:
  a=os.fstat(stream.fileno())
  if not stat.S_ISREG(a.st_mode) or a.st_uid!=0 or a.st_mode&0o022:raise ValueError('OS input')
  raw=stream.read(cap+1);z=os.fstat(stream.fileno())
  if len(raw)>cap or (a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns):raise ValueError('OS extent/change')
  return raw
wanted={'python3-minimal','python3.12-minimal','libpython3.12-minimal','libpython3.12-stdlib'}
packages={};ref=None
for block in regular('/var/lib/dpkg/status',16777216).decode().split('\n\n'):
 fields=dict(line.split(': ',1) for line in block.splitlines() if line and not line[0].isspace() and ': ' in line)
 if fields.get('Package') not in wanted:continue
 packages[fields['Package']]={k:fields.get(k) for k in ('Version','Architecture','Status')}
 for line in block.splitlines():
  parts=line.split()
  if len(parts)>=2 and parts[0]=='/etc/python3.12/sitecustomize.py':ref=(fields['Package'],parts[1])
raw=regular('/etc/python3.12/sitecustomize.py',16384)
if ref is None or hashlib.md5(raw).hexdigest()!=ref[1]:raise ValueError('conffile integrity')
result['platform']={'packages':packages,'conffile':{'path':'/etc/python3.12/sitecustomize.py','package':ref[0],'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'dpkg_conffile_md5_matched':True}}
result['observed_unix']=time.time()

out=json.dumps(result,sort_keys=True).encode();assert len(out)<=16384
print(out.decode())
