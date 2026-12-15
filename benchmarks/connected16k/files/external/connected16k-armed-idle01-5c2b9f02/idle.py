import subprocess,select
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
result={}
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
if result['active_benchmark_units']:raise ValueError('active benchmark units')
