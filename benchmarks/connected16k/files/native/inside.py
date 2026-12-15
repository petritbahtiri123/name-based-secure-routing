import os,pathlib,subprocess,json,time,shutil,signal,hashlib
p=pathlib.Path('/out');cfg=json.loads(pathlib.Path('/control/stage.json').read_bytes());out=p/'stages'/cfg['name'];out.mkdir()
start=time.monotonic();free0=shutil.disk_usage('/').free
env=dict(os.environ,CARGO_INCREMENTAL='0',CARGO_TARGET_DIR='/target',CARGO_HOME='/usr/local/cargo',RUSTUP_TOOLCHAIN='1.97.1-x86_64-unknown-linux-gnu')
cmd=['cargo','test' if cfg['test'] else 'build','--release','--locked','--offline','--jobs','2','--manifest-path','/input/crates/nbsr-transport/Cargo.toml','--features',cfg['feature'],'--bin',cfg['bin'],'--message-format=json']
if cfg['test']:cmd+=['--no-run']
proc=None;result={'complete':False,'command':cmd,'error':None};log=None
def stop():
 if proc:
  for sig in [signal.SIGTERM,signal.SIGKILL]:
   try:os.killpg(proc.pid,sig)
   except ProcessLookupError:pass
   try:proc.wait(timeout=2)
   except subprocess.TimeoutExpired:pass
def check():
 now=time.monotonic();free=shutil.disk_usage('/').free;hostfree=shutil.disk_usage('/out').free
 mem=int(next(x.split()[1] for x in pathlib.Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')))*1024
 events=dict(x.split() for x in pathlib.Path('/sys/fs/cgroup/memory.events').read_text().splitlines());oom=int(events['oom'])+int(events['oom_kill'])
 size=sum(f.stat().st_size for f in out.iterdir() if f.is_file())
 log.write(json.dumps(dict(elapsed=now-start,overlay_free=free,host_free=hostfree,available_memory=mem,oom=oom,logs=size))+'\n');log.flush()
 if now-start>95 or free<6*2**30 or hostfree<6*2**30 or free0-free>2*2**30 or mem<2*2**30 or oom or size>6*2**20:raise RuntimeError('time/resource boundary')
def run(args,stdout,stderr):
 global proc
 with stdout.open('xb') as o,stderr.open('xb') as e:
  proc=subprocess.Popen(args,env=env,stdout=o,stderr=e,start_new_session=True)
  while proc.poll() is None:check();time.sleep(.5)
  check()
  if proc.returncode:raise RuntimeError('child exit '+str(proc.returncode))
try:
 with (out/'telemetry.jsonl').open('x') as log:
  check();run(cmd,out/'cargo.jsonl',out/'build.log')
  rows=[json.loads(x) for x in (out/'cargo.jsonl').read_text().splitlines()]
  binaries=[x['executable'] for x in rows if x.get('reason')=='compiler-artifact' and x.get('target',{}).get('name')==cfg['bin'] and x.get('profile',{}).get('test')==cfg['test'] and x.get('executable')]
  assert len(binaries)==1,binaries
  exe=pathlib.Path(binaries[0]);digest=hashlib.sha256(exe.read_bytes()).hexdigest()
  if cfg['test']:
   run([str(exe),'--test-threads=1'],out/'regression.log',out/'regression.stderr')
  else:
   dest=p/'artifacts'/cfg['arm']/cfg['bin'];dest.parent.mkdir(exist_ok=True);assert not dest.exists();shutil.copyfile(exe,dest)
   assert hashlib.sha256(dest.read_bytes()).hexdigest()==digest
  result.update(complete=True,executable=str(exe),sha256=digest,bytes=exe.stat().st_size)
except BaseException as e:
 result['error']=repr(e);stop()
finally:
 result['elapsed']=time.monotonic()-start;(out/'result.json').write_text(json.dumps(result,indent=2))
raise SystemExit(0 if result['complete'] else 1)
