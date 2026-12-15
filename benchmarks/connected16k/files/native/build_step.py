import pathlib,subprocess,sys,json,hashlib,time,shutil
p=pathlib.Path(__file__).resolve().parent
arm,name,kind,binary=sys.argv[1:];assert arm in ['a','b'] and kind in ['build','test'];assert binary in ['perf_rust_source','perf_direct_peer','wp8_interop_server']
assert not (p/'stages'/name).exists(),'fresh step required'
started=time.monotonic();free0=shutil.disk_usage(p).free;assert free0>=8*2**30
for f,h in json.loads((p/f'input-{arm}.json').read_bytes()):assert hashlib.sha256((p/arm/f).read_bytes()).hexdigest()==h,f
def call(args,timeout=10):return subprocess.run(['docker',*args],capture_output=True,text=True,timeout=min(timeout,max(1,118-(time.monotonic()-started))))
container='nbsr-recv-release-'+arm+'-20261107-01';claim=p/'control'/('container-'+arm+'.json')
cfg=dict(arm=arm,name=name,test=kind=='test',bin=binary,feature='benchmark-harness' if arm=='a' else 'benchmark-recv-errors')
(p/'control/stage.json').write_text(json.dumps(cfg))
if not claim.exists():
 args=['create','--pull=never','--name',container,'--network','none','--cap-drop','ALL','--security-opt','no-new-privileges','--memory','2147483648','--memory-swap','2147483648','--cpus','2','--pids-limit','128','--log-driver','none']
 for src,dst,ro in [(p/arm/'application','/input/crates/nbsr-transport',True),(p/arm/'vendor','/input/crates/vendor',True),(p/'inside.py','/runner/inside.py',True),(p/'control','/control',True),(p,'/out',False)]:args+=['--mount',f'type=bind,src={src},dst={dst}'+(',readonly' if ro else '')]
 args+=['--entrypoint','/usr/bin/timeout','sha256:7d59795425e21fc5ff09eabea1aad314806e8f20d3a505c5e47cc2df0e20e53d','--signal=TERM','--kill-after=3s','100s','python3','/runner/inside.py']
 r=call(args,15);assert r.returncode==0,r.stderr
 claim.write_text(json.dumps(dict(id=r.stdout.strip(),command=args),indent=2))
cid=json.loads(claim.read_bytes())['id'];before=json.loads(call(['inspect',cid]).stdout)[0];assert not before['State']['Running']
try:
 r=call(['start','-a',cid],105);print('EXIT',r.returncode,r.stdout,r.stderr,flush=True)
except subprocess.TimeoutExpired:print('outer timeout',flush=True)
finally:
 i=json.loads(call(['inspect',cid]).stdout)[0]
 if i['State']['Running']:call(['stop','--time','3',cid],7)
 i=json.loads(call(['inspect',cid]).stdout)[0];assert not i['State']['Running']
 dest=p/'stages'/name;dest.mkdir(exist_ok=True)
 (dest/'supervisor.json').write_text(json.dumps(dict(container_id=cid,state=i['State'],host_free_start=free0,host_free_end=shutil.disk_usage(p).free,elapsed=time.monotonic()-started,cache_retained_stopped=True),indent=2))
 print('STATE',json.dumps(i['State']),flush=True)
 assert time.monotonic()-started<=120 and free0-shutil.disk_usage(p).free<2*2**30
result=json.loads((dest/'result.json').read_bytes());print(json.dumps(result),flush=True)
raise SystemExit(0 if result['complete'] else 1)
