import json,sys,os,subprocess,shlex,hashlib
from pathlib import Path
r=Path('/nonexistent/benchmark/controller')
s=r/'stage';c=r/'controller-native-unreleased'
def check(p,h):
 b=p.read_bytes()
 if hashlib.sha256(b).hexdigest()!=h:raise ValueError('stage pin')
 return b
p=json.loads(check(s/'PACKAGE.json','8f31a0ee0e00f0bbe6203b5fb47955f64125e950f8ed7e60301655e3b3285f98'))
m=json.loads(check(c/'CONTROLLER.json','e14da3263a71cd3e06be14555216ac4ca3d94f53c8f8792991ddd1e5033bdaff'))['files']
for n in ('xdc_direct_transport.py','xdc_worker_binding.py','xdc_clock_gate.py','xdc_preflight_source.py'):
 check(c/n,m[n]['sha256'])
check(s/'candidate/armed_binding.py',p['candidate/armed_binding.py']['sha256'])
sys.path[:0]=[str(c),str(s/'candidate')]
import armed_binding
from xdc_worker_binding import Worker
import xdc_direct_transport
Worker('00000000-0000-4000-8000-000000000003').check()
armed_binding.PUBLIC_PIN=check(s/'candidate/guest-public-pin.txt','b4b49612bbb0bc57fe0fb2832fea9b52729fdc19be5fde63e23147df1c5be1d9')
