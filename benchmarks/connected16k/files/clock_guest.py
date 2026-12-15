import os,sys,time,socket,json
from pathlib import Path
assert os.getuid()==os.getgid()==60002 and socket.gethostname()==S['host']
assert Path('/proc/sys/kernel/random/boot_id').read_text().strip()==S['boot']
def put(x): print(json.dumps(x,separators=(',',':')),flush=True)
put([S['run'],S['role'],S['boot']])
for i in range(128):
 b=sys.stdin.buffer.readline(16)
 assert b==(str(i)+'\n').encode()
 a=time.monotonic_ns();raw=time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW);boot=time.clock_gettime_ns(time.CLOCK_BOOTTIME);utc=time.time_ns();z=time.monotonic_ns()
 put([i,a,raw,boot,utc,z])
assert sys.stdin.buffer.read(1)==b''
