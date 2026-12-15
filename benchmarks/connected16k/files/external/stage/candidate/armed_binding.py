import base64,hashlib,json,os,pathlib,shlex,sys,tempfile,time,uuid
FINGERPRINT="SHA256:UNCONFIGURED"
class PublicPins:
 def __enter__(self):
  raw=PUBLIC_PIN
  if len(raw)>1024:raise ValueError('pin extent')
  kind,key=raw.decode().split()
  if kind!='ssh-ed25519' or 'SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(key,validate=True)).digest()).decode().rstrip('=')!=FINGERPRINT:raise ValueError('pin mismatch')
  self.root=pathlib.Path(tempfile.mkdtemp(prefix='nbsr-clock-public-'))
  self.path=self.root/'known_hosts';self.raw=('client '+kind+' '+key+'\nserver '+kind+' '+key+'\n').encode()
  with self.path.open('xb') as f:f.write(self.raw)
  self.identity=self.path.stat();self.removed=False
  return self
 def __exit__(self,*exc):
  st=self.path.lstat()
  if self.path.is_symlink() or (st.st_dev,st.st_ino)!=(self.identity.st_dev,self.identity.st_ino) or self.path.read_bytes()!=self.raw:raise ValueError('pin ownership changed')
  self.path.unlink();self.root.rmdir();self.removed=not self.root.exists()
def planned_argv(role,run,challenge,pins,identity_path):
 if role not in ROLE_FACTS:raise ValueError('role')
 if not pathlib.PurePosixPath(identity_path).is_absolute() or any(c in identity_path for c in '\n\r\0'):raise ValueError('reviewed provisioned identity path required')
 name={'source':'client','destination':'server'}[role]
 loader='import sys;exec(compile(sys.stdin.buffer.read('+str(len(PRODUCER.encode()))+'),"fixed-guest-clock","exec"))'
 command=shlex.join(['/usr/bin/timeout','--kill-after=2s','12s','/usr/bin/python3','-B','-c',loader,role,run.removeprefix('nbsr-noload-'),challenge])
 return ['/usr/bin/ssh','-F','/dev/null','-T','-i',identity_path,'-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','BatchMode=yes','-o','ConnectionAttempts=1','-o','ConnectTimeout=5','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no','-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','ProxyCommand=none','-o','ProxyJump=none','-o','GlobalKnownHostsFile=/dev/null','-o','UserKnownHostsFile='+str(pins.path),'-o','HostKeyAlias='+name,'-o','HostKeyAlgorithms=ssh-ed25519','-o','Hostname='+ROLE_FACTS[role]['management'],'-l','example_operator',name,command]
