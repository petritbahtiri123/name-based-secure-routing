"""Guest-local TLS provisioning inside the original systemd runtime directory."""
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def require(ok):
    if not ok:
        raise ValueError("TLS holder scope")


def csr(role):
    require(role in ("source","destination"))
    key=ec.generate_private_key(ec.SECP256R1())
    name=role+".edge"
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
    san=x509.SubjectAlternativeName([x509.DNSName(name)])
    req=x509.CertificateSigningRequestBuilder().subject_name(subject).add_extension(san,False)
    return key,req.sign(key,hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def holder(s,fd):
    unit=s["unit"]
    expected=dict(Id=unit,LoadState="loaded",ActiveState="active",SubState="running",
                  RuntimeDirectory=unit.removesuffix("-expiry.service"),ControlGroup="/system.slice/"+unit,
                  RuntimeMaxUSec="1min 15s",ControlPID="0",InvocationID=s["invocation"])
    fields=[*expected,"MainPID","ActiveEnterTimestampMonotonic","Job"]
    p=subprocess.run(["/usr/bin/systemctl","--system","show","--property="+",".join(fields),unit],
                     stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=2)
    lines=p.stdout.decode("ascii").splitlines()
    values=dict(line.split("=",1) for line in lines)
    require(not p.stderr and len(lines)==len(fields) and set(values)==set(fields))
    require(all(values[k]==v for k,v in expected.items()) and values["Job"] in ("","0"))
    pid=int(values["MainPID"])
    origin=int(values["ActiveEnterTimestampMonotonic"])*1000
    require(pid>0 and 0<origin<=time.monotonic_ns()<origin+20_000_000_000)
    require(Path("/proc",str(pid),"cmdline").read_bytes()==b"/usr/bin/sleep\x00600\x00")
    require(Path("/proc",str(pid),"cgroup").read_text().strip()=="0::"+expected["ControlGroup"])
    d=os.fstat(fd)
    require((d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(60002,60002,0o700))
    now=os.lstat("/run/"+expected["RuntimeDirectory"])
    require((now.st_dev,now.st_ino)==(d.st_dev,d.st_ino))
    return dict(s,directory=[d.st_dev,d.st_ino],pid=pid,origin_ns=origin,runtime_ns=75_000_000_000)


def publish(fd,role,key,files):
    require(set(files)=={"ca.der",role+".der"} and not os.listdir(fd))
    require(all(type(raw) is bytes and 0<len(raw)<=1100 for raw in files.values()))
    cert=x509.load_der_x509_certificate(files[role+".der"])
    cert.verify_directly_issued_by(x509.load_der_x509_certificate(files["ca.der"]))
    require(cert.public_key()==key.public_key())
    names=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    require(list(names)==[x509.DNSName(role+".edge")])
    private=key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
    for name,raw in {**files,role+"-key.der":private}.items():
        flags=os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_WRONLY
        with os.fdopen(os.open(name,flags,0o600,dir_fd=fd),"wb") as f:
            require(f.write(raw)==len(raw))
            f.flush()
            os.fsync(f.fileno())
        with os.fdopen(os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd),"rb") as f:
            m=os.fstat(f.fileno())
            require(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o600
                    and m.st_uid==m.st_gid==60002 and f.read(len(raw)+1)==raw)
    os.fsync(fd)
    return {k:sha256(v).hexdigest() for k,v in files.items()}


def main(s):
    role=s["role"]
    require(s["run"]=="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" and role in ("source","destination"))
    require(s["unit"]=="nbsr-load-"+s["run"]+"-"+role+"-tls-expiry.service")
    require(re.fullmatch("[0-9a-f]{32}",s["invocation"]) and s["invocation"]!="0"*32)
    require(socket.gethostname()==s["host"] and os.getuid()==os.getgid()==60002)
    require(Path("/proc/sys/kernel/random/boot_id").read_text().strip()==s["boot"])
    os.umask(0o077)
    fd=os.open("/run/"+s["unit"].removesuffix("-expiry.service"),os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
    try:
        first=holder(s,fd)
        require(not os.listdir(fd))
        key,request=csr(role)
        print(json.dumps(dict(holder=first,csr=base64.b64encode(request).decode())),flush=True)
        msg=sys.stdin.buffer.readline(4097)
        require(len(msg)<=4096 and msg.endswith(b"\n"))
        reply=json.loads(msg)
        require(reply["holder"]==first and holder(s,fd)==first)
        files={k:base64.b64decode(v,validate=True) for k,v in reply["files"].items()}
        digests=publish(fd,role,key,files)
        require(holder(s,fd)==first)
        print(json.dumps(dict(holder=first,digests=digests)),flush=True)
    finally:
        os.close(fd)


if __name__=="__main__":
    main(json.loads(sys.argv[1]))
