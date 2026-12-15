"""Fixed source selection for the two SPHERE services, never a traffic grant."""
from contextlib import contextmanager
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

INVENTORY = "3f3516ff5c03b222dab65c3073ce093e65fb1cd4f5c091e47f6cbde930b26cbf"
DELTA = "49d8a1c3a931c6322df3963cdf78f96995ba3972d979cc48d49f31acbb111645"
ANCHOR = "scripts/performance/process_cancellation.py"
ENDPOINT = "scripts/performance/linux_native_finite_endpoint.py"
RUN_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


def _read(path, limit, receipt=None):
    if path.resolve(strict=True) != path:
        raise ValueError("changed source path")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
        st=os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>limit or st.st_mode & 0o022:
            raise ValueError("unsafe source metadata")
        if receipt is not None and (st.st_dev,st.st_ino,st.st_uid,st.st_gid,st.st_nlink,stat.S_IMODE(st.st_mode)) != (
                receipt["device"],receipt["inode"],60002,60002,1,0o400):
            raise ValueError("different transferred archive")
        data=stream.read(limit+1)
        if len(data)!=st.st_size:
            raise ValueError("changed source size")
        return data


@contextmanager
def selected_sources(checkout, parent, expected, receipt, role):
    encoded=json.dumps(expected,sort_keys=True,separators=(",",":")).encode("ascii")
    if (sha256(encoded).hexdigest()!=INVENTORY or len(expected)!=123
            or role not in ("source","destination") or receipt["role"]!=role
            or receipt["digest"]!=DELTA or receipt["count"]!=19):
        raise ValueError("unbound source inventory")
    if checkout.resolve(strict=True)!=checkout or checkout.stat().st_uid!=60002:
        raise ValueError("checkout identity")
    archive=checkout.parent/("collector19-"+RUN_ID+".zip")
    blob=_read(archive,187848,receipt)
    if sha256(blob).hexdigest()!=DELTA:
        raise ValueError("delta digest")
    with TemporaryDirectory(dir=parent,prefix="endpoint19-") as tmp:
        root=Path(tmp)
        with ZipFile(BytesIO(blob)) as z:
            names=set(z.namelist())
            if len(names)!=19 or ANCHOR in names or ENDPOINT not in names or not names<=set(expected):
                raise ValueError("source selection")
            for name,digest in expected.items():
                src=checkout/name
                content=z.read(name) if name in names else _read(src,2097152)
                if sha256(content).hexdigest()!=digest:
                    raise ValueError("source mismatch "+name)
                out=root/name
                out.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                if name==ANCHOR:
                    out.symlink_to(src)
                else:
                    with os.fdopen(os.open(out,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o400),"wb") as f:
                        if f.write(content)!=len(content):
                            raise OSError("short source write")
        yield root
    if os.path.lexists(root):
        raise ValueError("unconfirmed temporary source removal")


PROBE = """
from pathlib import Path
import sys,json
from scripts.performance import linux_native_finite_endpoint as endpoint
from scripts.performance import linux_loopback as loopback
root=Path.cwd()
checkout=Path(sys.argv[1])
if Path(endpoint.__file__)!=root/'scripts/performance/linux_native_finite_endpoint.py' or loopback.ROOT!=checkout:
    raise ValueError('wrong endpoint or checkout')
args=endpoint.native.argument_parser().parse_args(json.loads(sys.argv[2])[4:])
print(json.dumps([args.role,args.benchmark_seconds,args.diagnostic_rate,args.streams,args.payload,args.depth]))
"""


def check_import(root, checkout, python, argv, role):
    if argv[:6]!=["python3","-B","-m","scripts.performance.linux_native_finite_endpoint","--role",role]:
        raise ValueError("different endpoint")
    result=subprocess.run([str(python),"-B","-s","-c",PROBE,str(checkout),json.dumps(argv)],
        cwd=root,env=dict(PATH="/usr/bin:/bin",PYTHONPATH=str(checkout),PYTHONDONTWRITEBYTECODE="1"),
        stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
    if result.returncode or result.stderr or len(result.stdout)>256:
        raise ValueError("endpoint import failed")
    if json.loads(result.stdout)!=[role,20,[16000,1],8,1024,1]:
        raise ValueError("unexpected endpoint profile")
