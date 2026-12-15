"""Windows controller. One persistent attempt and a separate pre-traffic notification gate."""
from hashlib import sha256
import json
from pathlib import Path
import shlex
import subprocess
import sys
import threading
import time

import sphere16k_bundle as bundle
from sphere16k_transport import route
from sphere16k_attempt import PARENT, SECOND, THIRD, FOURTH, FIFTH, SIXTH, SEVENTH, EIGHTH, NINTH, TENTH, ELEVENTH, TWELFTH, THIRTEENTH, FOURTEENTH, FIFTEENTH, SIXTEENTH, SEVENTEENTH, EIGHTEENTH, NINETEENTH, TWENTIETH, TWENTYFIRST, TWENTYSECOND, TWENTYTHIRD, TWENTYFOURTH, TWENTYFIFTH, TWENTYSIXTH, TWENTYSEVENTH, TWENTYEIGHTH, binding, reserve, retry_path
from launch_sphere16k_75 import RUN,ROOT,TARGETS,ROLES,encode

ATTEMPT=ROOT/("attempt-"+RUN)


def store(name,data,*,root=ATTEMPT):
    with (root/name).open("xb") as f:
        if f.write(data)!=len(data):
            raise OSError("short local record")


def selection(second,third,fourth,fifth,sixth,seventh,eighth,ninth,tenth,eleventh,twelfth=False,thirteenth=False,fourteenth=False,fifteenth=False,sixteenth=False,seventeenth=False,eighteenth=False,nineteenth=False,twentieth=False,twentyfirst=False,twentysecond=False,twentythird=False,twentyfourth=False,twentyfifth=False,twentysixth=False,twentyseventh=False,twentyeighth=False,twentyninth=False):
    if any(type(v) is not bool for v in (second,third,fourth,fifth,sixth,seventh,eighth,ninth,tenth,eleventh,twelfth,thirteenth,fourteenth,fifteenth,sixteenth,seventeenth,eighteenth,nineteenth,twentieth,twentyfirst,twentysecond,twentythird,twentyfourth,twentyfifth,twentysixth,twentyseventh,twentyeighth,twentyninth)) or sum((second,third,fourth,fifth,sixth,seventh,eighth,ninth,tenth,eleventh,twelfth,thirteenth,fourteenth,fifteenth,sixteenth,seventeenth,eighteenth,nineteenth,twentieth,twentyfirst,twentysecond,twentythird,twentyfourth,twentyfifth,twentysixth,twentyseventh,twentyeighth,twentyninth))>1:
        raise ValueError("explicit attempt required")
    return TWENTYEIGHTH if twentyninth else TWENTYSEVENTH if twentyeighth else TWENTYSIXTH if twentyseventh else TWENTYFIFTH if twentysixth else TWENTYFOURTH if twentyfifth else TWENTYTHIRD if twentyfourth else TWENTYSECOND if twentythird else TWENTYFIRST if twentysecond else TWENTIETH if twentyfirst else NINETEENTH if twentieth else EIGHTEENTH if nineteenth else SEVENTEENTH if eighteenth else SIXTEENTH if seventeenth else FIFTEENTH if sixteenth else FOURTEENTH if fifteenth else THIRTEENTH if fourteenth else TWELFTH if thirteenth else ELEVENTH if twelfth else TENTH if eleventh else NINTH if tenth else EIGHTH if ninth else SEVENTH if eighth else SIXTH if seventh else FIFTH if sixth else FOURTH if fifth else THIRD if fourth else SECOND if third else PARENT if second else None


def preflight():
    # Read-only connectivity before reserving. The signed inventory remains mandatory.
    files=bundle.snapshot()
    code="\n".join([files["sphere16k_routes.py"].decode(),
                   files["xdc-harmonized-20261212/holder_pipe_transport.py"].decode(),
                   "targets="+repr(TARGETS),"helper="+repr(files["sphere16k_host.py"].decode()),
                   (ROOT/"sphere16k_preflight.py").read_text(),"gate()"])
    argv=route("source")[:-1]+["controller.example.invalid","/usr/bin/timeout --kill-after=1s 27s /usr/bin/python3 -IB -"]
    p=subprocess.run(argv,input=code.encode(),capture_output=True,timeout=36)
    if p.returncode or p.stderr or p.stdout!=b"BOTH_READY\n":
        raise RuntimeError(("read-only guest preflight",p.returncode,p.stderr[-130:]))


def prepare(digest,*,second=False,third=False,fourth=False,fifth=False,sixth=False,seventh=False,eighth=False,ninth=False,tenth=False,eleventh=False,twelfth=False,thirteenth=False,fourteenth=False,fifteenth=False,sixteenth=False,seventeenth=False,eighteenth=False,nineteenth=False,twentieth=False,twentyfirst=False,twentysecond=False,twentythird=False,twentyfourth=False,twentyfifth=False,twentysixth=False,twentyseventh=False,twentyeighth=False,twentyninth=False):
    previous=selection(second,third,fourth,fifth,sixth,seventh,eighth,ninth,tenth,eleventh,twelfth,thirteenth,fourteenth,fifteenth,sixteenth,seventeenth,eighteenth,nineteenth,twentieth,twentyfirst,twentysecond,twentythird,twentyfourth,twentyfifth,twentysixth,twentyseventh,twentyeighth,twentyninth)
    raw=bundle.bundle()
    if sha256(raw).hexdigest()!=digest:
        raise ValueError("different controller package")
    src=(ROOT/"sphere16k_xdc_import.py").read_text()
    argv=route("source")[:-1]+["controller.example.invalid",shlex.join(["/usr/bin/timeout","--kill-after=2s","355s",
        "/usr/bin/python3","-IBc",src,digest,"--experimental-xdc",str(len(raw)),
        *(["--approved-twentyninth",TWENTYEIGHTH] if twentyninth else ["--approved-twentyeighth",TWENTYSEVENTH] if twentyeighth else ["--approved-twentyseventh",TWENTYSIXTH] if twentyseventh else ["--approved-twentysixth",TWENTYFIFTH] if twentysixth else ["--approved-twentyfifth",TWENTYFOURTH] if twentyfifth else ["--approved-twentyfourth",TWENTYTHIRD] if twentyfourth else ["--approved-twentythird",TWENTYSECOND] if twentythird else ["--approved-twentysecond",TWENTYFIRST] if twentysecond else ["--approved-twentyfirst",TWENTIETH] if twentyfirst else ["--approved-twentieth",NINETEENTH] if twentieth else ["--approved-nineteenth",EIGHTEENTH] if nineteenth else ["--approved-eighteenth",SEVENTEENTH] if eighteenth else ["--approved-seventeenth",SIXTEENTH] if seventeenth else ["--approved-sixteenth",FIFTEENTH] if sixteenth else ["--approved-fifteenth",FOURTEENTH] if fifteenth else ["--approved-fourteenth",THIRTEENTH] if fourteenth else ["--approved-thirteenth",TWELFTH] if thirteenth else ["--approved-twelfth",ELEVENTH] if twelfth else ["--approved-eleventh",TENTH] if eleventh else ["--approved-tenth",NINTH] if tenth else ["--approved-ninth",EIGHTH] if ninth else ["--approved-eighth",SEVENTH] if eighth else ["--approved-seventh",SIXTH] if seventh else ["--approved-sixth",FIFTH] if sixth else ["--approved-fifth",FOURTH] if fifth else ["--approved-fourth",THIRD] if fourth else ["--approved-third",SECOND] if third else ["--approved-second",PARENT] if second else [])])]
    if sum(len(v.encode())+1 for v in argv)>8192:
        raise ValueError("XDC frame extent")
    if third or fourth or fifth or sixth or seventh or eighth or ninth or tenth or eleventh or twelfth or thirteenth or fourteenth or fifteenth or sixteenth or seventeenth or eighteenth or nineteenth or twentieth or twentyfirst or twentysecond or twentythird or twentyfourth or twentyfifth or twentysixth or twentyseventh or twentyeighth or twentyninth:
        if retry_path(ATTEMPT,previous).exists():
            raise FileExistsError("attempt already reserved")
        preflight()
    if previous is not None:
        root=reserve(ATTEMPT,previous=previous)
    else:
        root=ATTEMPT
        root.mkdir()
    store("archive.sha256",digest.encode(),root=root)
    with (root/"transport.stderr").open("xb") as err:
        with subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err) as p:
            timer=threading.Timer(370,p.kill)
            timer.start()
            try:
                p.stdin.write(raw)
                p.stdin.flush()
                first=p.stdout.readline(131073)
                store("first.json",first,root=root)
                msg=json.loads(first)
                if previous is not None:
                    binding(msg,previous)
                if (msg["run"]!=RUN or msg["archive"]!=digest or msg["status"]!="PREPARED"
                        or set(msg["hosts"])!=set(ROLES) or not all(
                          v["role"]==r and all(v["checks"].values()) for r,v in msg["hosts"].items())):
                    raise ValueError("aborted before notification")
                print("PREPARED",digest,msg["release"],flush=True)
                end=time.monotonic()+85
                signal=root/"notified"
                while not signal.exists():
                    if p.poll() is not None or time.monotonic()>=end:
                        raise TimeoutError("no notification acknowledgement")
                    time.sleep(.15)
                if signal.read_bytes()!=sha256(first).digest():
                    raise ValueError("wrong confirmation")
                p.stdin.write(("GO "+msg["token"]+"\n").encode())
                p.stdin.close()
                line=p.stdout.readline(262145)
                store("outcome.json",line,root=root)
                if p.wait(timeout=8)!=0 or p.stdout.read(1):
                    raise ValueError("incomplete controller settlement")
                record=json.loads(line)
                if previous is not None:
                    binding(record,previous)
                if record["run"]!=RUN or record["archive"]!=digest or not record["removed"]:
                    raise ValueError("wrong controller result")
                print({k:record.get(k) for k in ("status","phase","traffic_started","error","detail")})
                return 0 if record["status"]=="PASS" else 2
            finally:
                timer.cancel()
                if not p.stdin.closed:
                    p.stdin.close()


def notified(*,second=False,third=False,fourth=False,fifth=False,sixth=False,seventh=False,eighth=False,ninth=False,tenth=False,eleventh=False,twelfth=False,thirteenth=False,fourteenth=False,fifteenth=False,sixteenth=False,seventeenth=False,eighteenth=False,nineteenth=False,twentieth=False,twentyfirst=False,twentysecond=False,twentythird=False,twentyfourth=False,twentyfifth=False,twentysixth=False,twentyseventh=False,twentyeighth=False,twentyninth=False):
    previous=selection(second,third,fourth,fifth,sixth,seventh,eighth,ninth,tenth,eleventh,twelfth,thirteenth,fourteenth,fifteenth,sixteenth,seventeenth,eighteenth,nineteenth,twentieth,twentyfirst,twentysecond,twentythird,twentyfourth,twentyfifth,twentysixth,twentyseventh,twentyeighth,twentyninth)
    root=retry_path(ATTEMPT,previous) if previous is not None else ATTEMPT
    if root.resolve(strict=True)!=root:
        raise ValueError("aliased attempt")
    first=(root/"first.json").read_bytes()
    msg=json.loads(first)
    if msg["run"]!=RUN or msg["status"]!="PREPARED" or (root/"outcome.json").exists():
        raise ValueError("inactive trial")
    if previous is not None:
        binding(msg,previous)
    store("notified",sha256(first).digest(),root=root)


if __name__=="__main__":
    if sys.argv[1:]==["--notified","--approved-twentyninth"]:
        notified(twentyninth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-twentyninth"]:
        raise SystemExit(prepare(sys.argv[4],twentyninth=True))
    elif sys.argv[1:]==["--notified","--approved-twentyeighth"]:
        notified(twentyeighth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-twentyeighth"]:
        raise SystemExit(prepare(sys.argv[4],twentyeighth=True))
    elif sys.argv[1:]==["--notified","--approved-twentyseventh"]:
        notified(twentyseventh=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-twentyseventh"]:
        raise SystemExit(prepare(sys.argv[4],twentyseventh=True))
    elif sys.argv[1:]==["--notified","--approved-twentysixth"]:
        notified(twentysixth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-twentysixth"]:
        raise SystemExit(prepare(sys.argv[4],twentysixth=True))
    elif sys.argv[1:]==["--notified","--approved-twentyfifth"]:
        notified(twentyfifth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-twentyfifth"]:
        raise SystemExit(prepare(sys.argv[4],twentyfifth=True))
    elif sys.argv[1:]==["--notified","--approved-twentyfourth"]:
        notified(twentyfourth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-twentyfourth"]:
        raise SystemExit(prepare(sys.argv[4],twentyfourth=True))
    elif sys.argv[1:]==["--notified","--approved-twentythird"]:
        notified(twentythird=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-twentythird"]:
        raise SystemExit(prepare(sys.argv[4],twentythird=True))
    elif sys.argv[1:]==["--notified","--approved-twentysecond"]:
        notified(twentysecond=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-twentysecond"]:
        raise SystemExit(prepare(sys.argv[4],twentysecond=True))
    elif sys.argv[1:]==["--notified","--approved-twentyfirst"]:
        notified(twentyfirst=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-twentyfirst"]:
        raise SystemExit(prepare(sys.argv[4],twentyfirst=True))
    elif sys.argv[1:]==["--notified","--approved-twentieth"]:
        notified(twentieth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-twentieth"]:
        raise SystemExit(prepare(sys.argv[4],twentieth=True))
    elif sys.argv[1:]==["--notified","--approved-nineteenth"]:
        notified(nineteenth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-nineteenth"]:
        raise SystemExit(prepare(sys.argv[4],nineteenth=True))
    elif sys.argv[1:]==["--notified","--approved-eighteenth"]:
        notified(eighteenth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-eighteenth"]:
        raise SystemExit(prepare(sys.argv[4],eighteenth=True))
    elif sys.argv[1:]==["--notified","--approved-seventeenth"]:
        notified(seventeenth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-seventeenth"]:
        raise SystemExit(prepare(sys.argv[4],seventeenth=True))
    elif sys.argv[1:]==["--notified","--approved-sixteenth"]:
        notified(sixteenth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-sixteenth"]:
        raise SystemExit(prepare(sys.argv[4],sixteenth=True))
    elif sys.argv[1:]==["--notified","--approved-fifteenth"]:
        notified(fifteenth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-fifteenth"]:
        raise SystemExit(prepare(sys.argv[4],fifteenth=True))
    elif sys.argv[1:]==["--notified","--approved-fourteenth"]:
        notified(fourteenth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-fourteenth"]:
        raise SystemExit(prepare(sys.argv[4],fourteenth=True))
    elif sys.argv[1:]==["--notified","--approved-thirteenth"]:
        notified(thirteenth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-thirteenth"]:
        raise SystemExit(prepare(sys.argv[4],thirteenth=True))
    elif sys.argv[1:]==["--notified","--approved-twelfth"]:
        notified(twelfth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-twelfth"]:
        raise SystemExit(prepare(sys.argv[4],twelfth=True))
    elif sys.argv[1:]==["--notified","--approved-eleventh"]:
        notified(eleventh=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-eleventh"]:
        raise SystemExit(prepare(sys.argv[4],eleventh=True))
    elif sys.argv[1:]==["--notified","--approved-tenth"]:
        notified(tenth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-tenth"]:
        raise SystemExit(prepare(sys.argv[4],tenth=True))
    elif sys.argv[1:]==["--notified","--approved-ninth"]:
        notified(ninth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-ninth"]:
        raise SystemExit(prepare(sys.argv[4],ninth=True))
    elif sys.argv[1:]==["--notified","--approved-eighth"]:
        notified(eighth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-eighth"]:
        raise SystemExit(prepare(sys.argv[4],eighth=True))
    elif sys.argv[1:]==["--notified","--approved-seventh"]:
        notified(seventh=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-seventh"]:
        raise SystemExit(prepare(sys.argv[4],seventh=True))
    elif sys.argv[1:]==["--notified","--approved-sixth"]:
        notified(sixth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-sixth"]:
        raise SystemExit(prepare(sys.argv[4],sixth=True))
    elif sys.argv[1:]==["--notified","--approved-fifth"]:
        notified(fifth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-fifth"]:
        raise SystemExit(prepare(sys.argv[4],fifth=True))
    elif sys.argv[1:]==["--notified","--approved-fourth"]:
        notified(fourth=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-fourth"]:
        raise SystemExit(prepare(sys.argv[4],fourth=True))
    elif sys.argv[1:]==["--notified","--approved-third"]:
        notified(third=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-third"]:
        raise SystemExit(prepare(sys.argv[4],third=True))
    elif sys.argv[1:]==["--notified","--approved-second"]:
        notified(second=True)
    elif len(sys.argv)==5 and sys.argv[1:4]==["--one-shot","--experimental-xdc","--approved-second"]:
        raise SystemExit(prepare(sys.argv[4],second=True))
    elif sys.argv[1:]==["--notified"]:
        notified()
    elif len(sys.argv)==4 and sys.argv[1:3]==["--one-shot","--experimental-xdc"]:
        raise SystemExit(prepare(sys.argv[3]))
    else:
        raise SystemExit("one-shot experimental XDC profile and package hash required")
