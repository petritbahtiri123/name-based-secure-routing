"""Verify and materialize the original controller snapshot in a private XDC directory."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from zipfile import ZipFile

BOOT="00000000-0000-4000-8000-000000000003"
HOST="controller.example.invalid"


def check(ok):
    if not ok:
        raise ValueError("invalid XDC package or identity")


def extract(raw,digest,root):
    check(0<len(raw)<=2097152 and sha256(raw).hexdigest()==digest)
    with ZipFile(BytesIO(raw)) as z:
        names=z.namelist()
        check(len(set(names))==len(names)<=384 and sum(x.file_size for x in z.infolist())<=12582912)
        inventory=json.loads(z.read("inventory.json"))
        check(set(names)==set(inventory)|{"inventory.json"})
        for name,pin in inventory.items():
            check(all(k not in ("",".","..") for k in name.split("/")) and "\\" not in name)
            path=root/name
            data=z.read(name)
            check(sha256(data).hexdigest()==pin and path.resolve().is_relative_to(root))
            path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with path.open("xb") as f:
                check(f.write(data)==len(data))
            check(path.read_bytes()==data)


def inspect(root):
    sys.path.insert(0,str(root))
    import launch_sphere16k_75 as launch
    import sphere16k_controller,sphere16k_relay,sphere16k_provision,sphere16k_native
    import cbor2
    import sphere16k_routes as routes
    for mod in (launch,sphere16k_controller,sphere16k_relay,sphere16k_provision,cbor2):
        check(Path(mod.__file__).resolve().is_relative_to(root))
    sphere16k_native.build()
    launch._collector()
    launch._installed_services()
    launch._delta_receipts()
    routes.Worker(BOOT).check()
    return dict(run=launch.RUN,host=HOST,boot=BOOT,imported=True,traffic_started=False)


def main(digest,size=None,previous=None):
    check(socket.gethostname()==HOST and os.getuid()==os.geteuid()==60001 and os.getgid()==os.getegid()==6900)
    check(Path("/proc/sys/kernel/random/boot_id").read_text().strip()==BOOT)
    os.umask(0o077)
    check(size is None or 0<size<=2097152)
    raw=sys.stdin.buffer.read(2097153 if size is None else size)
    with tempfile.TemporaryDirectory(prefix="controller.example.invalid-import-",dir="/tmp") as td:
        root=Path(td)
        extract(raw,digest,root)
        result=inspect(root)
        if size is not None:
            import sphere16k_worker,sphere16k_routes
            result=sphere16k_worker.run(sphere16k_routes,digest,previous=previous)
    check(not os.path.lexists(td))
    print(json.dumps(dict(result,removed=True,archive=digest)))


if __name__=="__main__":
    if len(sys.argv)==2:
        main(sys.argv[1])
    elif len(sys.argv)==6 and sys.argv[2]=="--experimental-xdc" and sys.argv[4] in ("--approved-second","--approved-third","--approved-fourth","--approved-fifth","--approved-sixth","--approved-seventh","--approved-eighth","--approved-ninth","--approved-tenth","--approved-eleventh","--approved-twelfth","--approved-thirteenth","--approved-fourteenth","--approved-fifteenth","--approved-sixteenth","--approved-seventeenth","--approved-eighteenth","--approved-nineteenth","--approved-twentieth","--approved-twentyfirst","--approved-twentysecond","--approved-twentythird","--approved-twentyfourth","--approved-twentyfifth","--approved-twentysixth","--approved-twentyseventh","--approved-twentyeighth","--approved-twentyninth"):
        check(sys.argv[5]=={"--approved-twentyninth":"638e32565ddd6050cc4dd7b21092d61e2a72de0de2c43f9acdb76047e4a2b856",
                           "--approved-twentyeighth":"229f9cbbe5371ff402470329b31a632b2d71dfe409174942d919ceffc31c51b5",
                           "--approved-twentyseventh":"ba3ca7cc54b9d36d90e47536fd9d2cb24008c92b6226975648c736270cdf2d03",
                           "--approved-twentysixth":"924ca209fb6e108a1f82377c18f52e7840f48407def318c03ab25f64f464b6fb",
                           "--approved-twentyfifth":"2491d722b3ba6e3b65eeb2d8b3b1073a2ed21c001d2b648571f3deba70554b09",
                           "--approved-twentyfourth":"439f2ab3ec2e1c1922075cb0318048af99fec821882397d9a3b5c961d045ee28",
                           "--approved-twentythird":"3103d2cb0ef1d880461c7cc6bad40ead90a7fbf8f1dc6d6ecac59f5a4553fc43",
                           "--approved-twentysecond":"dda68b2054e3749b1fcdb6286582ec90c0b2a2c3c63e47688d1a0fb1d6cd59af",
                           "--approved-twentyfirst":"a1e85bedbda38df8de633ecc870770b554eaa8a8054f115da5664b825837cfa2",
                           "--approved-twentieth":"96e4e6c4303a258792dc902cc356233b8d3d2c885e9e05193e522a7ab8306ad4",
                           "--approved-nineteenth":"6c906e63de877af839a87344634e363f1089dc98a345a6632d422ba0ac6ecffe",
                           "--approved-eighteenth":"e9109ac01d8016517e485d2106a57fb400106c01d1099d9e8c6eb6f365b4a1ee",
                           "--approved-seventeenth":"a44d2f0ea5da2266460e385d10a501843644d34754761cc4e5ef5c6998860113",
                           "--approved-sixteenth":"95191ca07ecaa2d64d55c53d08f28766322a131d5605193c589e8d1d237b320e",
                           "--approved-fifteenth":"320c1d4378706fe369ddc0ea178d6aa166726eda3d7810f0f4b6f6257fd4ba2e",
                           "--approved-fourteenth":"7cbc538e6bf0f098c81ff3c63ad2f12b6a462bcee261d4ceec466876060df498",
                           "--approved-thirteenth":"2b7e3b6cc334bb06e8f72f85de4ea7588ea03d53f9bd792cf664070d1b1d4d7b",
                           "--approved-twelfth":"d08170d340b457b24a5aa1eeca29f885f50d6859d409f35e5165a3d3186295fc",
                           "--approved-eleventh":"cb5c1560a3df0b7fb35dd876108dcd7ea15ff090ec70f404320b648be38230e8",
                           "--approved-tenth":"746a869519281ee1f586906b19526d2f95ad84b4a68f8ec497f5660e76e92bc7",
                           "--approved-ninth":"119b84cea27fa727b56b81e902b1c0497d2df9cc4f0beb193684740653418f11",
                           "--approved-eighth":"4e7edd1627f92034894e8e2beb805fac2e58a98c055a4b95fb11ec0a3ec6d698",
                           "--approved-seventh":"16301ec815e210dbc3976cb85930151025b6a28642b33a9b6b3450d3dad61810",
                           "--approved-sixth":"4c8a2ad14c067e9e5a876e108855e51c26a0cf81d5346967ddd9c217fa2d720c",
                           "--approved-fifth":"b01db3344dac41d3bd96a02d6698686d04d250f5c812130b4a3315ff25dd0181",
                           "--approved-fourth":"47b8cce95c1f0ae80852c767d2c17873af57cb8cdc7a18253ae143bebae57806",
                           "--approved-second":"d662535f40ee386886e8a32bd369a743805962635717f21b94b736f3b234e438",
                           "--approved-third":"bfb2c1041c2058a7812a6c64e67f92959d63502405642ee8feaa58790526e1bd"}[sys.argv[4]])
        main(sys.argv[1],int(sys.argv[3]),sys.argv[5])
    elif len(sys.argv)==4 and sys.argv[2]=="--experimental-xdc":
        main(sys.argv[1],int(sys.argv[3]))
    else:
        raise ValueError("fixed invocation")
