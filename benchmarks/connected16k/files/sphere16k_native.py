"""Build and authenticate a separate two-role runtime. Never patch a historical service."""
from hashlib import sha256
from io import BytesIO
import json
from zipfile import ZipFile, ZipInfo, ZIP_STORED, ZIP_DEFLATED

import launch_sphere16k_75 as launch
import build_sphere16k_exchange as exchange
from finite16k_release import DOMAIN, statement, verified_release, INPUTS, TEMPLATES
from finite16k_pair import encode, pin
from finite16k_traffic import action_hashes

PINS={
    "finite16k_owner.py":"2fed4f7ac58ec359dfe82e17236d57c4ea5fcad1b01c500f39fb89246ccb2486",
    "finite16k_release.py":"e701c049fcf89e62b57099000b3e2d1041436b12f16cc03ea47cfe37c5c5361d",
    "finite16k_entry.py":"20f65b7c3c276c03983f30ef1dda1a19c7e29240025519e430e54c67ddf42187",
}


def archive(content,*,compressed):
    buf=BytesIO()
    with ZipFile(buf,"w") as z:
        for name,raw in sorted(content.items()):
            if "/" in name or "\\" in name or name in (".","..",""):
                raise ValueError("flat stage required")
            item=ZipInfo(name)
            item.create_system=3
            item.external_attr=0o100600<<16
            z.writestr(item,raw,compress_type=ZIP_DEFLATED if compressed else ZIP_STORED)
    return buf.getvalue()


# v1 pins remain the historical baseline. Only the v2 owner consumes veto frames.
V2_PINS={**PINS,
    "finite16k_owner.py":"4cd4d1a9fea51e0eba786eec0481983909ef63e5ed27656f259af9b0877ac887",
    "finite16k_veto.py":"5ce3d5200ec1df475adc1f7cba25c64e0aad03ef66908378edbe7f728a1d062a",
}


V3_PINS={**V2_PINS,
    "finite16k_veto.py":"cd27eaa6c5cb9803aa43e100c940d1a53e4a17d96c64712e755a03e5c5eaa00f",
}


V4_PINS={**V3_PINS,
    "finite16k_pair.py":"04579fffb59cd2ebd8b5af81a54dca2d48d0ec3ad42a12e4daad5692c590f4f9",
    "finite16k_owner.py":"2ca68e897ebee776866da67de95efe4c89eebc216fbd35f6987e1279519ac78e",
    "finite16k_manager.py":"438acf880e2d3a955aa11a431fd5dc40f45781e27b0ac0a9f2110e3a9954ebf1",
}


V5_PINS={**V4_PINS,
    "finite16k_veto.py":"82cb5a0254fd8f85d4ff78b8dc0fec22485317fd683629341c96dea15d368f32",
}


V6_PINS={**V5_PINS,
    "finite16k_owner.py":"aee77197a047f8e3cbd502e139c979dd2e82a0897c7a712d8371ffc690f4ddea",
}


V7_PINS={**V6_PINS,
    "finite16k_manager.py":"4169bbba3b0c208d6f20b325822d4a063ca7ebeddae304a15097e6f3eaef04a3",
}


V8_PINS={**V7_PINS,
    "finite16k_manager.py":"77fe71f7867cdaea894cc6fe49c25a69ef8e0ffebae049c920778924ac991cb3",
}


def build(veto_public=None):
    original=launch._verified(exchange.ARCHIVE,exchange.ARCHIVE_SHA,262144)
    with ZipFile(BytesIO(original)) as z:
        templates={r:json.loads(z.read(r+".json")) for r in launch.ROLES}
        files={name:z.read(name) for name in z.namelist() if name.endswith(".py") and name!="__main__.py"}
        for name in ("release-build-manifest.json",launch.PACKAGE):
            files[name]=z.read(name)
    if pin(templates)!=TEMPLATES:
        raise ValueError("administrative template changed")
    parent=files.pop("finite16k_pair.py")
    if sha256(parent).hexdigest()!="2d03f3f6a6bdb1833e5ac42cc66bbd843e3eafc96ebbf68b797659e8bc167da0":
        raise ValueError("unexpected parent pair module")
    for name,expected in V8_PINS.items():
        if name in files:
            raise ValueError("overlapping guest module")
        files[name]=launch._verified(launch.ROOT/"xdc-harmonized-20261212"/name,expected,65536)
    if files["finite16k_pair.py"]!=parent.replace(b"from holder_guest_observer import manager",
                                                  b"from finite16k_manager import manager"):
        raise ValueError("unexpected pair module changes")
    if veto_public is not None:
        from finite16k_veto import enrollment
        name,record=enrollment(veto_public)
        files[name]=encode(record)
    data=launch.inputs(files[launch.PACKAGE])
    if pin(data)!=INPUTS:
        raise ValueError("different workload")
    files["templates.json"]=encode(templates)
    inventory={name:sha256(raw).hexdigest() for name,raw in files.items()}
    files["runtime-files.json"]=encode(inventory)
    if len(archive(files,compressed=True))>262144:
        raise ValueError("native archive too large")
    return files,templates,inventory,data


class NativePackage:
    def __init__(self,public,envelope,veto_public):
        from finite16k_veto import enrolled
        self.veto_public=veto_public
        files,templates,inventory,data=build(veto_public)
        self.release=verified_release(templates,public,inventory,data,envelope)
        enrolled(self.release)
        files["runtime-release.json"]=encode(envelope)
        self._files=files
        self.public=public
        self.envelope_sha=pin(envelope)
        self.raw=archive(files,compressed=True)
        if len(self.raw)>262144:
            raise ValueError("signed package too large")

    def check(self):
        files,templates,inventory,data=build(self.veto_public)
        raw=self._files["runtime-release.json"]
        envelope=json.loads(raw)
        if pin(envelope)!=self.envelope_sha or encode(envelope)!=raw:
            raise ValueError("different signed release")
        files["runtime-release.json"]=raw
        release=verified_release(templates,self.public,inventory,data,envelope)
        if (self._files!=files or self.raw!=archive(files,compressed=True)
                or encode(release)!=encode(self.release)):
            raise ValueError("runtime package changed")
        return release

    def stage(self,pair,role,spec,args):
        _,data,admin,roles=self.check()
        from finite16k_owner import validate_scope
        digest=pin(pair)
        validate_scope(pair,digest,self.release)
        if (role not in launch.ROLES or encode(roles[role])!=encode(spec)
                or len(args)!=6 or args[:5]!=("--role",role,"--pair-sha256",digest,"--xdc-public")
                or pair["administrative"]!=self.binding()
                or pair["collector_sha256"]!=launch.COLLECTOR_SHA
                or pair["delta_receipts"]!=launch._delta_receipts()
                or pair["service_receipts"]!=launch._installed_services()):
            raise ValueError("different authenticated stage")
        hashes=action_hashes(spec,digest,args[5])
        collector,_=launch._collector()
        content=dict(self._files)
        content["collector.zip"]=collector
        content["pair.json"]=encode(pair)
        content["stage.json"]=encode(dict(role=role,run=launch.RUN,pair_sha256=digest,
                                    action_sha256=hashes,xdc_public=args[5],
                                    release_sha256=admin["release_sha256"]))
        raw=archive(content,compressed=False)
        if len(content["pair.json"])>16384 or len(raw)>2097152:
            raise ValueError("control stage size")
        return raw

    def binding(self):
        _,_,admin,roles=self.release
        return dict(admin_sha256=launch.XDC_ADMIN_SHA,inputs_sha256=admin["inputs_sha256"],
                    service_sha256=admin["service_sha256"],release_sha256=admin["release_sha256"],
                    roles={r:pin(roles[r]) for r in launch.ROLES},
                    payload_sha256={r:launch.PAYLOADS[r][1] for r in launch.ROLES})


def unsigned():
    files,_,_,_=build()
    return archive(files,compressed=True)


if __name__=="__main__":
    import sys
    if sys.argv[1:] not in (["--build"],["--check"]):
        raise SystemExit("expected --build or --check")
    raw=unsigned()
    digest=sha256(raw).hexdigest()
    path=launch.ROOT/f"sphere16k-native-{launch.RUN}-{digest[:12]}.zip"
    if sys.argv[1]=="--build":
        with path.open("xb") as stream:
            if stream.write(raw)!=len(raw):
                raise OSError("short archive write")
    if launch._verified(path,digest,262144)!=raw:
        raise ValueError("archive changed")
    print(path.name,len(raw),digest,"UNSIGNED")
