"""Bounded functional model with opaque identities; no full runtime refinement."""
import argparse
import hashlib
from pathlib import Path
import re
ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path("client/nbsr-go-client/internal/resolution/router.go")
BASE_SHA="41ff260f287d17ff02eadc2f4ef62b61c0766856"
SOURCE_SHA256="e8e09c07bd077d025ccdb22243c444a138f7a8ff141670b7428c88357b5ce77d"
def checked(source):
    source=source.replace("\r\n","\n")
    if hashlib.sha256(source.encode()).hexdigest()!=SOURCE_SHA256:
        raise ValueError("source drift: review correspondence")
    return source
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    p.add_argument("--negative-control",action="store_true")
    a=p.parse_args()
    a.output.write_text(render((ROOT/SOURCE).read_text(encoding="utf-8"),negative=a.negative_control),encoding="utf-8")

WRONG="composed(mapping, template).7 != mapping.7,"
FIELDS=("ServiceIdentity","ServiceDigest","Digest","SourceOperator","SourceEdge","TargetOperator","Transport","Port","PolicyHash")
# Values selected from routeContext's returned struct, with existing typed conversions opaque.
ROUTE_SOURCES=("mapping.ServiceIdentity","mapping.ServiceDigest","authority.RouteIntentDigest(intent.Digest)","intent.SourceOperator","intent.SourceEdge","intent.TargetOperator","intent.Transport","intent.Port","authority.PolicyDigest(intent.PolicyHash)")
KEY_SOURCES=("authority.ServiceDigest(route.ServiceDigest)","route.Intent.Digest","route.Intent.SourceOperator","route.Intent.SourceEdge","route.Intent.TargetOperator","route.Intent.Transport","route.Intent.Port","route.Intent.PolicyHash")
def render(source: str, *, negative: bool=False) -> str:
    source=checked(source)
    route=source.split("func routeContext(",1)[1].split("func buildAcquireRequest(",1)[0].split("return RouteContext{",1)[1]
    build=source.split("func buildAcquireRequest(",1)[1].split("type RoutedStream",1)[0]
    assignments=re.findall(r"\b(\w+):\s*([^,\n}]+)",route)
    mapping={}
    for field,value in assignments:
        value=value.strip()
        if field in FIELDS and value in ROUTE_SOURCES:
            mapping[field]=value
    if tuple(mapping.get(f) for f in FIELDS)!=ROUTE_SOURCES:
        raise ValueError("route projection shape changed")
    if "request := template" not in build or "request.Intent = route.Intent" not in build:
        raise ValueError("request projection changed")
    keys=("ServiceDigest","IntentDigest","SourceOperator","SourceEdge","TargetOperator","Transport","Port","PolicyHash")
    for field,value in zip(keys,KEY_SOURCES):
        if re.findall(r"request\.Key\."+field+r" = ([^\n]+)",build)!=[value]:
            raise ValueError("key projection changed: "+field)
    shape="("+", ".join("u16" if f=="Port" else "Seq<u8>" for f in FIELDS)+")"
    # Field indices correspond to the checked source mappings above, not crypto operations.
    values="("+", ".join(f"mapping.{i}" for i in range(len(FIELDS)))+")"
    route_values="("+", ".join(f"route.{i}" for i in range(len(FIELDS)))+")"
    return (f"// Source-linked value composition MODEL; base {BASE_SHA}\n// {SOURCE.as_posix()} LF SHA-256 {SOURCE_SHA256}\n"
        "use vstd::prelude::*;\nverus! {\n"
        +f"pub open spec fn route_projection(mapping: {shape}) -> {shape} {{ {values} }}\n"
        +f"pub open spec fn request_projection(route: {shape}, template: {shape}) -> {shape} {{ {route_values} }}\n"
        +f"pub open spec fn composed(mapping: {shape}, template: {shape}) -> {shape} {{ request_projection(route_projection(mapping), template) }}\n"
        +f"pub proof fn mapping_owned_values_survive(mapping: {shape}, template: {shape})\n    ensures composed(mapping,template) == mapping,\n"
        +"\n".join(f"        composed(mapping,template).{i} == mapping.{i}," for i in range(len(FIELDS)))+"\n"
        +(f"        {WRONG}\n" if negative else "        // Positive mapping contract.\n")+"{}\n}\n")

if __name__=="__main__":
    main()
