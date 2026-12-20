"""Defensive opaque-value correspondence only; no cryptographic properties."""
import argparse
import hashlib
from pathlib import Path
import re
ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path("crates/nbsr-transport/src/channel_binding.rs")
BASE_SHA="d2b98df1b58cd59cc9405eb6bf26ede5f2dd7d40"
SOURCE_SHA256="cefd89c10ab3030671e463abca4cd04230a8ba1f29a26bc9ee8c1830fd218b54"
def one(pattern,source):
    found=re.findall(pattern,source,re.MULTILINE)
    if len(found)!=1:
        raise ValueError("expected one supported source shape")
    return found[0]
def checked(source):
    source=source.replace("\r\n","\n")
    if hashlib.sha256(source.encode()).hexdigest()!=SOURCE_SHA256:
        raise ValueError("source drift: review correspondence")
    return source
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    p.add_argument("--negative-control",action="store_true")
    args=p.parse_args()
    args.output.write_text(render((ROOT/SOURCE).read_text(encoding="utf-8"),negative=args.negative_control),encoding="utf-8")

FIELDS=("session_id","source_edge_id","destination_edge_id","channel_id","route_id","route_grant_digest","service_id","transport","port","policy_hash","client_nonce","edge_nonce")
WRONG="project(request).8 != request.8,"
def render(source: str, *, negative: bool=False) -> str:
    source=checked(source)
    body=one(r"pub\(crate\) fn context\(&self\) -> ServiceChannelContext<'_> \{\s*ServiceChannelContext \{([^{}]+)\}\s*\}",source)
    assignments=re.findall(r"(\w+):\s*&?self\.(\w+),",body)
    if tuple(x for x,_ in assignments)!=FIELDS or any(y not in FIELDS for _,y in assignments):
        raise ValueError("unexpected context field inventory")
    shape="("+", ".join("u16" if f=="port" else "Seq<u8>" for f in FIELDS)+")"
    values="("+", ".join(f"request.{FIELDS.index(y)}" for _,y in assignments)+")"
    post="\n".join(f"        project(request).{i} == request.{i}," for i in range(len(FIELDS)))
    return (f"// Source-derived field mapping MODEL; base {BASE_SHA}\n// {SOURCE.as_posix()} LF SHA-256 {SOURCE_SHA256}\n"
        "// Text/array values abstracted as opaque byte sequences; no crypto or borrow proof.\n"
        "use vstd::prelude::*;\nverus! {\n"
        + f"pub open spec fn project(request: {shape}) -> {shape} {{ {values} }}\n"
        + f"pub proof fn context_preserves_fields(request: {shape})\n    ensures project(request) == request,\n{post}\n"
        + (f"        {WRONG}\n" if negative else "        // Positive context contract.\n")
        + "{}\n}\n")

if __name__=="__main__":
    main()
