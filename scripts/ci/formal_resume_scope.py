"""Defensive opaque-value correspondence only; no cryptographic properties."""
import argparse
import hashlib
from pathlib import Path
import re
ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path("crates/nbsr-transport/src/resumption.rs")
BASE_SHA="d2b98df1b58cd59cc9405eb6bf26ede5f2dd7d40"
SOURCE_SHA256="0010dae2aa4502ab2fb820c3522212e3dcfda5d3048cd0291d827129dc379a06"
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

WRONG="!rejected ==> !service_equal,"
def render(source: str, *, negative: bool=False) -> str:
    source=checked(source)
    expression=one(r"if (record\.old\.channel\.channel\.service_id != new\.channel\.channel\.service_id[\s\S]*?)\n        \{",source)
    expression=" ".join(expression.split())
    replacements={
        "record.old.channel.channel.service_id != new.channel.channel.service_id":"!service_equal",
        "record.old.channel.policy_hash != new.channel.policy_hash":"!policy_equal",
        "record.old.channel.client_session_key_thumbprint != new.channel.client_session_key_thumbprint":"!thumbprint_equal",
    }
    for old,new in replacements.items():
        if expression.count(old)!=1:
            raise ValueError("scope comparison shape changed")
        expression=expression.replace(old,new)
    if expression != "!service_equal || !policy_equal || !thumbprint_equal":
        raise ValueError("unexpected scope predicate")
    return (f"// Source-linked three-field comparison only; base {BASE_SHA}\n// {SOURCE.as_posix()} LF SHA-256 {SOURCE_SHA256}\n"
        "use vstd::prelude::*;\nverus! {\n"
        "fn resume_scope_rejected(service_equal: bool, policy_equal: bool, thumbprint_equal: bool) -> (rejected: bool)\n"
        "    ensures\n"
        "        rejected == (!service_equal || !policy_equal || !thumbprint_equal),\n"
        "        !rejected == (service_equal && policy_equal && thumbprint_equal),\n"
        "        !service_equal ==> rejected,\n"
        "        !policy_equal ==> rejected,\n"
        "        !thumbprint_equal ==> rejected,\n"
        + (f"        {WRONG}\n" if negative else "        // Positive scope contract.\n")
        + f"{{ {expression} }}\n}}\n")

if __name__=="__main__":
    main()
