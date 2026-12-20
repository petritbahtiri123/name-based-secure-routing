"""Extract bounded functional scalar contracts; runtime refinement remains open."""
import argparse
import hashlib
from pathlib import Path
import re
ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path("crates/nbsr-transport/src/channel_streams.rs")
BASE_SHA="ce6fdff6f5b6a317ead6c6682bbe9e78f8b16e79"
SOURCE_SHA256="f7880a27e6ddfc58d2d1e5be464bba19a0a34362654ecf1089ace166872c5311"
def one(pattern,source):
    found=re.findall(pattern,source,re.MULTILINE)
    if len(found)!=1:
        raise ValueError("expected one supported source shape")
    return found[0]
def checked(source):
    source=source.replace("\r\n","\n")
    if hashlib.sha256(source.encode()).hexdigest()!=SOURCE_SHA256:
        raise ValueError("source drift: review scalar correspondence")
    return source
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    parser.add_argument("--negative-control",action="store_true")
    args=parser.parse_args()
    args.output.write_text(render((ROOT/SOURCE).read_text(encoding="utf-8"),negative=args.negative_control),encoding="utf-8")

WRONG="result.0 == result.1,"
def render(source: str, *, negative: bool=False) -> str:
    source=checked(source)
    permit=one(r"if (entry\.credit_epoch\.is_some\(\) \|\| entry\.gate\.is_accepted\(\) \|\| entry\.gate\.is_opened\(\)) \{\s*Ok\(\(\)\)",source)
    reserve=one(r"if (entry\.credit_epoch\.is_none\(\) && !entry\.gate\.is_opened\(\)) \{\s*return Err\(StreamReject::ControlRejected\);",source)
    credited=one(r"pub\(crate\) fn validate_credited_application_stream\([\s\S]*?if (entry\.credit_epoch\.is_some\(\)) \{\s*Ok\(\(\)\)",source)
    def rename(s):
        return s.replace("entry.credit_epoch.is_some()","credited").replace("entry.credit_epoch.is_none()","!credited").replace("entry.gate.is_accepted()","accepted").replace("entry.gate.is_opened()","opened")
    return (f"// Source-linked state predicates only; base {BASE_SHA}\n// {SOURCE.as_posix()} LF SHA-256 {SOURCE_SHA256}\n"
        "use vstd::prelude::*;\nverus! {\n"
        "fn payload_state(credited: bool, accepted: bool, opened: bool) -> (result: (bool,bool,bool))\n"
        "    ensures\n"
        "        result.0 == (credited || accepted || opened),\n"
        "        result.1 == (credited || opened),\n"
        "        result.2 == credited,\n"
        "        result.1 ==> result.0,\n"
        "        result.2 ==> (result.0 && result.1),\n"
        "        !credited && !opened ==> !result.1,\n"
        "        !credited && accepted && !opened ==> (result.0 && !result.1),\n"
        + (f"        {WRONG}\n" if negative else "        // Positive scalar contract.\n")
        + f"{{ ({rename(permit)}, !({rename(reserve)}), {rename(credited)}) }}\n}}\n")

if __name__=="__main__":
    main()
