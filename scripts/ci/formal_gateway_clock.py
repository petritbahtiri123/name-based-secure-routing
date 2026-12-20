"""Extract bounded functional scalar contracts; runtime refinement remains open."""
import argparse
import hashlib
from pathlib import Path
import re
ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path("crates/nbsr-transport/src/connector_registration.rs")
BASE_SHA="ce6fdff6f5b6a317ead6c6682bbe9e78f8b16e79"
SOURCE_SHA256="ae43f8d7038cafbdf8e1f19cb3421fe99eb2c9e6af233b2f43955dfa02cbe290"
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

WRONG="result.2 ==> (match last { None => true, Some(previous) => now > previous }),"
def render(source: str, *, negative: bool=False) -> str:
    source=checked(source)
    body=one(r"fn observe_time\(&mut self, now: u64\) -> Result<\(\)> \{([\s\S]*?)\n    \}\n    pub fn attach",source)
    guard=one(r"if ([\s\S]*?)\n        \{",body)
    failure=one(r"self\.clock_failed = (true);",body)
    success=one(r"self\.last_time = (Some\(now\));",body)
    guard=" ".join(guard.split()).replace("self.clock_failed","failed").replace("self.last_time.is_some_and(|previous| now < previous)","(match last { None => false, Some(previous) => now < previous })")
    return (f"// Scalar projection of observe_time; base {BASE_SHA}\n// {SOURCE.as_posix()} LF SHA-256 {SOURCE_SHA256}\n"
        "use vstd::prelude::*;\nverus! {\n"
        "fn gateway_clock(failed: bool, last: Option<u64>, now: u64) -> (result: (bool,Option<u64>,bool))\n"
        "    ensures\n"
        "        result.2 == (!failed && now <= 253402300799 && (match last { None => true, Some(previous) => now >= previous })),\n"
        "        result.0 == !result.2,\n"
        "        failed ==> result.0,\n"
        "        !result.2 ==> result.1 == last,\n"
        "        result.2 ==> result.1 == Some(now),\n"
        "        result.2 ==> (match last { None => true, Some(previous) => now >= previous }),\n"
        + (f"        {WRONG}\n" if negative else "        // Positive scalar contract.\n")
        + f"{{ if {guard} {{ ({failure}, last, false) }} else {{ (failed, {success}, true) }} }}\n}}\n")

if __name__=="__main__":
    main()
