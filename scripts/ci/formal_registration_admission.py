"""Extract the post-observation scalar admission guard, not Go state effects."""
import argparse
import hashlib
from pathlib import Path
import re
ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path("client/nbsr-go-client/internal/session/registration_work_development.go")
BASE_SHA="61613a86004496108c45ed931aec37d31a5a869e"
SOURCE_SHA256="80dc9e43ff413c5e1442c32765fd330d30509704ce055148a50fafdcb8cdbdac"
PATTERN=r"func \(b \*DevelopmentRegistrationWork\) admit\(now uint64\) error \{\s*if ([^\n]+) \{\s*return ErrDevelopmentRegistration\s*\}\s*return nil\s*\}"
WRONG="now == deadline ==> !rejected,"
def render(source: str, *, negative: bool=False) -> str:
    source=source.replace("\r\n","\n")
    if hashlib.sha256(source.encode()).hexdigest()!=SOURCE_SHA256:
        raise ValueError("source drift: review admission predicate")
    found=re.findall(PATTERN,source)
    if len(found)!=1:
        raise ValueError("expected exactly one admit guard")
    expression=found[0]
    for old,new in [("b.currentLocked()","current"),("b.observe(now) != nil","observation_failed"),("b.denied","denied"),("b.terminated","terminated"),("b.closing","closing"),("b.deadline","deadline")]:
        expression=expression.replace(old,new)
    return (f"// Post-observation scalar predicate only; base {BASE_SHA}\n"
        f"// {SOURCE.as_posix()} LF SHA-256 {SOURCE_SHA256}\n"
        "use vstd::prelude::*;\nverus! {\n"
        "fn registration_rejected(current: bool, observation_failed: bool, denied: bool, terminated: bool, closing: bool, now: u64, deadline: u64) -> (rejected: bool)\n"
        "    ensures\n"
        "        rejected == (!current || observation_failed || denied || terminated || closing || now >= deadline),\n"
        "        !rejected ==> (current && !observation_failed && !denied && !terminated && !closing && now < deadline),\n"
        "        now >= deadline ==> rejected,\n"
        "        (!current || observation_failed || denied || terminated || closing) ==> rejected,\n"
        + (f"        {WRONG}\n" if negative else "        // Positive admission contract.\n")
        + f"{{ {expression} }}\n}}\n")
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    parser.add_argument("--negative-control",action="store_true")
    args=parser.parse_args()
    args.output.write_text(render((ROOT/SOURCE).read_text(encoding="utf-8"),negative=args.negative_control),encoding="utf-8")
if __name__=="__main__":
    main()
