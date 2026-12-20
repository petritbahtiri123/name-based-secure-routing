"""Bounded functional model with opaque identities; no full runtime refinement."""
import argparse
import ast
import hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path("nbsr/federation/authorization.py")
BASE_SHA="41ff260f287d17ff02eadc2f4ef62b61c0766856"
SOURCE_SHA256="f36712df0d3a5965b1b86f7b439953b6c2f08b48700c3d9caa4529c237a49830"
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

WRONG="!invalid(other, dependencies, enlarged),"
TERM="bool(context.dependencies & evidence.revoked_dependencies)"
def render(source: str, *, negative: bool=False) -> str:
    source=checked(source)
    tree=ast.parse(source)
    cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=="BilateralAuthorizer")
    method=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=="_authorize")
    assignments=[(i,n) for i,n in enumerate(method.body) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="invalid" for t in n.targets)]
    if len(assignments)!=1:
        raise ValueError("expected one invalid assignment")
    index,node=assignments[0]
    if not isinstance(node.value,ast.BoolOp) or not isinstance(node.value.op,ast.Or):
        raise ValueError("expected OR rejection predicate")
    terms=[ast.unparse(n) for n in node.value.values]
    if terms.count(TERM)!=1:
        raise ValueError("expected one revoked dependency intersection")
    guard=method.body[index+1]
    if not isinstance(guard,ast.If) or ast.unparse(guard.test)!="invalid" or ast.unparse(guard.body[0])!="return FederationResult(DecisionOutcome.REJECT, ReasonCode.ERR_AUTHORITY)":
        raise ValueError("expected immediate rejection")
    cache=method.body[index+2]
    if not isinstance(cache,ast.If) or ast.unparse(cache.test)!="replay_key in self._decisions":
        raise ValueError("cache ordering changed")
    model="""use vstd::prelude::*;
verus! {
// other is the OR of all remaining invalid clauses, not assumed false.
pub open spec fn invalid(other: bool, dependencies: Set<int>, revoked: Set<int>) -> bool {
    other || exists|id: int| dependencies.contains(id) && revoked.contains(id)
}
pub proof fn revoked_dependency_blocks(other: bool, dependencies: Set<int>, revoked: Set<int>, id: int)
    requires dependencies.contains(id), revoked.contains(id),
    ensures invalid(other, dependencies, revoked),
{}
pub proof fn revocation_extension_keeps_rejection(other: bool, dependencies: Set<int>, revoked: Set<int>, enlarged: Set<int>)
    requires revoked.subset_of(enlarged), invalid(other, dependencies, revoked),
    ensures invalid(other, dependencies, enlarged),
        // @NEGATIVE@
{
    if !other {
        let id = choose|id: int| dependencies.contains(id) && revoked.contains(id);
        assert(enlarged.contains(id));
    }
}
}
"""
    return f"// Source-linked set MODEL; base {BASE_SHA}\n// {SOURCE.as_posix()} LF SHA-256 {SOURCE_SHA256}\n// Extracted term: {TERM}; other covers {len(terms)-1} remaining clauses.\n"+model.replace("// @NEGATIVE@",WRONG if negative else "// Positive dependency contract.")

if __name__=="__main__":
    main()
