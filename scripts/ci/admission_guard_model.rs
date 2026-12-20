// One cleanup guard lifetime MODEL. At most one attempt, not confirmed removal.
// Base @BASE_SHA@; source LF SHA-256 @SOURCE_SHA256@
use vstd::prelude::*;
verus! {
// Tuple fields: alive, armed, number of terminal-release attempts.
pub open spec fn valid(s: (bool,bool,nat)) -> bool {
    s.2 <= 1 && (s.0 ==> s.2 == 0)
}
pub open spec fn disarm(s: (bool,bool,nat)) -> (bool,bool,nat) {
    (s.0, false, s.2)
}
pub open spec fn drop_guard(s: (bool,bool,nat)) -> (bool,bool,nat) {
    if s.0 { (false, false, s.2 + if s.1 { (1 as nat) } else { (0 as nat) }) } else { s }
}
pub proof fn fresh_guard()
    ensures valid((true,true,(0 as nat))),
{}
pub proof fn disarm_suppresses_attempt(s: (bool,bool,nat))
    requires valid(s),
    ensures valid(disarm(s)), valid(drop_guard(disarm(s))),
        drop_guard(disarm(s)).2 == s.2,
{}
pub proof fn drop_consumes_once(s: (bool,bool,nat))
    requires valid(s),
    ensures valid(drop_guard(s)), !drop_guard(s).0,
        drop_guard(drop_guard(s)) == drop_guard(s),
        s.0 && s.1 ==> drop_guard(s).2 == 1,
        // @NEGATIVE_POSTCONDITION@
{}
}
