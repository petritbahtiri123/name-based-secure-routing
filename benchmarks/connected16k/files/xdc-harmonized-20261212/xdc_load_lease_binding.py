"""FIXTURE ONLY: joins sealed load phases to existing pair lease arithmetic. No dispatch."""
if __name__ == '__main__':
    raise SystemExit('NATIVE_DISABLED: offline fixture only')

import hashlib
import json
from archive_json import scan
from clock_mapping import admit_pair_fixture, KEYS, NS
from phases import CUTS

ROLES = {'source', 'destination'}

def prepare_fixture(*, records, expected, t0_ns, now_ns, drift_ns, valid_until_ns,
                    holders, reserve_ns, expected_digests):
    if any(type(x) is not dict or set(x) != ROLES
           for x in (records, expected, drift_ns, holders, expected_digests)):
        raise ValueError('exact pair required')
    if type(t0_ns) is not int or type(valid_until_ns) is not int or valid_until_ns < t0_ns + CUTS['publication']*NS:
        raise ValueError('original phase horizon')
    origins = {}
    for role in sorted(ROLES):
        raw = records[role]
        holder = holders[role]
        if type(raw) is not bytes or not 0 < len(raw) <= 16384 or hashlib.sha256(raw).hexdigest() != expected_digests[role]:
            raise ValueError('receipt digest/extent')
        if set(expected[role]) != KEYS or holder.get('binding') != expected[role] or holder.get('runtime_ns') != 75*NS:
            raise ValueError('original holder identity/lifetime')
        # Same request interval; a bound sample predating the original T0 cannot contribute.
        scan(raw)
        probes = json.loads(raw)['probes']
        if not isinstance(probes, list) or len(probes) != 3 or any(
            type(q.get('before_ns')) is not int or q['before_ns'] < t0_ns for q in probes
        ):
            raise ValueError('sample outside original run')
        origins[role] = holder['origin_ns']
    roles = admit_pair_fixture(records, expected=expected, t0_ns=t0_ns, now_ns=now_ns,
                               drift_ns=drift_ns, valid_until_ns=valid_until_ns,
                               lease_origin_ns=origins, reserve_ns=reserve_ns)
    for role, proof in roles.items():
        proof['not_after_ns'] = origins[role] + 75*NS
        proof['admitted_now_lo_ns'] = proof['t0_remote_lo_ns'] + now_ns - t0_ns
    return dict(roles, native_admission=False, mode='OFFLINE_FIXTURE_ONLY', reserve_ns=reserve_ns)

def check_postflight(proof, *, binding, now_ns):
    # In native code this check must be AFTER the final same-holder public cert readback.
    if proof.get('native_admission') is not False or proof.get('binding') != binding:
        raise ValueError('postflight identity')
    if type(now_ns) is not int or not proof['admitted_now_lo_ns'] <= now_ns < min(
        proof['not_after_ns'], proof['active_cutoff_ns']
    ):
        raise ValueError('postflight deadline')
