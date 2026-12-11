import hashlib,json,sys,unittest
from copy import deepcopy
from xdc_load_lease_binding import prepare_fixture,check_postflight
from clock_mapping import NS

class Lease(unittest.TestCase):
 def setUp(self):
    self.t0=100*NS
    self.e={}; self.raw={}; self.h={}
    for role,offset,letter in [('source',1000*NS,'1'),('destination',2000*NS,'2')]:
        self.e[role]=dict(run='fixture-only',boot='boot-'+role,role=role,unit=role+'-tls-expiry.service',invocation=letter*32,ca='c'*64,source_cert='d'*64,destination_cert='e'*64,route_pin=letter*64,challenge=role+'-nonce')
        self.raw[role]=json.dumps(dict(binding=self.e[role],probes=[dict(seq=i,before_ns=self.t0+i*NS,remote_ns=self.t0+i*NS+offset+50000000,after_ns=self.t0+i*NS+100000000) for i in range(3)])).encode()
        self.h[role]=dict(binding=self.e[role],origin_ns=self.t0+offset-9*NS,runtime_ns=75*NS)
    self.proposal=dict(records=self.raw,expected=self.e,t0_ns=self.t0,now_ns=118*NS,drift_ns={r:10000000 for r in self.e},valid_until_ns=227*NS,holders=self.h,reserve_ns=NS,expected_digests={r:hashlib.sha256(a).hexdigest() for r,a in self.raw.items()})
 def test_both_roles_receive_original_conservative_cutoff(self):
    a=prepare_fixture(**self.proposal)
    self.assertFalse(a['native_admission'])
    self.assertEqual(a['source']['active_cutoff_ns'],1159940000000)
    self.assertEqual(a['destination']['active_cutoff_ns'],2159940000000)
 def test_horizon_gate(self):
    with self.assertRaises(ValueError):prepare_fixture(**{**self.proposal,'valid_until_ns':227*NS-1})
 def test_wrong_holder_invocation(self):
    self.h['source']['binding']={**self.e['source'],'invocation':'0'*32}
    with self.assertRaises(ValueError):prepare_fixture(**self.proposal)
 def test_old_first_holder_refuses_pair(self):
    self.h['source']['origin_ns']-=8*NS
    with self.assertRaises(ValueError):prepare_fixture(**self.proposal)
 def test_expiry_equality_refuses(self):
    self.h['source']['origin_ns']=1161060000000-75*NS
    with self.assertRaises(ValueError):prepare_fixture(**self.proposal)
 def test_5s_stop_grace_not_live_time(self):
    self.h['source']['runtime_ns']=80*NS
    with self.assertRaises(ValueError):prepare_fixture(**self.proposal)
 def test_digest_change(self):
    self.raw['source']+=b' '
    with self.assertRaises(ValueError):prepare_fixture(**self.proposal)
 def test_pre_t0_sample_refused_even_when_pinned(self):
    p=json.loads(self.raw['source']);p['probes'][0]['before_ns']-=1
    self.raw['source']=json.dumps(p).encode()
    self.proposal['expected_digests']['source']=hashlib.sha256(self.raw['source']).hexdigest()
    with self.assertRaises(ValueError):prepare_fixture(**self.proposal)
 def test_postflight_checks_late_and_changed_identity(self):
    a=prepare_fixture(**self.proposal)['source']
    edge=a['active_cutoff_ns']
    self.assertIsNone(check_postflight(a,binding=self.e['source'],now_ns=edge-1))
    with self.assertRaises(ValueError):check_postflight(a,binding=self.e['source'],now_ns=edge)
    with self.assertRaises(ValueError):check_postflight(a,binding={**self.e['source'],'source_cert':'f'*64},now_ns=edge-1)
if __name__=='__main__':unittest.main()
