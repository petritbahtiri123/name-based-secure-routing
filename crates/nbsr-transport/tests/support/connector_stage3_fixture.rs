use crate::{codec, currentness, source};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
pub(crate) struct Root(pub(crate) PathBuf);
impl Root {
    pub(crate) fn new() -> Self {
        let base = std::env::temp_dir().canonicalize().unwrap();
        for _ in 0..100 {
            let p = base.join(format!(
                "nbsr-storage-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&p) {
                Ok(()) => return Self(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        }
        panic!("test-owned directory unavailable")
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let base = std::env::temp_dir().canonicalize().unwrap();
            assert_eq!(self.0.parent(), Some(base.as_path()));
            assert_eq!(self.0.canonicalize().unwrap(), self.0);
            assert!(
                self.0
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("nbsr-storage-")
            );
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
pub(crate) fn sign_fixture(payload: &[u8], kid: &[u8], seed: u8) -> Vec<u8> {
    use codec::Value as V;
    use ed25519_dalek::{Signer, SigningKey};
    assert!(kid.len() < 24);
    let key = SigningKey::from_bytes(&[seed; 32]);
    let mut protected = vec![0xa2, 1, 0x27, 4, 0x40 + kid.len() as u8];
    protected.extend(kid);
    let context = codec::encode(&V::Array(vec![
        V::Text("Signature1".into()),
        V::Bytes(protected.clone()),
        V::Bytes(vec![]),
        V::Bytes(payload.to_vec()),
    ]));
    let mut wire = vec![0xd2];
    wire.extend(codec::encode(&V::Array(vec![
        V::Bytes(protected),
        V::Map(Default::default()),
        V::Bytes(payload.to_vec()),
        V::Bytes(key.sign(&context).to_bytes().to_vec()),
    ])));
    wire
}
pub(crate) fn unhex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
pub(crate) fn pair_fixture() -> (
    serde_json::Value,
    currentness::SuppliedPairTrust,
    currentness::RetainedStatus,
) {
    pair_from_json(include_str!(
        "../fixtures/connector_currentness_native.json"
    ))
}
pub(crate) fn pair_from_json(
    raw: &str,
) -> (
    serde_json::Value,
    crate::currentness::SuppliedPairTrust,
    crate::currentness::RetainedStatus,
) {
    let j: serde_json::Value = serde_json::from_str(raw).unwrap();
    let role = |r: &serde_json::Value| source::SuppliedRole {
        kid: unhex(&r["kid"]),
        key: unhex(&r["key"]).try_into().unwrap(),
        not_before: r["not_before"].as_u64().unwrap(),
        expires: r["expires"].as_u64().unwrap(),
    };
    let assignment = |s: &serde_json::Value| source::SuppliedAssignment {
        cid: unhex(&s["cid"]).try_into().unwrap(),
        scope: unhex(&s["scope"]).try_into().unwrap(),
        domain: unhex(&s["domain"]).try_into().unwrap(),
        source: unhex(&s["source"]).try_into().unwrap(),
        epoch: s["epoch"].as_u64().unwrap(),
        cut: role(&s["cut"]),
        acceptance: role(&s["acceptance"]),
        allowlist: s["allowlist"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p[0].as_str().unwrap().into(), p[1].as_u64().unwrap()))
            .collect(),
        initial_size: s["initial_size"].as_u64().unwrap(),
        initial_root: unhex(&s["initial_root"]).try_into().unwrap(),
    };
    let sources = if let Some(sources) = j["sources"].as_array() {
        sources
            .iter()
            .map(|s| {
                let a = assignment(s);
                (a.domain, a)
            })
            .collect()
    } else {
        let a = assignment(&j["source"]);
        std::collections::BTreeMap::from([(a.domain, a)])
    };
    let trust = currentness::SuppliedPairTrust {
        context: unhex(&j["context"]).try_into().unwrap(),
        cid: unhex(&j["cid"]).try_into().unwrap(),
        scope: codec::decode_value(&unhex(&j["scope"])).unwrap(),
        grant: codec::decode_value(&unhex(&j["grant"])).unwrap(),
        sources,
        status_domain: unhex(&j["status_domain"]).try_into().unwrap(),
        status: role(&j["status"]),
        status_epoch: j["status_epoch"].as_u64().unwrap(),
    };
    let status = currentness::RetainedStatus {
        row: codec::decode_value(&unhex(&j["row"])).unwrap(),
        artifacts: vec![],
    };
    (j, trust, status)
}
