include!("../../nbsr-transport/tests/connector_authority.rs");
#[path = "../../nbsr-transport/src/connector_anchor.rs"]
mod anchor;
#[path = "../../nbsr-transport/src/connector_currentness.rs"]
mod currentness;
#[path = "../../nbsr-transport/src/connector_publication.rs"]
mod publication;
#[path = "../../nbsr-transport/src/connector_source.rs"]
mod source;
#[path = "../../nbsr-transport/tests/support/connector_stage3_fixture.rs"]
mod stage3_fixture;
#[path = "../../nbsr-transport/src/connector_storage.rs"]
mod storage;
#[test]
fn native_pair_publication_r2_negative_keeps_pending_immutable_and_owned() {
    use storage::History;
    for mode in [1, 2, 3] {
        let root = stage3_fixture::Root::new();
        let (j, trust, status) = stage3_fixture::pair_from_json(include_str!(
            "../../nbsr-transport/tests/fixtures/connector_currentness_native_epoch.json"
        ));
        let request = stage3_fixture::unhex(&j["cases"][0]["request"]);
        let response = stage3_fixture::unhex(&j["cases"][0]["response"]);
        let retained = std::collections::BTreeMap::from([(trust.status_domain, None)]);
        let pair = currentness::verify(
            &request, &response, &trust, &retained, &status, [b'R'; 32], None, 1750000100,
            1750000101, false,
        )
        .unwrap();
        let scope = codec::encode(&trust.scope);
        let binding = anchor::Binding::supplied(
            trust.cid,
            trust.context,
            [b'N'; 32],
            Sha256::digest(scope).into(),
            "gateway-test",
        )
        .unwrap();
        let mut journal = publication::Journal::new(
            History::create(&root.0.join("publication.db")).unwrap(),
            binding.clone(),
        );
        let seed = codec::encode(&V::Map((0..4).map(|k| (k, V::Array(vec![]))).collect()));
        let genesis = journal.commission_supplied_seed(&seed).unwrap();
        let state = map(pair.state()).unwrap();
        let mut floors = Vec::new();
        for (domain, wire) in pair.cuts() {
            let cut = source::verify_cut(
                wire,
                &trust.sources[domain],
                None,
                &[],
                1750000100,
                1750000101,
            )
            .unwrap();
            floors.push(V::Array(vec![
                V::Bytes(domain.to_vec()),
                V::Uint(1),
                get(map(cut.body()).unwrap(), 7).unwrap().clone(),
                V::Bytes(Sha256::digest(codec::encode(cut.body())).to_vec()),
            ]));
        }
        let snapshot = codec::encode(&V::Map(
            vec![
                V::Text("NBSR-Connector-Safety-Snapshot-review1".into()),
                V::Uint(1),
                V::Bytes(trust.context.to_vec()),
                V::Bytes(vec![b'N'; 32]),
                V::Uint(1),
                V::Bytes(vec![b'T'; 32]),
                genesis.clone(),
                V::Array(floors),
                V::Array(vec![]),
                V::Array(vec![]),
                state[&5].clone(),
                state[&1].clone(),
            ]
            .into_iter()
            .enumerate()
            .map(|(k, v)| (k as u64, v))
            .collect(),
        ));
        let verify = |raw: &[u8], prior: &[u8], negative: &[V]| -> storage::Result<()> {
            if raw != snapshot || prior != seed || !negative.is_empty() {
                return Err("fixture snapshot invalidated".into());
            }
            currentness::verify(
                &request, &response, &trust, &retained, &status, [b'R'; 32], None, 1750000100,
                1750000101, false,
            )?;
            Ok(())
        };
        journal.prepare(&snapshot, verify).unwrap();
        let advance = journal.advance_request([b'Q'; 32], verify).unwrap();
        let mut ledger = anchor::Ledger::new(
            History::create(&root.0.join("independent-anchor.db")).unwrap(),
            binding,
        );
        ledger
            .commission_supplied_seed(
                codec::bytes(&genesis, 32, false)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            ledger
                .handle_supplied_identity(&advance, "gateway-test")
                .unwrap()
                .status,
            "advanced"
        );
        // Existing owner setup is explicitly synthetic; this is not admission.
        let (mut g, _) = setup();
        let row = r2_fixture()["rows"][(mode - 1) as usize].clone();
        let mut provider = r2_provider(&row, &g);
        let case = if mode == 3 { 0 } else { 1 };
        let raw = hex(row["cases"][case]["wire"].as_str().unwrap());
        provider.bind_initial_time_test_role(time_role()).unwrap();
        provider
            .install_initial_time(signed_measurement(time_role(), 10, 110, 1), 110)
            .unwrap();
        let event = provider
            .verify_r2_event_with_initial_time(&raw, g.owner.as_ref().unwrap(), 120)
            .unwrap();
        journal
            .retain_supplied_negative(event.retained_evidence())
            .unwrap();
        let outcome = provider
            .apply_verified_event_with_initial_time(&mut g, event, 121)
            .unwrap();
        assert!(!g.owner.as_ref().unwrap().eligible);
        assert!(journal.advance_request([b'Q'; 32], verify).is_err());
        let mut stored = History::open(&root.0.join("publication.db")).unwrap();
        stored
            .exclusive(|tx| {
                let state = codec::decode_value(&tx.read(storage::Slot::Primary)?.unwrap())?;
                assert_eq!(get(map(&state)?, 4)?, &V::Bytes(snapshot.clone()));
                Ok(())
            })
            .unwrap();
        if let Applied::Cleanup(ticket) = outcome {
            assert!(g.owner.is_some());
            ticket.complete(Ok(()));
            g.finish_cleanup(&ticket).unwrap();
            assert!(g.owner.is_none());
        } else {
            assert_eq!(mode, 3);
            assert!(matches!(outcome, Applied::Denied));
            assert!(g.owner.is_some());
        }
        assert!(!provider.registration_ready());
    }
}
