use react_native_mls::{
    crypto_provider, supported_cipher_suites, ClientOptions, MlsClient, MlsError, ProcessedMessage,
};

const CS: u16 = 1; // MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519

fn client(name: &str) -> std::sync::Arc<MlsClient> {
    MlsClient::create(name.as_bytes().to_vec(), CS, None).unwrap()
}

fn expect_app(msg: ProcessedMessage) -> (Vec<u8>, Vec<u8>) {
    match msg {
        ProcessedMessage::Application { sender, data, .. } => (sender.identity, data),
        other => panic!("expected application message, got {other:?}"),
    }
}

#[test]
fn supports_expected_cipher_suites() {
    let suites = supported_cipher_suites();
    // P-521 (5) is only available with AWS-LC.
    let expected: &[u16] = if cfg!(feature = "aws-lc") {
        &[1, 2, 3, 5, 7]
    } else {
        &[1, 2, 3, 7]
    };
    for &cs in expected {
        assert!(
            suites.contains(&cs),
            "missing cipher suite {cs}: {suites:?}"
        );
    }
}

#[test]
fn reports_the_crypto_provider() {
    let expected = if cfg!(feature = "aws-lc") {
        "aws-lc"
    } else {
        "rustcrypto"
    };
    assert_eq!(crypto_provider(), expected);
}

#[test]
fn every_cipher_suite_runs_a_conversation() {
    for cs in supported_cipher_suites() {
        let alice = MlsClient::create(b"alice".to_vec(), cs, None).unwrap();
        let bob = MlsClient::create(b"bob".to_vec(), cs, None).unwrap();

        let group = alice.create_group(None).unwrap();
        let bundle = group
            .add_members(vec![bob.generate_key_package().unwrap()])
            .unwrap();
        group.merge_pending_commit().unwrap();
        let bob_group = bob.join_group(bundle.welcome.unwrap(), None).unwrap();

        let ct = bob_group.encrypt(b"hello".to_vec(), None).unwrap();
        let (sender, data) = expect_app(group.process_message(ct).unwrap());
        assert_eq!((sender, data), (b"bob".to_vec(), b"hello".to_vec()), "{cs}");

        // The exported state, with its signature key, restores under the same suite.
        let restored = MlsClient::restore(alice.export_state().unwrap()).unwrap();
        let ct = restored
            .load_group(group.group_id())
            .unwrap()
            .encrypt(b"again".to_vec(), None)
            .unwrap();
        let (_, data) = expect_app(bob_group.process_message(ct).unwrap());
        assert_eq!(data, b"again", "{cs}");
    }
}

#[test]
fn create_add_message_remove() {
    let alice = client("alice");
    let bob = client("bob");
    let carol = client("carol");

    let group = alice.create_group(Some(b"chat-1".to_vec())).unwrap();
    assert_eq!(group.epoch(), 0);

    // Alice adds Bob and Carol in one commit.
    let bundle = group
        .add_members(vec![
            bob.generate_key_package().unwrap(),
            carol.generate_key_package().unwrap(),
        ])
        .unwrap();
    assert!(group.has_pending_commit());
    assert_eq!(group.merge_pending_commit().unwrap(), 1);
    let welcome = bundle.welcome.expect("welcome for added members");
    assert!(bundle.ratchet_tree.is_none(), "tree is in the welcome");

    let bob_group = bob.join_group(welcome.clone(), None).unwrap();
    let carol_group = carol.join_group(welcome, None).unwrap();
    assert_eq!(bob.key_package_count(), 0, "used key package is deleted");
    assert_eq!(bob_group.group_id(), b"chat-1");
    assert_eq!(bob_group.epoch(), 1);
    assert_eq!(bob_group.members().len(), 3);

    // Everyone shares the same epoch secrets.
    assert_eq!(
        group.epoch_authenticator().unwrap(),
        bob_group.epoch_authenticator().unwrap()
    );
    assert_eq!(
        group.export_secret(b"call".to_vec(), vec![], 32).unwrap(),
        carol_group
            .export_secret(b"call".to_vec(), vec![], 32)
            .unwrap()
    );

    // Application messages in both directions.
    let ct = bob_group.encrypt(b"hi all".to_vec(), None).unwrap();
    let (sender, data) = expect_app(group.process_message(ct.clone()).unwrap());
    assert_eq!(
        (sender.as_slice(), data.as_slice()),
        (&b"bob"[..], &b"hi all"[..])
    );
    let (_, data) = expect_app(carol_group.process_message(ct).unwrap());
    assert_eq!(data, b"hi all");

    // Alice removes Carol.
    let carol_index = group
        .members()
        .into_iter()
        .find(|m| m.identity == b"carol")
        .unwrap()
        .index;
    let bundle = group.remove_members(vec![carol_index]).unwrap();
    group.merge_pending_commit().unwrap();

    match bob_group.process_message(bundle.commit.clone()).unwrap() {
        ProcessedMessage::Commit {
            epoch,
            removed_self,
            ..
        } => {
            assert_eq!(epoch, 2);
            assert!(!removed_self);
        }
        other => panic!("expected commit, got {other:?}"),
    }
    match carol_group.process_message(bundle.commit).unwrap() {
        ProcessedMessage::Commit { removed_self, .. } => assert!(removed_self),
        other => panic!("expected commit, got {other:?}"),
    }

    // Carol can no longer read new messages.
    let ct = group.encrypt(b"carol is gone".to_vec(), None).unwrap();
    let (_, data) = expect_app(bob_group.process_message(ct.clone()).unwrap());
    assert_eq!(data, b"carol is gone");
    assert!(carol_group.process_message(ct).is_err());
}

#[test]
fn export_and_restore_mid_conversation() {
    let alice = client("alice");
    let bob = client("bob");

    let group = alice.create_group(None).unwrap();
    let group_id = group.group_id();
    assert_eq!(group_id.len(), 32);
    let bundle = group
        .add_members(vec![bob.generate_key_package().unwrap()])
        .unwrap();
    group.merge_pending_commit().unwrap();
    let bob_group = bob.join_group(bundle.welcome.unwrap(), None).unwrap();

    let m1 = group.encrypt(b"one".to_vec(), None).unwrap();
    expect_app(bob_group.process_message(m1).unwrap());

    // Both sides persist, drop everything, and restore.
    let alice_state = alice.export_state().unwrap();
    let bob_state = bob.export_state().unwrap();
    drop((group, bob_group, alice, bob));

    let alice = MlsClient::restore(alice_state).unwrap();
    let bob = MlsClient::restore(bob_state).unwrap();
    assert_eq!(alice.identity(), b"alice");
    assert_eq!(alice.group_ids(), vec![group_id.clone()]);

    let group = alice.load_group(group_id.clone()).unwrap();
    let bob_group = bob.load_group(group_id).unwrap();
    assert_eq!(group.epoch(), bob_group.epoch());

    let m2 = group.encrypt(b"two".to_vec(), None).unwrap();
    let (_, data) = expect_app(bob_group.process_message(m2).unwrap());
    assert_eq!(data, b"two");

    // Bob refreshes his keys; Alice applies it.
    let bundle = bob_group.commit().unwrap();
    bob_group.merge_pending_commit().unwrap();
    group.process_message(bundle.commit).unwrap();
    assert_eq!(
        group.epoch_authenticator().unwrap(),
        bob_group.epoch_authenticator().unwrap()
    );
}

#[test]
fn late_message_from_previous_epoch_is_decrypted() {
    let alice = client("alice");
    let bob = client("bob");
    let group = alice.create_group(None).unwrap();
    let bundle = group
        .add_members(vec![bob.generate_key_package().unwrap()])
        .unwrap();
    group.merge_pending_commit().unwrap();
    let bob_group = bob.join_group(bundle.welcome.unwrap(), None).unwrap();

    // Bob sends in epoch 1, but Alice moves to epoch 2 before receiving it.
    let late = bob_group.encrypt(b"late".to_vec(), None).unwrap();
    let bundle = group.commit().unwrap();
    group.merge_pending_commit().unwrap();

    // Even across a save/restore.
    let alice = MlsClient::restore(alice.export_state().unwrap()).unwrap();
    let group = alice.load_group(group.group_id()).unwrap();
    let (_, data) = expect_app(group.process_message(late).unwrap());
    assert_eq!(data, b"late");

    bob_group.process_message(bundle.commit).unwrap();
    assert_eq!(bob_group.epoch(), 2);
}

#[test]
fn external_ratchet_tree() {
    let options = ClientOptions {
        use_ratchet_tree_extension: false,
        ..ClientOptions::default()
    };
    let alice = MlsClient::create(b"alice".to_vec(), 3, Some(options)).unwrap();
    let bob = MlsClient::create(b"bob".to_vec(), 3, None).unwrap();

    let group = alice.create_group(None).unwrap();
    let bundle = group
        .add_members(vec![bob.generate_key_package().unwrap()])
        .unwrap();
    group.merge_pending_commit().unwrap();
    let tree = bundle.ratchet_tree.expect("tree must be returned");
    let welcome = bundle.welcome.unwrap();

    assert!(bob.join_group(welcome.clone(), None).is_err());
    let bob_group = bob.join_group(welcome, Some(tree)).unwrap();
    assert_eq!(bob_group.members().len(), 2);
}

#[test]
fn clear_pending_commit_after_lost_race() {
    let alice = client("alice");
    let bob = client("bob");
    let group = alice.create_group(None).unwrap();
    let bundle = group
        .add_members(vec![bob.generate_key_package().unwrap()])
        .unwrap();
    group.merge_pending_commit().unwrap();
    let bob_group = bob.join_group(bundle.welcome.unwrap(), None).unwrap();

    // Both commit at epoch 1; the server accepts Bob's.
    let _alice_commit = group.commit().unwrap();
    let bob_commit = bob_group.commit().unwrap();
    bob_group.merge_pending_commit().unwrap();

    group.clear_pending_commit().unwrap();
    assert!(!group.has_pending_commit());
    group.process_message(bob_commit.commit).unwrap();
    assert_eq!(group.epoch(), 2);
}

#[test]
fn errors_are_typed() {
    assert!(matches!(
        MlsClient::create(b"x".to_vec(), 0xBEEF, None),
        Err(MlsError::UnsupportedCipherSuite {
            cipher_suite: 0xBEEF
        })
    ));
    assert!(matches!(
        MlsClient::create(vec![], CS, None),
        Err(MlsError::InvalidInput { .. })
    ));
    assert!(matches!(
        MlsClient::restore(b"garbage".to_vec()),
        Err(MlsError::InvalidState { .. })
    ));

    let alice = client("alice");
    assert!(matches!(
        alice.load_group(b"nope".to_vec()),
        Err(MlsError::GroupNotFound)
    ));
    let group = alice.create_group(None).unwrap();
    assert!(matches!(
        group.process_message(vec![1, 2, 3]),
        Err(MlsError::InvalidInput { .. })
    ));
    assert!(matches!(
        group.add_members(vec![vec![0; 8]]),
        Err(MlsError::InvalidInput { .. })
    ));
    assert!(alice.delete_group(group.group_id()));
    assert!(alice.group_ids().is_empty());
}
