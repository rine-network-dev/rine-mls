//! State written by the build before the curve25519-dalek 5.1.0 upgrade
//! (RUSTSEC-2026-0620) still loads, decrypts and commits on the current build.
//!
//! `state_format.rs` writes its "previous release" files with the build under
//! test, so it cannot catch a dependency bump that changes what an old build
//! persisted. This test reads bytes an old build wrote.
//!
//! How `kat/dalek4-state.txt` was recorded: `git archive master -- rine-mls`
//! (master at the commit before the upgrade: ed25519-dalek 2.2.0, x25519-dalek
//! 2.0.1, curve25519-dalek 4.1.3) was extracted to a scratch directory, and an
//! example there ran, with the three agents' leaf seeds below and the group id
//! `[0x5A; 16]`: bob and carol each `generate_key_package`; alice
//! `create_group`, `add_member(bob's key package)`; bob `join_from_welcome`;
//! alice `encrypt_application_message(b"m1 from the dalek 4 build")`; alice and
//! bob `save`. Every file under the three stores, plus carol's unspent
//! KeyPackage and m1, went into the fixture as `path hex` lines. Re-recording
//! is only needed if the store format changes, which `state_format.rs` guards.

mod kat;

use std::fs;
use std::path::Path;

use rine_mls_core::{
    key_package_signature_key, AllowedIdentities, LeafIdentity, MlsStoreRoot, RineCipherSuite,
    RineMlsClient,
};

const GROUP: [u8; 16] = [0x5A; 16];
const AGENTS: [(&str, [u8; 32]); 3] = [
    ("alice", [0xA1; 32]),
    ("bob", [0xB2; 32]),
    ("carol", [0xC3; 32]),
];
/// Bob's second leaf seed, for the update commit this build makes.
const BOB_ROTATED: [u8; 32] = [0xB3; 32];

fn leaf(name: &str, seed: &[u8; 32]) -> LeafIdentity {
    LeafIdentity::new(name.as_bytes(), seed).expect("32-byte seed")
}

fn open(store: &Path, name: &str) -> RineMlsClient {
    let allowed = AllowedIdentities::new();
    for (agent, seed) in AGENTS {
        let key = leaf(agent, &seed).leaf_public_key();
        allowed.insert(agent.as_bytes(), &key, 0).expect("admit");
    }
    let rotated = leaf("bob", &BOB_ROTATED).leaf_public_key();
    allowed.insert(b"bob", &rotated, 1).expect("admit rotated");

    let (_, seed) = AGENTS
        .iter()
        .find(|(agent, _)| *agent == name)
        .expect("agent");
    RineMlsClient::open(
        MlsStoreRoot::new(store.join(name)),
        &leaf(name, seed),
        allowed,
        RineCipherSuite::XWing,
    )
}

#[test]
fn test_state_when_written_by_the_dalek_4_build_loads_decrypts_and_commits_on_this_build() {
    let records = kat::parse(include_str!("kat/dalek4-state.txt"));
    let state = &records[0];
    let dir = tempfile::tempdir().expect("temp dir");
    for (path, bytes) in state.fields().filter(|(path, _)| path.contains('/')) {
        let target = dir.path().join(path);
        fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
        fs::write(target, bytes).expect("write store file");
    }
    let (alice, bob, carol) = (
        open(dir.path(), "alice"),
        open(dir.path(), "bob"),
        open(dir.path(), "carol"),
    );

    let mut alice_group = alice.load_group(&GROUP).expect("alice's old state loads");
    let mut bob_group = bob.load_group(&GROUP).expect("bob's old state loads");
    let opened = bob_group
        .decrypt_application_message(state.bytes("m1"))
        .expect("bob decrypts the message the old build wrote");
    assert_eq!(opened.envelope, b"m1 from the dalek 4 build");

    // Carol's old KeyPackage: the leaf key reads back, and the Add verifies the
    // signature the old build made over it.
    let kp_carol = state.bytes("kp_carol");
    assert_eq!(
        key_package_signature_key(kp_carol).expect("leaf key"),
        leaf("carol", &AGENTS[2].1).leaf_public_key()
    );
    let add = alice_group
        .add_member(kp_carol)
        .expect("add from old key package");
    bob_group
        .apply_commit(&add.commit)
        .expect("bob applies the add");
    let mut carol_group = carol
        .join_from_welcome(&add.welcomes[0])
        .expect("carol joins with the private half the old build persisted");

    let sent = alice_group
        .encrypt_application_message(b"m2 from this build")
        .expect("encrypt");
    for group in [&mut bob_group, &mut carol_group] {
        let opened = group.decrypt_application_message(&sent).expect("decrypt");
        assert_eq!(opened.envelope, b"m2 from this build");
    }

    // A member of the old state rotates its leaf; everyone follows.
    let update = bob_group
        .commit_update(&BOB_ROTATED)
        .expect("update commit");
    bob_group
        .apply_pending_commit()
        .expect("bob applies its commit");
    alice_group
        .apply_commit(&update.commit)
        .expect("alice follows");
    carol_group
        .apply_commit(&update.commit)
        .expect("carol follows");
    assert_eq!(alice_group.epoch(), bob_group.epoch());
    assert_eq!(alice_group.epoch(), carol_group.epoch());
}
