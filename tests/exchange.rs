// Key exchange protocol process
// SM9 identity-based cryptographic algorithms
// Part 3: Key exchange protocol
// 6.2 Key exchange process

use sm9::*;

#[test]
fn test_key_exchange() {
    let mpk = MasterPublicKey::read_pem_file("master_exchange_public_key.pem").unwrap();
    let alice_id = b"Alice";
    let alice_key = UserPrivateKey::read_pem_file("alice_exchange_private_key.pem").unwrap();
    let bob_id = b"Bob";
    let bob_key = UserPrivateKey::read_pem_file("bob_exchange_private_key.pem").unwrap();

    // the initiator A
    let mut initiator = KeyExchanger::initiator(alice_id, &alice_key, &mpk).unwrap();
    // the responder B
    let mut responder = KeyExchanger::responder(bob_id, &bob_key, &mpk).unwrap();

    // A Step 3: compute R_A; A Step 4: send R_A to B
    let ra = initiator.generate_ephemeral_key(bob_id).unwrap();
    // B Step 3: compute R_B; B Step 4: send R_B to A
    let rb = responder.generate_ephemeral_key(alice_id).unwrap();

    // A and B compute the same shared secret
    let ska = initiator.generate_shared_secret(&rb).unwrap();
    let skb = responder.generate_shared_secret(&ra).unwrap();
    assert_eq!(ska.as_bytes(), skb.as_bytes());
    assert_eq!(ska.len(), 16);

    // B Step 6: (optional) compute S_B, and send it to A
    let sb = responder.confirmable_secret().unwrap();
    // A (optional) confirmation from B to A
    assert!(initiator.confirm(&sb).unwrap());

    // A Step 8: (optional) compute S_A, and send it to B
    let sa = initiator.confirmable_secret().unwrap();
    // B (optional) confirmation from A to B
    assert!(responder.confirm(&sa).unwrap());
}

#[test]
fn confirm_rejects_wrong_secret() {
    let mpk = MasterPublicKey::read_pem_file("master_exchange_public_key.pem").unwrap();
    let alice_key = UserPrivateKey::read_pem_file("alice_exchange_private_key.pem").unwrap();
    let bob_key = UserPrivateKey::read_pem_file("bob_exchange_private_key.pem").unwrap();

    let mut initiator = KeyExchanger::initiator(b"Alice", &alice_key, &mpk).unwrap();
    let mut responder = KeyExchanger::responder(b"Bob", &bob_key, &mpk).unwrap();
    let ra = initiator.generate_ephemeral_key(b"Bob").unwrap();
    let rb = responder.generate_ephemeral_key(b"Alice").unwrap();
    let _ = initiator.generate_shared_secret(&rb).unwrap();
    let _ = responder.generate_shared_secret(&ra).unwrap();

    // The initiator expects S_B from the responder, not the initiator's own S_A.
    let sa = initiator.confirmable_secret().unwrap();
    assert!(!initiator.confirm(&sa).unwrap());
    // And the responder expects S_A from the initiator, not its own S_B.
    let sb = responder.confirmable_secret().unwrap();
    assert!(!responder.confirm(&sb).unwrap());
}

#[test]
fn reject_out_of_order_calls() {
    let mpk = MasterPublicKey::read_pem_file("master_exchange_public_key.pem").unwrap();
    let alice_key = UserPrivateKey::read_pem_file("alice_exchange_private_key.pem").unwrap();
    let mut initiator = KeyExchanger::initiator(b"Alice", &alice_key, &mpk).unwrap();

    let ra = initiator.generate_ephemeral_key(b"Bob").unwrap();
    assert!(matches!(
        initiator.confirmable_secret(),
        Err(Error::InvalidState)
    ));
    let _ = initiator.generate_shared_secret(&ra).unwrap();

    let mut fresh = KeyExchanger::initiator(b"Alice", &alice_key, &mpk).unwrap();
    assert!(matches!(
        fresh.generate_shared_secret(&ra),
        Err(Error::InvalidState)
    ));
    assert!(matches!(
        fresh.generate_ephemeral_key(b""),
        Err(Error::InvalidUserId)
    ));
    assert!(matches!(
        EphemeralKey::try_from_slice(&[0u8; 64]),
        Err(Error::InvalidKey)
    ));
}
