use crate::chain::*;
use crate::crypto::*;
use crate::node::*;
use std::net::TcpStream;

fn new_key() -> Key {
    Key::new(random_secret())
}

fn secret(n: u8) -> Hash {
    let mut s = [0; 32];
    s[31] = n;
    s
}

/// Mine the chain's next block for `miner` and add it.
fn mine(chain: &mut Chain, miner: &Key) -> Block {
    let mut block = chain.candidate(miner.public, 0);
    while !block.mine(1000) {}
    assert!(chain.add_block(block.clone()));
    block
}

#[test]
fn sha256_test_vectors() {
    assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let two_blocks = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(hex(&sha256(two_blocks)), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

#[test]
fn public_keys_match_known_curve_points() {
    let g2 = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5\
              1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a";
    let g3 = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9\
              388f7b0f632de8140fe337e62a37f3566500a99934c2231b6cb9fd7584b8e672";
    assert_eq!(hex(&Key::new(secret(2)).public), g2);
    assert_eq!(hex(&Key::new(secret(3)).public), g3);
    // (n - 1) * G = -G = (Gx, p - Gy)
    let n_minus_1 = unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140").unwrap();
    let minus_g = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
                   b7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777";
    assert_eq!(hex(&Key::new(n_minus_1.try_into().unwrap()).public), minus_g);
}

#[test]
fn ecdsa_sign_and_verify() {
    let key = new_key();
    let msg = sha256(b"hello");
    let sig = key.sign(&msg);
    assert!(verify(&key.public, &msg, &sig));
    assert!(!verify(&key.public, &sha256(b"hello!"), &sig)); // different message
    assert!(!verify(&new_key().public, &msg, &sig)); // different key
}

#[test]
fn encoding_round_trips() {
    let (mut chain, alice, bob) = (Chain::new(), new_key(), new_key());
    mine(&mut chain, &alice);
    let tx = chain.pay(&alice, bob.public, 10).unwrap();
    let block = Block { prev: [7; 32], nonce: 42, txs: vec![tx.clone(), tx.clone()] };
    assert_eq!(Tx::decode(&mut &tx.encode()[..]), Some(tx));
    assert_eq!(Block::decode(&mut &block.encode()[..]), Some(block));
}

#[test]
fn mining_and_payment_with_change() {
    let (mut chain, alice, bob) = (Chain::new(), new_key(), new_key());
    mine(&mut chain, &alice);
    assert_eq!(chain.balance(&alice.public), REWARD);
    let tx = chain.pay(&alice, bob.public, 20).unwrap();
    assert_eq!(tx.outputs.len(), 2); // payment + change
    assert!(chain.add_tx(tx));
    assert_eq!(chain.balance(&bob.public), 0); // not confirmed yet
    mine(&mut chain, &alice);
    assert!(chain.mempool.is_empty());
    assert_eq!(chain.balance(&bob.public), 20);
    assert_eq!(chain.balance(&alice.public), 2 * REWARD - 20);
    assert!(chain.pay(&bob, alice.public, 21).is_none()); // not enough coins
}

#[test]
fn multiple_inputs_and_outputs() {
    let (mut chain, alice, bob, carol) = (Chain::new(), new_key(), new_key(), new_key());
    mine(&mut chain, &alice);
    mine(&mut chain, &alice);
    let mut tx = chain.pay(&alice, bob.public, 70).unwrap(); // needs both 50-coin outputs
    assert_eq!(tx.inputs.len(), 2);
    tx.outputs[1] = Output { value: 30, owner: carol.public }; // change -> carol instead
    let sig = alice.sign(&tx.sighash());
    tx.inputs.iter_mut().for_each(|i| i.sig = sig);
    assert!(chain.add_tx(tx));
    mine(&mut chain, &bob);
    assert_eq!(chain.balance(&alice.public), 0);
    assert_eq!(chain.balance(&bob.public), 70 + REWARD);
    assert_eq!(chain.balance(&carol.public), 30);
}

#[test]
fn invalid_transactions_are_rejected() {
    let (mut chain, alice, bob) = (Chain::new(), new_key(), new_key());
    mine(&mut chain, &alice);
    let tx = chain.pay(&alice, bob.public, 20).unwrap();

    let mut stolen = tx.clone(); // bob signs alice's coins
    let sig = bob.sign(&stolen.sighash());
    stolen.inputs[0].sig = sig;
    assert!(!chain.add_tx(stolen));

    let mut tampered = tx.clone(); // changed after alice signed
    tampered.outputs[0].value = 49;
    tampered.outputs[1].value = 1;
    assert!(!chain.add_tx(tampered));

    let mut inflated = tx.clone(); // validly signed, but outputs exceed inputs
    inflated.outputs[0].value += 1;
    let sig = alice.sign(&inflated.sighash());
    inflated.inputs[0].sig = sig;
    assert!(!chain.add_tx(inflated));

    let other = chain.pay(&alice, bob.public, 30).unwrap(); // spends the same coin
    assert!(chain.add_tx(tx.clone()));
    assert!(!chain.add_tx(tx)); // replay
    assert!(!chain.add_tx(other)); // double spend
    assert_eq!(chain.mempool.len(), 1);
}

#[test]
fn invalid_blocks_are_rejected() {
    let (mut chain, alice, bob) = (Chain::new(), new_key(), new_key());
    mine(&mut chain, &alice);

    let mut greedy = chain.candidate(alice.public, 0); // coinbase pays too much
    greedy.txs[0].outputs[0].value = REWARD + 1;
    while !greedy.mine(1000) {}
    assert!(!chain.add_block(greedy));

    let mut lazy = chain.candidate(alice.public, 0); // no proof-of-work
    while meets_target(&lazy.hash()) {
        lazy.nonce += 1;
    }
    assert!(!chain.add_block(lazy));

    let (a, b) = (chain.pay(&alice, bob.public, 20).unwrap(), chain.pay(&alice, bob.public, 30).unwrap());
    let mut double_spend = chain.candidate(alice.public, 0);
    double_spend.txs.extend([a, b]);
    while !double_spend.mine(1000) {}
    assert!(!chain.add_block(double_spend));
    assert_eq!(chain.height(), 1);
}

#[test]
fn longest_chain_wins() {
    let (mut chain, mut fork, alice, bob) = (Chain::new(), Chain::new(), new_key(), new_key());
    mine(&mut chain, &alice);
    let (b1, b2) = (mine(&mut fork, &bob), mine(&mut fork, &bob));
    assert!(chain.add_block(b1)); // same height: we keep the block we saw first
    assert_eq!(chain.balance(&alice.public), REWARD);
    assert!(chain.add_block(b2)); // the fork is now longer: switch to it
    assert_eq!((chain.height(), chain.tip), (2, fork.tip));
    assert_eq!(chain.balance(&alice.public), 0);
    assert_eq!(chain.balance(&bob.public), 2 * REWARD);
}

/// Step both nodes (without mining) until `done` holds.
fn run(a: &mut Node, b: &mut Node, done: impl Fn(&Node, &Node) -> bool) {
    for _ in 0..5000 {
        if done(a, b) {
            return;
        }
        a.step(0);
        b.step(0);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    panic!("nodes did not converge");
}

#[test]
fn nodes_sync_and_gossip() {
    let new_node = || Node::new(new_key(), "127.0.0.1:0", "127.0.0.1:0").unwrap();
    let (mut a, mut b) = (new_node(), new_node());
    while a.chain.height() < 3 {
        a.step(1000); // a mines 3 blocks alone
    }
    b.add_peer(TcpStream::connect(a.p2p.local_addr().unwrap()).unwrap());
    run(&mut a, &mut b, |a, b| b.chain.tip == a.chain.tip); // b downloads a's chain

    let status = a.send_coins(&format!("to={}&amount=10", hex(&b.key.public)));
    assert!(status.starts_with("Sent"), "{status}");
    run(&mut a, &mut b, |_, b| b.chain.mempool.len() == 1); // the transaction reaches b

    while b.chain.height() < 4 {
        b.step(1000); // b mines a block containing it
    }
    run(&mut a, &mut b, |a, b| a.chain.tip == b.chain.tip); // the block reaches a
    assert_eq!(a.chain.balance(&b.key.public), REWARD + 10);
    assert_eq!(a.chain.balance(&a.key.public), 3 * REWARD - 10);
}
