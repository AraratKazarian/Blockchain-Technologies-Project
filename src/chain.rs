//! Transactions, blocks, proof-of-work and chain validation, plus the wallet's payment builder.

use crate::crypto::{sha256, verify, Hash, Key};
use std::collections::HashMap;

/// Coins created by every block (no fees, no halving).
pub const REWARD: u64 = 50;
/// Required number of leading zero bits in a block hash (fixed, no difficulty adjustment).
#[cfg(not(test))]
const DIFFICULTY: u32 = 22;
#[cfg(test)]
const DIFFICULTY: u32 = 8;

/// Spends output `vout` of transaction `txid`. No scripts: just a signature by the output's owner.
#[derive(Clone, PartialEq, Debug)]
pub struct Input {
    pub txid: Hash,
    pub vout: u32,
    pub sig: [u8; 64],
}

/// `value` coins locked to a public key.
#[derive(Clone, PartialEq, Debug)]
pub struct Output {
    pub value: u64,
    pub owner: [u8; 64],
}

#[derive(Clone, PartialEq, Debug)]
pub struct Tx {
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Block {
    pub prev: Hash,
    pub nonce: u64,
    pub txs: Vec<Tx>, // txs[0] is the coinbase that pays the miner
}

/// Unspent outputs by (txid, output index).
pub type Utxos = HashMap<(Hash, u32), Output>;

fn take<const L: usize>(r: &mut &[u8]) -> Option<[u8; L]> {
    let (bytes, rest) = r.split_first_chunk::<L>()?;
    *r = rest;
    Some(*bytes)
}

fn count(r: &mut &[u8]) -> Option<u32> {
    take(r).map(u32::from_le_bytes)
}

impl Tx {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = (self.inputs.len() as u32).to_le_bytes().to_vec();
        for i in &self.inputs {
            v.extend(i.txid);
            v.extend(i.vout.to_le_bytes());
            v.extend(i.sig);
        }
        v.extend((self.outputs.len() as u32).to_le_bytes());
        for o in &self.outputs {
            v.extend(o.value.to_le_bytes());
            v.extend(o.owner);
        }
        v
    }

    pub fn decode(r: &mut &[u8]) -> Option<Tx> {
        let inputs = (0..count(r)?)
            .map(|_| Some(Input { txid: take(r)?, vout: u32::from_le_bytes(take(r)?), sig: take(r)? }))
            .collect::<Option<_>>()?;
        let outputs = (0..count(r)?)
            .map(|_| Some(Output { value: u64::from_le_bytes(take(r)?), owner: take(r)? }))
            .collect::<Option<_>>()?;
        Some(Tx { inputs, outputs })
    }

    pub fn id(&self) -> Hash {
        sha256(&self.encode())
    }

    /// The message every input signs: the transaction with all signatures blanked.
    pub fn sighash(&self) -> Hash {
        let mut tx = self.clone();
        tx.inputs.iter_mut().for_each(|i| i.sig = [0; 64]);
        tx.id()
    }
}

impl Block {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = [&self.prev[..], &self.nonce.to_le_bytes(), &(self.txs.len() as u32).to_le_bytes()].concat();
        self.txs.iter().for_each(|tx| v.extend(tx.encode()));
        v
    }

    pub fn decode(r: &mut &[u8]) -> Option<Block> {
        let (prev, nonce) = (take(r)?, u64::from_le_bytes(take(r)?));
        let txs = (0..count(r)?).map(|_| Tx::decode(r)).collect::<Option<_>>()?;
        Some(Block { prev, nonce, txs })
    }

    /// Header = previous block hash || hash of all txids || nonce. The block hash is its SHA-256.
    fn header(&self) -> Vec<u8> {
        let txids: Vec<u8> = self.txs.iter().flat_map(|tx| tx.id()).collect();
        [&self.prev[..], &sha256(&txids), &self.nonce.to_le_bytes()].concat()
    }

    pub fn hash(&self) -> Hash {
        sha256(&self.header())
    }

    /// Proof-of-work: try the next `tries` nonces on the calling thread. True if one was found.
    pub fn mine(&mut self, tries: u32) -> bool {
        let mut header = self.header();
        for _ in 0..tries {
            self.nonce = self.nonce.wrapping_add(1);
            header[64..].copy_from_slice(&self.nonce.to_le_bytes());
            if meets_target(&sha256(&header)) {
                return true;
            }
        }
        false
    }
}

pub fn meets_target(hash: &Hash) -> bool {
    u128::from_be_bytes(hash[..16].try_into().unwrap()).leading_zeros() >= DIFFICULTY
}

/// The coinbase input carries the block height, so every coinbase has a unique txid.
fn coinbase_input(height: u32) -> Input {
    Input { txid: [0; 32], vout: height, sig: [0; 64] }
}

fn total(outputs: &[Output]) -> u128 {
    outputs.iter().map(|o| o.value as u128).sum()
}

fn add_outputs(utxos: &mut Utxos, tx: &Tx) {
    let id = tx.id();
    for (n, o) in tx.outputs.iter().enumerate() {
        utxos.insert((id, n as u32), o.clone());
    }
}

/// Validate a transaction against `utxos` and apply it (all or nothing). Every input must spend
/// an unspent output and be signed by its owner; inputs must add up exactly to outputs.
fn apply(utxos: &mut Utxos, tx: &Tx) -> bool {
    let (mut new, msg, mut sum) = (utxos.clone(), tx.sighash(), 0u128);
    for i in &tx.inputs {
        let Some(spent) = new.remove(&(i.txid, i.vout)) else { return false };
        if !verify(&spent.owner, &msg, &i.sig) {
            return false;
        }
        sum += spent.value as u128;
    }
    if tx.inputs.is_empty() || sum != total(&tx.outputs) {
        return false;
    }
    add_outputs(&mut new, tx);
    *utxos = new;
    true
}

pub struct Chain {
    /// Every valid block we know: hash -> (block, height, UTXO set after the block).
    pub blocks: HashMap<Hash, (Block, u32, Utxos)>,
    /// Hash of the last block of the longest chain.
    pub tip: Hash,
    /// Valid unconfirmed transactions, and the tip's UTXO set with them applied.
    pub mempool: Vec<Tx>,
    pending: Utxos,
}

impl Chain {
    pub fn new() -> Chain {
        let genesis = Block { prev: [0; 32], nonce: 0, txs: vec![] };
        let tip = genesis.hash();
        let blocks = HashMap::from([(tip, (genesis, 0, Utxos::new()))]);
        Chain { blocks, tip, mempool: vec![], pending: Utxos::new() }
    }

    pub fn height(&self) -> u32 {
        self.blocks[&self.tip].1
    }

    /// Add a block if it is new and valid on top of a known parent. The tip always moves to the
    /// highest block, so a longer fork replaces the current chain (each block keeps its own UTXO set).
    pub fn add_block(&mut self, b: Block) -> bool {
        let hash = b.hash();
        let Some((_, parent_height, parent_utxos)) = self.blocks.get(&b.prev) else { return false };
        let (height, mut utxos) = (parent_height + 1, parent_utxos.clone());
        let Some((coinbase, txs)) = b.txs.split_first() else { return false };
        if self.blocks.contains_key(&hash)
            || !meets_target(&hash)
            || coinbase.inputs != [coinbase_input(height)]
            || total(&coinbase.outputs) != REWARD as u128
            || !txs.iter().all(|tx| apply(&mut utxos, tx))
        {
            return false;
        }
        add_outputs(&mut utxos, coinbase);
        self.blocks.insert(hash, (b, height, utxos));
        if height > self.height() {
            self.tip = hash;
            self.pending = self.blocks[&hash].2.clone();
            for tx in std::mem::take(&mut self.mempool) {
                self.add_tx(tx); // drops transactions that are now confirmed or conflicting
            }
        }
        true
    }

    /// Add a transaction to the mempool if it is valid on top of the tip and the mempool.
    pub fn add_tx(&mut self, tx: Tx) -> bool {
        let ok = apply(&mut self.pending, &tx);
        if ok {
            self.mempool.push(tx);
        }
        ok
    }

    /// Next block to mine: a coinbase paying `miner`, followed by every mempool transaction.
    pub fn candidate(&self, miner: [u8; 64], nonce: u64) -> Block {
        let coinbase = Tx { inputs: vec![coinbase_input(self.height() + 1)], outputs: vec![Output { value: REWARD, owner: miner }] };
        Block { prev: self.tip, nonce, txs: [vec![coinbase], self.mempool.clone()].concat() }
    }

    /// Wallet: confirmed balance of a public key.
    pub fn balance(&self, owner: &[u8; 64]) -> u64 {
        self.blocks[&self.tip].2.values().filter(|o| o.owner == *owner).map(|o| o.value).sum()
    }

    /// Wallet: build a signed payment of `amount` to `to`, sending any change back to `key`.
    pub fn pay(&self, key: &Key, to: [u8; 64], amount: u64) -> Option<Tx> {
        let mut tx = Tx { inputs: vec![], outputs: vec![Output { value: amount, owner: to }] };
        let mut have = 0;
        for (&(txid, vout), o) in &self.pending {
            if o.owner == key.public && have < amount {
                have += o.value;
                tx.inputs.push(Input { txid, vout, sig: [0; 64] });
            }
        }
        if have < amount {
            return None;
        }
        if have > amount {
            tx.outputs.push(Output { value: have - amount, owner: key.public });
        }
        let sig = key.sign(&tx.sighash());
        tx.inputs.iter_mut().for_each(|i| i.sig = sig);
        Some(tx)
    }
}
