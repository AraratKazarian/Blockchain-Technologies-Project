//! A node: gossip with peers over TCP, mining, and a web dashboard (src/ui.html) for sending coins.
//! Everything runs in one single-threaded loop (`step`) using non-blocking sockets.
//!
//! Gossip messages are text lines `<kind> <hex payload>`:
//!   `tx <tx>`       a transaction; if new and valid, add it to the mempool and relay it to all peers
//!   `block <block>` a block; if new and valid, add it and relay it; if its parent is unknown, ask for it
//!   `get <hash>`    request a block by hash (used to download missing parents)

use crate::chain::{Block, Chain, Tx, Utxos};
use crate::crypto::{Hash, Key};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// A transaction as JSON: id, sender (owner of the first spent output, looked up in `utxos`),
/// number of inputs, and outputs.
fn tx_json(tx: &Tx, utxos: &Utxos) -> String {
    let from = tx.inputs.first().and_then(|i| utxos.get(&(i.txid, i.vout))).map_or(String::new(), |o| hex(&o.owner));
    let outputs: Vec<String> = tx.outputs.iter().map(|o| format!("[\"{}\",{}]", hex(&o.owner), o.value)).collect();
    let (id, inputs) = (hex(&tx.id()), tx.inputs.len());
    format!("{{\"id\":\"{id}\",\"from\":\"{from}\",\"inputs\":{inputs},\"outputs\":[{}]}}", outputs.join(","))
}

pub struct Node {
    pub chain: Chain,
    pub key: Key,
    pub p2p: TcpListener,
    ui: TcpListener,
    peers: Vec<(TcpStream, Vec<u8>)>, // connection and its not yet parsed input
    orphans: HashMap<Hash, Block>,    // blocks waiting for their parent, keyed by parent hash
    nonce: u64, // also counts the hashes tried so far
}

impl Node {
    pub fn new(key: Key, p2p_addr: &str, ui_addr: &str) -> std::io::Result<Node> {
        let (p2p, ui) = (TcpListener::bind(p2p_addr)?, TcpListener::bind(ui_addr)?);
        p2p.set_nonblocking(true)?;
        ui.set_nonblocking(true)?;
        Ok(Node { chain: Chain::new(), key, p2p, ui, peers: vec![], orphans: HashMap::new(), nonce: 0 })
    }

    /// Start talking to a peer by sending it our best block; it will `get` any parents it lacks.
    pub fn add_peer(&mut self, stream: TcpStream) {
        let _ = stream.set_nonblocking(true);
        self.peers.push((stream, vec![]));
        let tip = self.chain.blocks[&self.chain.tip].0.encode();
        self.send(self.peers.len() - 1, "block", &tip);
    }

    fn send(&mut self, peer: usize, kind: &str, payload: &[u8]) {
        let _ = self.peers[peer].0.write_all(format!("{kind} {}\n", hex(payload)).as_bytes());
    }

    fn broadcast(&mut self, kind: &str, payload: &[u8]) {
        (0..self.peers.len()).for_each(|i| self.send(i, kind, payload));
    }

    /// One round of the event loop: accept peers, handle their messages, serve the UI,
    /// then try `mining_tries` nonces. Single core, no threads.
    pub fn step(&mut self, mining_tries: u32) {
        let old_tip = self.chain.tip;
        while let Ok((stream, _)) = self.p2p.accept() {
            self.add_peer(stream);
        }
        let mut messages = vec![];
        for (i, (stream, buf)) in self.peers.iter_mut().enumerate() {
            let mut chunk = [0; 65536];
            while let Ok(n @ 1..) = stream.read(&mut chunk) {
                buf.extend(&chunk[..n]);
            }
            while let Some(end) = buf.iter().position(|&c| c == b'\n') {
                messages.push((i, String::from_utf8_lossy(&buf.drain(..=end).collect::<Vec<_>>()).trim().to_string()));
            }
        }
        for (i, line) in messages {
            self.handle(i, &line);
        }
        while let Ok((stream, _)) = self.ui.accept() {
            self.serve_ui(stream);
        }
        let mut block = self.chain.candidate(self.key.public, self.nonce);
        if block.mine(mining_tries) && self.chain.add_block(block.clone()) {
            self.broadcast("block", &block.encode());
        }
        self.nonce = block.nonce;
        if self.chain.tip != old_tip {
            println!("height {} tip {}", self.chain.height(), hex(&self.chain.tip));
        }
    }

    fn handle(&mut self, from: usize, line: &str) {
        let (kind, payload) = line.split_once(' ').unwrap_or((line, ""));
        let Some(data) = unhex(payload) else { return };
        match kind {
            "tx" => {
                if let Some(tx) = Tx::decode(&mut &data[..]) {
                    if self.chain.add_tx(tx.clone()) {
                        self.broadcast("tx", &tx.encode());
                    }
                }
            }
            "block" => {
                if let Some(block) = Block::decode(&mut &data[..]) {
                    self.on_block(block, from);
                }
            }
            "get" => {
                if let Some((block, ..)) = self.chain.blocks.get(&data[..]) {
                    let block = block.encode();
                    self.send(from, "block", &block);
                }
            }
            _ => {}
        }
    }

    fn on_block(&mut self, block: Block, from: usize) {
        let mut next = Some(block);
        while let Some(block) = next.take() {
            let hash = block.hash();
            if self.chain.blocks.contains_key(&hash) {
                continue;
            }
            if !self.chain.blocks.contains_key(&block.prev) {
                self.send(from, "get", &block.prev);
                self.orphans.insert(block.prev, block);
            } else if self.chain.add_block(block.clone()) {
                self.broadcast("block", &block.encode());
                next = self.orphans.remove(&hash); // a waiting child can be added now
            }
        }
    }

    /// Minimal HTTP: `/` is the dashboard page, `/api` this node's state as JSON,
    /// `/send?to=<address>&amount=<n>` sends coins. Any page may read it, so one
    /// dashboard can watch every node on this machine.
    fn serve_ui(&mut self, mut stream: TcpStream) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
        let mut buf = [0; 8192];
        let n = stream.read(&mut buf).unwrap_or(0);
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        let path = request.split_whitespace().nth(1).unwrap_or("/");
        let (kind, body) = match path.split_once('?').unwrap_or((path, "")) {
            ("/api", _) => ("application/json", self.state_json()),
            ("/send", query) => ("application/json", format!("{{\"msg\":\"{}\"}}", self.send_coins(query))),
            _ => ("text/html; charset=utf-8", include_str!("ui.html").to_string()),
        };
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nAccess-Control-Allow-Origin: *\r\n");
        let _ = stream.write_all(format!("{head}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
    }

    /// Everything the dashboard shows: wallet, peers (local and remote port of each connection),
    /// mempool, the last 12 blocks, and the number of hashes tried so far.
    fn state_json(&self) -> String {
        let port = |a: std::io::Result<std::net::SocketAddr>| a.map_or(0, |a| a.port());
        let peers: Vec<String> =
            self.peers.iter().map(|(s, _)| format!("[{},{}]", port(s.local_addr()), port(s.peer_addr()))).collect();
        let tip_utxos = &self.chain.blocks[&self.chain.tip].2;
        let mempool: Vec<String> = self.chain.mempool.iter().map(|tx| tx_json(tx, tip_utxos)).collect();
        let (mut blocks, mut hash, empty) = (vec![], self.chain.tip, Utxos::new());
        while let Some((block, height, _)) = self.chain.blocks.get(&hash).filter(|_| blocks.len() < 12) {
            let parent_utxos = self.chain.blocks.get(&block.prev).map_or(&empty, |p| &p.2);
            let txs: Vec<String> = block.txs.iter().map(|tx| tx_json(tx, parent_utxos)).collect();
            blocks.push(format!("{{\"hash\":\"{}\",\"height\":{height},\"nonce\":{},\"txs\":[{}]}}", hex(&hash), block.nonce, txs.join(",")));
            hash = block.prev;
        }
        format!(
            "{{\"p2p\":{},\"address\":\"{}\",\"balance\":{},\"height\":{},\"hashes\":{},\"peers\":[{}],\"mempool\":[{}],\"blocks\":[{}]}}",
            port(self.p2p.local_addr()), hex(&self.key.public), self.chain.balance(&self.key.public), self.chain.height(),
            self.nonce, peers.join(","), mempool.join(","), blocks.join(",")
        )
    }

    /// Build and sign a payment with our wallet key, put it in our mempool and gossip it.
    pub fn send_coins(&mut self, query: &str) -> String {
        let field = |name: &str| query.split('&').find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='));
        let to = field("to").and_then(unhex).and_then(|v| v.try_into().ok());
        let (Some(to), Some(amount)) = (to, field("amount").and_then(|a| a.parse().ok())) else {
            return "Invalid address or amount".into();
        };
        match self.chain.pay(&self.key, to, amount) {
            Some(tx) if self.chain.add_tx(tx.clone()) => {
                self.broadcast("tx", &tx.encode());
                format!("Sent {amount} coins in transaction {}", hex(&tx.id()))
            }
            _ => "Insufficient funds".into(),
        }
    }
}
