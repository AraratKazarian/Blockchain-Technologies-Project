//! A node: gossip with peers over TCP, mining, and a small web UI for sending coins.
//! Everything runs in one single-threaded loop (`step`) using non-blocking sockets.
//!
//! Gossip messages are text lines `<kind> <hex payload>`:
//!   `tx <tx>`       a transaction; if new and valid, add it to the mempool and relay it to all peers
//!   `block <block>` a block; if new and valid, add it and relay it; if its parent is unknown, ask for it
//!   `get <hash>`    request a block by hash (used to download missing parents)

use crate::chain::{Block, Chain, Tx};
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

pub struct Node {
    pub chain: Chain,
    pub key: Key,
    pub p2p: TcpListener,
    ui: TcpListener,
    peers: Vec<(TcpStream, Vec<u8>)>, // connection and its not yet parsed input
    orphans: HashMap<Hash, Block>,    // blocks waiting for their parent, keyed by parent hash
    nonce: u64,
    status: String, // result of the last "send" shown in the UI
}

impl Node {
    pub fn new(key: Key, p2p_addr: &str, ui_addr: &str) -> std::io::Result<Node> {
        let (p2p, ui) = (TcpListener::bind(p2p_addr)?, TcpListener::bind(ui_addr)?);
        p2p.set_nonblocking(true)?;
        ui.set_nonblocking(true)?;
        let (peers, orphans, status) = (vec![], HashMap::new(), String::new());
        Ok(Node { chain: Chain::new(), key, p2p, ui, peers, orphans, nonce: 0, status })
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
        if let Ok((stream, _)) = self.ui.accept() {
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

    /// Minimal HTTP: `GET /send?to=<address>&amount=<n>` sends coins, anything else shows the page.
    fn serve_ui(&mut self, mut stream: TcpStream) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
        let mut buf = [0; 8192];
        let n = stream.read(&mut buf).unwrap_or(0);
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        let path = request.split_whitespace().nth(1).unwrap_or("/");
        let response = if let Some(query) = path.strip_prefix("/send?") {
            self.status = self.send_coins(query);
            "HTTP/1.1 303 See Other\r\nLocation: /\r\nContent-Length: 0\r\n\r\n".to_string()
        } else {
            let me = &self.key.public;
            let page = format!(
                "<!doctype html><title>Toycoin</title><body style='font-family:sans-serif;max-width:50em;margin:2em auto'>\
                 <h2>Toycoin node</h2><p><b>Your address</b><br><code style='word-break:break-all'>{}</code></p>\
                 <p><b>Balance:</b> {} &nbsp; <b>Height:</b> {} &nbsp; <b>Mempool:</b> {} &nbsp; <b>Peers:</b> {}</p>\
                 <form action=/send><input name=to placeholder='Recipient address' size=60> \
                 <input name=amount placeholder=Amount size=8> <button>Send</button></form><p>{}</p>",
                hex(me), self.chain.balance(me), self.chain.height(), self.chain.mempool.len(), self.peers.len(), self.status
            );
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{page}", page.len())
        };
        let _ = stream.write_all(response.as_bytes());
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
