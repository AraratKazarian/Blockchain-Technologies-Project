# Toycoin: a toy Bitcoin in Rust

Transactions with multiple inputs and outputs (no scripts), proof-of-work mining on one CPU core,
blocks, a gossip protocol, ECDSA wallets and a web UI. **Zero dependencies**: SHA-256, secp256k1
and ECDSA are written from scratch in `src/crypto.rs`.

| File | What it contains |
|---|---|
| `src/crypto.rs` | SHA-256, 256-bit modular arithmetic, secp256k1 point math, ECDSA sign/verify |
| `src/chain.rs` | Transactions, blocks, proof-of-work, validation, UTXO set, mempool, longest chain, wallet payments |
| `src/node.rs` | Gossip protocol over TCP, single-threaded event loop with mining, HTTP endpoints for the UI |
| `src/ui.html` | Web dashboard: network map, gossip feed, chain explorer, wallet |
| `src/main.rs` | Command line, wallet key file |
| `src/tests.rs` | Tests |

## Run

```
cargo test
cargo build --release
```

Start a few nodes in separate terminals (`<p2p-port> <ui-port> [peers...]`):

```
target/release/toycoin 8001 9001
target/release/toycoin 8002 9002 127.0.0.1:8001
target/release/toycoin 8003 9003 127.0.0.1:8002
```

Open http://127.0.0.1:9001/ (any node's UI port works). Each node keeps its private key in
`wallet-<p2p-port>.key`.

## Dashboard

The page finds every node on this machine by polling `http://127.0.0.1:9001-9008/api`
(use `?ports=9001-9012` for another range). It shows:

- **Topology:** each node, who it is connected to, its height, balance and hash rate. When a node
  mines a block or sends a transaction, you see it travel along the links as the nodes relay it.
- **Gossip:** a log of mined blocks, transactions and nodes joining or going offline.
- **Chain:** the last 12 blocks. Leading zeros of each hash, the proof of work, are shown in amber.
  Click a block to see its transactions with their inputs, outputs and change.
- **Wallet:** pick a node in the sidebar to send coins from its wallet to another node.

Each node serves three HTTP routes: `/` (the page), `/api` (its state as JSON) and
`/send?to=<address>&amount=<n>`. The dashboard is an addition to the assignment. The version with
the minimal one-page UI is tagged `minimal-ui` in git.

## How it works

- **Wallet:** a secp256k1 key pair. The address is the 64-byte public key (x‖y) in hex.
- **Transaction:** inputs `(txid, output index, signature)` and outputs `(value, owner public key)`.
  Every input signs the transaction's hash with the signatures blanked. A transaction is valid
  when every input spends an unspent output, is signed by that output's owner, and the inputs add
  up exactly to the outputs. There are no scripts and no fees.
- **Block:** `prev hash, nonce, transactions`. The header is `prev ‖ SHA-256(all txids) ‖ nonce`,
  and the block hash is SHA-256 of the header. It must start with `DIFFICULTY` (24) zero bits.
  The first transaction is the coinbase: it pays the miner 50 coins, and its only input holds the
  block height so its txid is unique.
- **Chain:** every block stores the UTXO set after it, and the tip is the highest valid block. A
  longer fork therefore takes over automatically.
- **Mining:** `Block::mine` tries nonces in a plain loop. The whole node runs in one thread: each
  loop iteration handles the network and the UI, then tries 20,000 nonces.
- **Gossip:** peers exchange text lines `tx <hex>`, `block <hex>` and `get <hash>`. A new valid
  transaction or block is relayed to all peers. If a block's parent is unknown, the node asks the
  sender for it with `get`. A node that joins late downloads the chain this way.

## Deliberately left out

Scripts, SegWit, fees, halving, difficulty adjustment, Merkle trees, block size limits, coinbase
maturity, disk storage (a restarted node re-downloads the chain from its peers), peer discovery,
multithreading and GPU mining.
