mod chain;
mod crypto;
mod node;
#[cfg(test)]
mod tests;

use std::{env, fs, net::TcpStream};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        return eprintln!("usage: toycoin <p2p-port> <ui-port> [peer-host:port ...]");
    }
    // The wallet is one private key, kept in a file so it survives restarts.
    let wallet = format!("wallet-{}.key", args[1]);
    let secret = fs::read_to_string(&wallet).ok().and_then(|s| node::unhex(s.trim())).and_then(|v| v.try_into().ok());
    let secret = secret.unwrap_or_else(|| {
        let s = crypto::random_secret();
        fs::write(&wallet, node::hex(&s)).expect("cannot write wallet file");
        s
    });
    let (p2p, ui) = (format!("0.0.0.0:{}", args[1]), format!("127.0.0.1:{}", args[2]));
    let mut node = node::Node::new(crypto::Key::new(secret), &p2p, &ui).expect("cannot open ports");
    for peer in &args[3..] {
        match TcpStream::connect(peer) {
            Ok(stream) => node.add_peer(stream),
            Err(e) => eprintln!("cannot connect to {peer}: {e}"),
        }
    }
    println!("wallet {wallet}, UI at http://{ui}/");
    loop {
        node.step(20_000);
    }
}
