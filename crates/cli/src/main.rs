use anyhow::{bail, Result};
use client_core::SignalClient;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::time::interval;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("Usage: cargo run -p cli -- <your_name> <peer_name>");
        eprintln!("  Terminal 1: cargo run -p cli -- alice bob");
        eprintln!("  Terminal 2: cargo run -p cli -- bob alice");
        eprintln!("  Start the server first: cargo run -p server");
        eprintln!("  Each party only needs to run once to publish their PreKey bundle;");
        eprintln!("  after that either side can send while the other is offline.");
        bail!("expected exactly 2 arguments");
    }
    let me = &args[1];
    let peer = &args[2];
    if me == peer {
        bail!("your name and peer name must differ");
    }

    let server = "http://127.0.0.1:3000";
    let state_path = format!(".x3dh-state/{me}.json");
    let mut client = SignalClient::open(me, server, &state_path).await?;
    // Reuses the persisted identity/PreKeys if they exist, otherwise generates new ones.
    client.register(50).await?;
    println!(
        "[{me}] Registered (state: {state_path}). Type a message and press Enter to send to {peer}.\n\
         [{me}] {peer} does not need to be online — X3DH lets you encrypt against their published\n\
         [{me}] PreKey bundle, and the server queues the message until they start their terminal.\n\
         [{me}] Type /quit to go offline."
    );

    let mut stdin = BufReader::new(tokio::io::stdin()).lines();
    let mut tick = interval(Duration::from_millis(500));

    loop {
        tokio::select! {
            line = stdin.next_line() => {
                match line? {
                    Some(text) => {
                        let text = text.trim();
                        if text.is_empty() {
                            continue;
                        }
                        if text == "/quit" || text == "/exit" {
                            break;
                        }
                        match client.send_message(peer, text).await {
                            Ok(()) => println!("[{me} -> {peer}] {text}"),
                            Err(e) => println!("[{me}] Failed to send: {e}"),
                        }
                    }
                    None => break,
                }
            }
            _ = tick.tick() => {
                match client.receive_messages().await {
                    Ok(messages) => {
                        for (sender, text) in messages {
                            println!("\n[{me} received from {sender}]: {text}");
                        }
                    }
                    Err(e) => println!("[{me}] Failed to receive: {e}"),
                }
            }
        }
    }
    Ok(())
}
