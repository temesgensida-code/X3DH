use anyhow::Result;
use client_core::SignalClient;

#[tokio::main]
async fn main() -> Result<()> {
    let server = "http://127.0.0.1:3000";

    // 1. Both users register and upload PreKeys
    let mut alice = SignalClient::new("alice", server)?;
    let mut bob = SignalClient::new("bob", server)?;
    alice.register(10).await?;
    bob.register(10).await?;
    println!("Alice and Bob registered PreKeys.");

    // 2. Bob is "offline" — Alice initiates X3DH and sends two messages
    alice.send_message("bob", "Hey Bob, sending this while you're offline!").await?;
    alice.send_message("bob", "Second message using the Double Ratchet.").await?;
    println!("Alice sent 2 encrypted messages.");

    // 3. Bob comes online and decrypts the mailbox
    for (sender, text) in bob.receive_messages().await? {
        println!("[Bob received from {sender}]: {text}");
    }

    // 4. Bob replies (triggers a DH ratchet step for Post-Compromise Security)
    bob.send_message("alice", "Got both! Replying back now.").await?;
    for (sender, text) in alice.receive_messages().await? {
        println!("[Alice received from {sender}]: {text}");
    }

    // 5. Verify Safety Numbers match on both devices
    println!("Alice's Safety Number: {}", alice.safety_number("bob").await?);
    println!("Bob's Safety Number:   {}", bob.safety_number("alice").await?);

    Ok(())
}