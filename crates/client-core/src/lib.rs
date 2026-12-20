use anyhow::{anyhow, Result};
use libsignal_protocol::{
    message_decrypt_prekey, message_decrypt_signal, message_encrypt, process_prekey_bundle,
    CiphertextMessage, DeviceId, Fingerprint, GenericSignedPreKey, IdentityKey, IdentityKeyPair,
    IdentityKeyStore, InMemSignalProtocolStore, KeyPair, PreKeyBundle, PreKeyId, PreKeyRecord,
    PreKeySignalMessage, PreKeyStore, ProtocolAddress, PublicKey, SessionRecord, SessionStore,
    SignalMessage, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore, Timestamp,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use wire::{
    MessageEnvelope, OneTimePreKeyDto, PreKeyBundleDto, UploadPreKeysRequest, WireMessageType,
};

/// On-disk snapshot of a client's long-term keys, sessions, and trusted identities.
/// Persisting this is what lets a user go offline: their published PreKey bundle stays
/// on the server, and when they come back online they still hold the private keys
/// needed to decrypt messages that were sent while they were gone.
#[derive(Default, Serialize, Deserialize)]
struct PersistedState {
    identity_key_pair: Vec<u8>,
    registration_id: u32,
    signed_prekeys: Vec<(u32, Vec<u8>)>,
    prekeys: Vec<(u32, Vec<u8>)>,
    identities: Vec<(String, Vec<u8>)>,
    sessions: Vec<(String, Vec<u8>)>,
    peers: HashSet<String>,
}

pub struct SignalClient {
    pub user_id: String,
    pub device_id: u32,
    server_url: String,
    http: reqwest::Client,
    store: InMemSignalProtocolStore,
    peers: HashSet<String>,
    state_path: Option<PathBuf>,
}

impl SignalClient {
    pub fn new(user_id: impl Into<String>, server_url: impl Into<String>) -> Result<Self> {
        let mut csprng = OsRng;
        let identity_key_pair = IdentityKeyPair::generate(&mut csprng);
        let registration_id: u32 = rand::random::<u32>() & 0x3FFF;
        let store = InMemSignalProtocolStore::new(identity_key_pair, registration_id)?;

        Ok(Self {
            user_id: user_id.into(),
            device_id: 1,
            server_url: server_url.into(),
            http: reqwest::Client::new(),
            store,
            peers: HashSet::new(),
            state_path: None,
        })
    }

    /// Opens a client whose keys/sessions are persisted at `state_path`.
    /// If the file exists the previous identity is resumed; otherwise a fresh one is created.
    pub async fn open(
        user_id: impl Into<String>,
        server_url: impl Into<String>,
        state_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let state_path = state_path.as_ref().to_path_buf();
        let saved: Option<PersistedState> = match fs::read(&state_path) {
            Ok(bytes) => Some(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };

        let client = match saved {
            Some(state) => {
                let identity_pair = IdentityKeyPair::try_from(state.identity_key_pair.as_slice())?;
                let store =
                    InMemSignalProtocolStore::new(identity_pair, state.registration_id)?;
                let peers = state.peers.clone();
                let mut client = Self {
                    user_id: user_id.into(),
                    device_id: 1,
                    server_url: server_url.into(),
                    http: reqwest::Client::new(),
                    store,
                    peers,
                    state_path: Some(state_path),
                };
                client.restore_from(state).await?;
                client
            }
            None => {
                let mut client = Self::new(user_id, server_url)?;
                client.state_path = Some(state_path);
                client
            }
        };

        // Make sure the state file exists from the first run onward.
        client.save_state().await?;
        Ok(client)
    }

    async fn restore_from(&mut self, state: PersistedState) -> Result<()> {
        for (id, bytes) in state.signed_prekeys {
            let record = SignedPreKeyRecord::deserialize(&bytes)?;
            self.store
                .save_signed_pre_key(SignedPreKeyId::from(id), &record)
                .await?;
        }
        for (id, bytes) in state.prekeys {
            let record = PreKeyRecord::deserialize(&bytes)?;
            self.store.save_pre_key(PreKeyId::from(id), &record).await?;
        }
        for (name, bytes) in state.identities {
            let addr = ProtocolAddress::new(name.clone(), DeviceId::from(1_u32));
            let identity = IdentityKey::decode(&bytes)?;
            self.store.save_identity(&addr, &identity).await?;
            self.peers.insert(name);
        }
        for (name, bytes) in state.sessions {
            let addr = ProtocolAddress::new(name.clone(), DeviceId::from(1_u32));
            let record = SessionRecord::deserialize(&bytes)?;
            self.store.store_session(&addr, &record).await?;
            self.peers.insert(name);
        }
        self.peers.extend(state.peers);
        Ok(())
    }

    /// Writes the current keys, sessions, and known identities to disk.
    pub async fn save_state(&self) -> Result<()> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };

        let identity_pair = self.store.get_identity_key_pair().await?;
        let registration_id = self.store.get_local_registration_id().await?;

        let signed_ids: Vec<SignedPreKeyId> = self
            .store
            .all_signed_pre_key_ids()
            .copied()
            .collect();
        let mut signed_prekeys = Vec::with_capacity(signed_ids.len());
        for id in signed_ids {
            let record = self.store.get_signed_pre_key(id).await?;
            signed_prekeys.push((u32::from(id), record.serialize()?));
        }

        let prekey_ids: Vec<PreKeyId> = self.store.all_pre_key_ids().copied().collect();
        let mut prekeys = Vec::with_capacity(prekey_ids.len());
        for id in prekey_ids {
            let record = self.store.get_pre_key(id).await?;
            prekeys.push((u32::from(id), record.serialize()?));
        }

        let mut identities = Vec::new();
        let mut sessions = Vec::new();
        for peer in &self.peers {
            let addr = ProtocolAddress::new(peer.clone(), DeviceId::from(1_u32));
            if let Some(identity) = self.store.get_identity(&addr).await? {
                identities.push((peer.clone(), identity.serialize().to_vec()));
            }
            if let Some(session) = self.store.load_session(&addr).await? {
                sessions.push((peer.clone(), session.serialize()?));
            }
        }

        let state = PersistedState {
            identity_key_pair: identity_pair.serialize().to_vec(),
            registration_id,
            signed_prekeys,
            prekeys,
            identities,
            sessions,
            peers: self.peers.clone(),
        };

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(path, serde_json::to_vec_pretty(&state)?)?;
        Ok(())
    }

    /// Generates a Signed PreKey and one-time PreKeys (if not already present),
    /// then uploads their public halves. Existing keys are reused so the identity
    /// remains stable across restarts.
    pub async fn register(&mut self, one_time_key_count: u32) -> Result<()> {
        let mut csprng = OsRng;
        let identity_pair = self.store.get_identity_key_pair().await?;
        let registration_id = self.store.get_local_registration_id().await?;

        let signed_prekey_id: SignedPreKeyId = 1.into();
        let signed_record = match self.store.get_signed_pre_key(signed_prekey_id).await {
            Ok(record) => record,
            Err(_) => {
                let signed_key_pair = KeyPair::generate(&mut csprng);
                let signature = identity_pair
                    .private_key()
                    .calculate_signature(&signed_key_pair.public_key.serialize(), &mut csprng)?;

                let timestamp =
                    SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
                let record = SignedPreKeyRecord::new(
                    signed_prekey_id,
                    Timestamp::from_epoch_millis(timestamp),
                    &signed_key_pair,
                    &signature,
                );
                self.store
                    .save_signed_pre_key(signed_prekey_id, &record)
                    .await?;
                record
            }
        };

        let mut otpk_dtos = Vec::with_capacity(one_time_key_count as usize);
        for id in 1..=one_time_key_count {
            let prekey_id: PreKeyId = id.into();
            let record = match self.store.get_pre_key(prekey_id).await {
                Ok(record) => record,
                Err(_) => {
                    let key_pair = KeyPair::generate(&mut csprng);
                    let record = PreKeyRecord::new(prekey_id, &key_pair);
                    self.store.save_pre_key(prekey_id, &record).await?;
                    record
                }
            };

            otpk_dtos.push(OneTimePreKeyDto {
                id,
                public_key: record.public_key()?.serialize().to_vec(),
            });
        }

        let req = UploadPreKeysRequest {
            user_id: self.user_id.clone(),
            registration_id,
            device_id: self.device_id,
            identity_key: identity_pair.identity_key().serialize().to_vec(),
            signed_prekey_id: u32::from(signed_prekey_id),
            signed_prekey_public: signed_record.public_key()?.serialize().to_vec(),
            signed_prekey_signature: signed_record.signature()?,
            one_time_prekeys: otpk_dtos,
        };

        self.http
            .post(format!("{}/keys/upload", self.server_url))
            .json(&req)
            .send()
            .await?
            .error_for_status()?;

        self.save_state().await?;
        Ok(())
    }

    /// Encrypts and sends a message, establishing a session if needed.
    pub async fn send_message(&mut self, recipient_id: &str, plaintext: &str) -> Result<()> {
        let mut csprng = OsRng;
        let remote_addr = ProtocolAddress::new(recipient_id.to_string(), DeviceId::from(1_u32));
        self.peers.insert(recipient_id.to_string());

        if self.store.load_session(&remote_addr).await?.is_none() {
            let dto: PreKeyBundleDto = self
                .http
                .get(format!("{}/keys/{}", self.server_url, recipient_id))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;

            let identity_key = IdentityKey::decode(&dto.identity_key)?;
            let signed_prekey_pub = PublicKey::deserialize(&dto.signed_prekey_public)?;
            let one_time = match dto.one_time_prekey {
                Some(key) => Some((key.id.into(), PublicKey::deserialize(&key.public_key)?)),
                None => None,
            };

            let bundle = PreKeyBundle::new(
                dto.registration_id,
                DeviceId::from(dto.device_id),
                one_time,
                dto.signed_prekey_id.into(),
                signed_prekey_pub,
                dto.signed_prekey_signature,
                identity_key,
            )?;

            process_prekey_bundle(
                &remote_addr,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                &bundle,
                SystemTime::now(),
                &mut csprng,
            )
            .await?;
        }

        let ciphertext = message_encrypt(
            plaintext.as_bytes(),
            &remote_addr,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            SystemTime::now(),
        )
        .await?;

        let (message_type, bytes) = match ciphertext {
            CiphertextMessage::PreKeySignalMessage(message) => {
                (WireMessageType::PreKey, message.serialized().to_vec())
            }
            CiphertextMessage::SignalMessage(message) => {
                (WireMessageType::Signal, message.serialized().to_vec())
            }
            _ => return Err(anyhow!("Unexpected ciphertext variant")),
        };

        let envelope = MessageEnvelope {
            sender_id: self.user_id.clone(),
            sender_device_id: self.device_id,
            recipient_id: recipient_id.to_string(),
            message_type,
            ciphertext: bytes,
        };

        self.http
            .post(format!("{}/messages/send", self.server_url))
            .json(&envelope)
            .send()
            .await?
            .error_for_status()?;

        self.save_state().await?;
        Ok(())
    }

    /// Pulls queued envelopes from the server and decrypts them.
    pub async fn receive_messages(&mut self) -> Result<Vec<(String, String)>> {
        let mut csprng = OsRng;
        let envelopes: Vec<MessageEnvelope> = self
            .http
            .get(format!("{}/messages/{}", self.server_url, self.user_id))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let mut decrypted = Vec::new();
        for envelope in envelopes {
            self.peers.insert(envelope.sender_id.clone());
            let remote_addr = ProtocolAddress::new(
                envelope.sender_id.clone(),
                DeviceId::from(envelope.sender_device_id),
            );

            let plaintext_bytes = match envelope.message_type {
                WireMessageType::PreKey => {
                    let message = PreKeySignalMessage::try_from(envelope.ciphertext.as_slice())?;
                    message_decrypt_prekey(
                        &message,
                        &remote_addr,
                        &mut self.store.session_store,
                        &mut self.store.identity_store,
                        &mut self.store.pre_key_store,
                        &self.store.signed_pre_key_store,
                        &mut self.store.kyber_pre_key_store,
                        &mut csprng,
                    )
                    .await?
                }
                WireMessageType::Signal => {
                    let message = SignalMessage::try_from(envelope.ciphertext.as_slice())?;
                    message_decrypt_signal(
                        &message,
                        &remote_addr,
                        &mut self.store.session_store,
                        &mut self.store.identity_store,
                        &mut csprng,
                    )
                    .await?
                }
            };

            let text = String::from_utf8(plaintext_bytes)?;
            decrypted.push((envelope.sender_id, text));
        }

        self.save_state().await?;
        Ok(decrypted)
    }

    /// Computes the verifiable Safety Number between this user and a peer.
    pub async fn safety_number(&self, peer_id: &str) -> Result<String> {
        let local_id = *self.store.get_identity_key_pair().await?.identity_key();
        let remote_addr = ProtocolAddress::new(peer_id.to_string(), DeviceId::from(1_u32));
        let remote_id = self
            .store
            .get_identity(&remote_addr)
            .await?
            .ok_or_else(|| anyhow!("No identity key on file for {peer_id}"))?;

        let fingerprint = Fingerprint::new(
            1,
            5200,
            self.user_id.as_bytes(),
            &local_id,
            peer_id.as_bytes(),
            &remote_id,
        )?;
        Ok(fingerprint.display_string()?)
    }
}