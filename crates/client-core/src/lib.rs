use anyhow::{anyhow, Result};
use libsignal_protocol::{
    message_decrypt_prekey, message_decrypt_signal, message_encrypt, process_prekey_bundle,
    CiphertextMessage, DeviceId, Fingerprint, GenericSignedPreKey, IdentityKey, IdentityKeyStore,
    InMemSignalProtocolStore, KeyPair, PreKeyBundle, PreKeyId, PreKeyRecord, PreKeySignalMessage,
    PreKeyStore, ProtocolAddress, PublicKey, SessionStore, SignalMessage, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore, Timestamp,
};
use rand::rngs::OsRng;
use std::time::{SystemTime, UNIX_EPOCH};
use wire::{
    MessageEnvelope, OneTimePreKeyDto, PreKeyBundleDto, UploadPreKeysRequest, WireMessageType,
};

pub struct SignalClient {
    pub user_id: String,
    pub device_id: u32,
    server_url: String,
    http: reqwest::Client,
    store: InMemSignalProtocolStore,
}

impl SignalClient {
    pub fn new(user_id: impl Into<String>, server_url: impl Into<String>) -> Result<Self> {
        let mut csprng = OsRng;
        let identity_key_pair = libsignal_protocol::IdentityKeyPair::generate(&mut csprng);
        let registration_id: u32 = rand::random::<u32>() & 0x3FFF;
        let store = InMemSignalProtocolStore::new(identity_key_pair, registration_id)?;

        Ok(Self {
            user_id: user_id.into(),
            device_id: 1,
            server_url: server_url.into(),
            http: reqwest::Client::new(),
            store,
        })
    }

    /// Generates a Signed PreKey and one-time PreKeys, then uploads their public halves.
    pub async fn register(&mut self, one_time_key_count: u32) -> Result<()> {
        let mut csprng = OsRng;
        let identity_pair = self.store.get_identity_key_pair().await?;
        let registration_id = self.store.get_local_registration_id().await?;

        let signed_prekey_id: SignedPreKeyId = 1.into();
        let signed_key_pair = KeyPair::generate(&mut csprng);
        let signature = identity_pair
            .private_key()
            .calculate_signature(&signed_key_pair.public_key.serialize(), &mut csprng)?;

        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
        let signed_record = SignedPreKeyRecord::new(
            signed_prekey_id,
            Timestamp::from_epoch_millis(timestamp),
            &signed_key_pair,
            &signature,
        );
        self.store
            .save_signed_pre_key(signed_prekey_id, &signed_record)
            .await?;

        let mut otpk_dtos = Vec::with_capacity(one_time_key_count as usize);
        for id in 1..=one_time_key_count {
            let prekey_id: PreKeyId = id.into();
            let key_pair = KeyPair::generate(&mut csprng);
            let record = PreKeyRecord::new(prekey_id, &key_pair);
            self.store.save_pre_key(prekey_id, &record).await?;

            otpk_dtos.push(OneTimePreKeyDto {
                id,
                public_key: key_pair.public_key.serialize().to_vec(),
            });
        }

        let req = UploadPreKeysRequest {
            user_id: self.user_id.clone(),
            registration_id,
            device_id: self.device_id,
            identity_key: identity_pair.identity_key().serialize().to_vec(),
            signed_prekey_id: u32::from(signed_prekey_id),
            signed_prekey_public: signed_key_pair.public_key.serialize().to_vec(),
            signed_prekey_signature: signature.to_vec(),
            one_time_prekeys: otpk_dtos,
        };

        self.http
            .post(format!("{}/keys/upload", self.server_url))
            .json(&req)
            .send()
            .await?
            .error_for_status()?;

        Ok(())
    }

    /// Encrypts and sends a message, establishing a session if needed.
    pub async fn send_message(&mut self, recipient_id: &str, plaintext: &str) -> Result<()> {
        let mut csprng = OsRng;
        let remote_addr = ProtocolAddress::new(recipient_id.to_string(), DeviceId::from(1_u32));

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