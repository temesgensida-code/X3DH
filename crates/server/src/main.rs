use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::Mutex;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use wire::{MessageEnvelope, OneTimePreKeyDto, PreKeyBundleDto, UploadPreKeysRequest};

struct UserKeyRecord {
    registration_id: u32,
    device_id: u32,
    identity_key: Vec<u8>,
    signed_prekey_id: u32,
    signed_prekey_public: Vec<u8>,
    signed_prekey_signature: Vec<u8>,
    one_time_prekeys: VecDeque<OneTimePreKeyDto>,
}

#[derive(Default)]
struct ServerState {
    keys: HashMap<String, UserKeyRecord>,
    mailbox: HashMap<String, Vec<MessageEnvelope>>,
}

type SharedState = Arc<Mutex<ServerState>>;

async fn upload_keys(
    State(state): State<SharedState>,
    Json(req): Json<UploadPreKeysRequest>,
) -> StatusCode {
    let mut guard = state.lock().await;
    guard.keys.insert(
        req.user_id,
        UserKeyRecord {
            registration_id: req.registration_id,
            device_id: req.device_id,
            identity_key: req.identity_key,
            signed_prekey_id: req.signed_prekey_id,
            signed_prekey_public: req.signed_prekey_public,
            signed_prekey_signature: req.signed_prekey_signature,
            one_time_prekeys: req.one_time_prekeys.into(),
        },
    );
    StatusCode::OK
}

async fn fetch_bundle(
    State(state): State<SharedState>,
    Path(user_id): Path<String>,
) -> Result<Json<PreKeyBundleDto>, StatusCode> {
    let mut guard = state.lock().await;
    let record = guard.keys.get_mut(&user_id).ok_or(StatusCode::NOT_FOUND)?;

    // Atomically pop one One-Time PreKey so it is never handed out twice
    let one_time_prekey = record.one_time_prekeys.pop_front();

    Ok(Json(PreKeyBundleDto {
        registration_id: record.registration_id,
        device_id: record.device_id,
        identity_key: record.identity_key.clone(),
        signed_prekey_id: record.signed_prekey_id,
        signed_prekey_public: record.signed_prekey_public.clone(),
        signed_prekey_signature: record.signed_prekey_signature.clone(),
        one_time_prekey,
    }))
}

async fn send_message(
    State(state): State<SharedState>,
    Json(env): Json<MessageEnvelope>,
) -> StatusCode {
    let mut guard = state.lock().await;
    guard
        .mailbox
        .entry(env.recipient_id.clone())
        .or_default()
        .push(env);
    StatusCode::ACCEPTED
}

async fn fetch_messages(
    State(state): State<SharedState>,
    Path(user_id): Path<String>,
) -> Json<Vec<MessageEnvelope>> {
    let mut guard = state.lock().await;
    let messages = guard.mailbox.remove(&user_id).unwrap_or_default();
    Json(messages)
}

#[tokio::main]
async fn main() {
    let state: SharedState = Arc::new(Mutex::new(ServerState::default()));

    let app = Router::new()
        .route("/keys/upload", post(upload_keys))
        .route("/keys/:user_id", get(fetch_bundle))
        .route("/messages/send", post(send_message))
        .route("/messages/:user_id", get(fetch_messages))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await.unwrap();
    println!("Untrusted relay server listening on http://127.0.0.1:3000");
    axum::serve(listener, app).await.unwrap();
}