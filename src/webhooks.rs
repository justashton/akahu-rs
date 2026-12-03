//! Webhook subscriptions, typed payloads and signature verification.
//!
//! Akahu signs each delivery's raw body with RSA-SHA256 (PKCS#1 v1.5) and
//! sends `X-Akahu-Signature` (base64) and `X-Akahu-Signing-Key` (key id). The
//! public key is fetched from `GET /keys/{id}` with app (Basic) auth and cached.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Utc};
use reqwest::Method;
use reqwest::header::HeaderMap;
use rsa::PublicKey;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::sha2::Sha256;
use serde::{Deserialize, Serialize};

use crate::client::{Auth, Body, Client};
use crate::error::{Error, Result};
use crate::models::{ItemEnvelope, ItemsEnvelope, string_enum};

/// Header carrying the base64 RSA signature of the raw body.
pub const HEADER_SIGNATURE: &str = "X-Akahu-Signature";
/// Header carrying the id of the key used to sign.
pub const HEADER_SIGNING_KEY: &str = "X-Akahu-Signing-Key";

string_enum! {
    /// Webhook category you can subscribe to.
    pub enum WebhookType {
        Token => "TOKEN",
        Account => "ACCOUNT",
        Transaction => "TRANSACTION",
        Payment => "PAYMENT",
        Transfer => "TRANSFER",
    }
}

// ---------------------------------------------------------------- subscriptions

/// An existing webhook subscription (`GET /webhooks`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebhookSubscription {
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(rename = "type")]
    pub kind: WebhookType,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_called_at: Option<DateTime<Utc>>,
}

/// `/webhooks` endpoints (user-scoped).
#[derive(Debug, Clone, Copy)]
pub struct Webhooks<'a> {
    client: &'a Client,
}

impl Client {
    pub fn webhooks(&self) -> Webhooks<'_> {
        Webhooks { client: self }
    }
}

impl Webhooks<'_> {
    /// `GET /webhooks`
    pub async fn list(&self) -> Result<Vec<WebhookSubscription>> {
        let env: ItemsEnvelope<WebhookSubscription> = self.client.get(&["webhooks"], &[]).await?;
        Ok(env.items)
    }

    /// `POST /webhooks` — returns the new subscription id (`hook_...`).
    /// `state` is echoed back in every payload; use it to map deliveries to your user.
    pub async fn subscribe(&self, kind: WebhookType, state: Option<&str>) -> Result<String> {
        #[derive(Serialize)]
        struct Req<'a> {
            webhook_type: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            state: Option<&'a str>,
        }
        #[derive(Deserialize)]
        struct Resp {
            item_id: String,
        }
        let body = Body::json(&Req {
            webhook_type: kind.as_str(),
            state,
        })?;
        let resp: Resp = self.client.post(&["webhooks"], body).await?;
        Ok(resp.item_id)
    }

    /// `DELETE /webhooks/{id}`
    pub async fn unsubscribe(&self, id: &str) -> Result<()> {
        self.client.delete(&["webhooks", id]).await
    }
}

// ---------------------------------------------------------------- payloads

/// A parsed webhook delivery.
#[derive(Debug, Clone, PartialEq)]
pub struct WebhookEvent {
    pub webhook_type: WebhookType,
    pub webhook_code: String,
    /// The `state` you passed when subscribing.
    pub state: Option<String>,
    pub payload: WebhookPayload,
}

/// Typed webhook payload, one variant per `(webhook_type, webhook_code)`.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum WebhookPayload {
    /// The user revoked access. `item_id` is the revoked user token.
    TokenDelete {
        item_id: String,
    },

    AccountCreate {
        item_id: String,
    },
    AccountUpdate {
        item_id: String,
        updated_fields: Vec<String>,
    },
    AccountMigrate {
        previous_item_id: String,
        new_item_id: String,
    },
    AccountDelete {
        item_id: String,
    },

    /// First load for a newly connected account. `item_id` is the account id.
    TransactionInitialUpdate {
        item_id: String,
        new_transactions: u64,
        new_transaction_ids: Vec<String>,
    },
    /// New or updated transactions. `item_id` is the account id.
    TransactionDefaultUpdate {
        item_id: String,
        new_transactions: u64,
        new_transaction_ids: Vec<String>,
    },
    TransactionDelete {
        item_id: String,
        removed_transactions: Vec<String>,
    },

    PaymentUpdate {
        item_id: String,
        status: Option<String>,
        status_code: Option<String>,
        status_text: Option<String>,
    },
    PaymentReceived {
        item_id: String,
        received_at: Option<DateTime<Utc>>,
    },
    TransferUpdate {
        item_id: String,
        status: Option<String>,
        status_code: Option<String>,
        status_text: Option<String>,
    },
    TransferReceived {
        item_id: String,
        received_at: Option<DateTime<Utc>>,
    },

    /// The subscription for `webhook_type` was cancelled.
    WebhookCancelled,

    /// A type/code this SDK does not model (or one missing required fields).
    Unknown(serde_json::Value),
}

#[derive(Deserialize)]
struct RawEvent {
    webhook_type: String,
    webhook_code: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    item_id: Option<String>,
    #[serde(default)]
    updated_fields: Option<Vec<String>>,
    #[serde(default)]
    previous_item_id: Option<String>,
    #[serde(default)]
    new_item_id: Option<String>,
    #[serde(default)]
    new_transactions: Option<u64>,
    #[serde(default)]
    new_transaction_ids: Option<Vec<String>>,
    #[serde(default)]
    removed_transactions: Option<Vec<String>>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    status_code: Option<serde_json::Value>,
    #[serde(default)]
    status_text: Option<String>,
    #[serde(default)]
    received_at: Option<DateTime<Utc>>,
}

impl WebhookEvent {
    /// Parse a webhook body **without** verifying its signature. Only use this
    /// on bodies you have already verified (or in tests).
    pub fn from_slice(body: &[u8]) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| Error::WebhookVerification(format!("body is not valid JSON: {e}")))?;
        let raw: RawEvent = serde_json::from_value(value.clone())
            .map_err(|e| Error::WebhookVerification(format!("unexpected webhook shape: {e}")))?;
        let payload = typed_payload(&raw).unwrap_or(WebhookPayload::Unknown(value));
        Ok(WebhookEvent {
            webhook_type: WebhookType::from(raw.webhook_type.as_str()),
            webhook_code: raw.webhook_code,
            state: raw.state,
            payload,
        })
    }
}

fn typed_payload(r: &RawEvent) -> Option<WebhookPayload> {
    use WebhookPayload as P;
    let item_id = || r.item_id.clone();
    let status_code = || {
        r.status_code.as_ref().map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
    };
    Some(match (r.webhook_type.as_str(), r.webhook_code.as_str()) {
        (_, "WEBHOOK_CANCELLED") => P::WebhookCancelled,
        ("TOKEN", "DELETE") => P::TokenDelete {
            item_id: item_id()?,
        },
        ("ACCOUNT", "CREATE") => P::AccountCreate {
            item_id: item_id()?,
        },
        ("ACCOUNT", "UPDATE") => P::AccountUpdate {
            item_id: item_id()?,
            updated_fields: r.updated_fields.clone().unwrap_or_default(),
        },
        ("ACCOUNT", "MIGRATE") => P::AccountMigrate {
            previous_item_id: r.previous_item_id.clone()?,
            new_item_id: r.new_item_id.clone()?,
        },
        ("ACCOUNT", "DELETE") => P::AccountDelete {
            item_id: item_id()?,
        },
        ("TRANSACTION", "INITIAL_UPDATE") => P::TransactionInitialUpdate {
            item_id: item_id()?,
            new_transactions: r.new_transactions.unwrap_or(0),
            new_transaction_ids: r.new_transaction_ids.clone().unwrap_or_default(),
        },
        ("TRANSACTION", "DEFAULT_UPDATE") => P::TransactionDefaultUpdate {
            item_id: item_id()?,
            new_transactions: r.new_transactions.unwrap_or(0),
            new_transaction_ids: r.new_transaction_ids.clone().unwrap_or_default(),
        },
        ("TRANSACTION", "DELETE") => P::TransactionDelete {
            item_id: item_id()?,
            removed_transactions: r.removed_transactions.clone().unwrap_or_default(),
        },
        ("PAYMENT", "UPDATE") => P::PaymentUpdate {
            item_id: item_id()?,
            status: r.status.clone(),
            status_code: status_code(),
            status_text: r.status_text.clone(),
        },
        ("PAYMENT", "RECEIVED") => P::PaymentReceived {
            item_id: item_id()?,
            received_at: r.received_at,
        },
        ("TRANSFER", "UPDATE") => P::TransferUpdate {
            item_id: item_id()?,
            status: r.status.clone(),
            status_code: status_code(),
            status_text: r.status_text.clone(),
        },
        ("TRANSFER", "RECEIVED") => P::TransferReceived {
            item_id: item_id()?,
            received_at: r.received_at,
        },
        _ => return None,
    })
}

// ---------------------------------------------------------------- key cache

/// Storage for Akahu's webhook signing keys (PEM strings), keyed by key id.
///
/// Implement this over Redis / your DB to share keys across processes.
pub trait SigningKeyCache: Send + Sync {
    fn get(&self, key_id: &str) -> Option<String>;
    fn put(&self, key_id: &str, pem: String);
}

/// In-process [`SigningKeyCache`] with a TTL (default 12 hours, per Akahu's guidance).
///
/// Akahu rotates keys and invalidates old ones, so storing a new key id drops
/// the others.
#[derive(Debug)]
pub struct InMemoryKeyCache {
    ttl: Duration,
    keys: Mutex<HashMap<String, (Instant, String)>>,
}

impl InMemoryKeyCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            keys: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for InMemoryKeyCache {
    fn default() -> Self {
        Self::new(Duration::from_secs(12 * 60 * 60))
    }
}

impl SigningKeyCache for InMemoryKeyCache {
    fn get(&self, key_id: &str) -> Option<String> {
        let keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        keys.get(key_id)
            .filter(|(at, _)| at.elapsed() < self.ttl)
            .map(|(_, pem)| pem.clone())
    }

    fn put(&self, key_id: &str, pem: String) {
        let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        keys.clear();
        keys.insert(key_id.to_owned(), (Instant::now(), pem));
    }
}

// ---------------------------------------------------------------- verifier

/// Verifies inbound webhook deliveries.
///
/// Build one and share it (it's `Clone`) so the key cache and the lookup limits
/// apply across all deliveries. Lookups of unknown key ids are bounded. When
/// the limits are hit, `verify` returns the retryable
/// [`Error::WebhookKeyLookupBusy`]: reply with a 5xx and Akahu redelivers. A
/// sustained flood of forged key ids can still delay deliveries signed with a
/// newly rotated key, so rate-limit the webhook route by source before verifying.
///
/// ```no_run
/// # async fn handle(akahu: akahu::Client, headers: reqwest::header::HeaderMap, body: Vec<u8>) -> akahu::Result<()> {
/// let verifier = akahu::webhooks::SignatureVerifier::new(akahu); // build once, reuse
/// let event = verifier.verify_headers(&body, &headers).await?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct SignatureVerifier {
    client: Client,
    cache: Arc<dyn SigningKeyCache>,
    /// Per-key-id single-flight locks: concurrent deliveries signed with the
    /// same new key share one `/keys` fetch; different ids don't wait on each other.
    inflight: Arc<Mutex<HashMap<String, Flight>>>,
    /// Caps distinct concurrent `/keys` fetches. When full, new lookups are
    /// rejected immediately (Akahu retries deliveries) rather than queued, so a
    /// flood of forged key ids can neither amplify nor build an unbounded queue.
    fetch_permits: Arc<tokio::sync::Semaphore>,
    /// Key ids Akahu recently said were unknown/expired, so we don't re-ask.
    rejected: Arc<Mutex<HashMap<String, Instant>>>,
}

/// How long a key id Akahu rejected is remembered.
const REJECTED_KEY_TTL: Duration = Duration::from_secs(5 * 60);
/// Upper bound on remembered rejected key ids (oldest evicted first).
const REJECTED_KEY_MAX: usize = 1024;
/// Max distinct key ids with lookups in progress (fetching or waiting).
const MAX_INFLIGHT_KEY_IDS: usize = 16;
/// Max distinct `/keys` fetches in flight at once.
const MAX_CONCURRENT_KEY_FETCHES: usize = 4;
/// Timeout for a single `/keys` fetch, well inside Akahu's 5s delivery window.
const KEY_FETCH_TIMEOUT: Duration = Duration::from_secs(4);

/// A per-key-id single-flight slot, with an explicit count of the deliveries using it.
#[derive(Default)]
struct Flight {
    lock: Arc<tokio::sync::Mutex<()>>,
    users: usize,
}

/// Holds a slot in `inflight`; releasing it (including on cancellation, since
/// this runs in `Drop`) removes the slot once its last user is gone.
struct FlightGuard<'a> {
    inflight: &'a Mutex<HashMap<String, Flight>>,
    key_id: &'a str,
}

impl<'a> FlightGuard<'a> {
    /// Join (or create) the slot for `key_id`. Fails if too many distinct key
    /// ids are already being looked up.
    fn join(
        inflight: &'a Mutex<HashMap<String, Flight>>,
        key_id: &'a str,
    ) -> Result<(Self, Arc<tokio::sync::Mutex<()>>)> {
        let mut map = inflight.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(key_id) && map.len() >= MAX_INFLIGHT_KEY_IDS {
            return Err(Error::WebhookKeyLookupBusy);
        }
        let flight = map.entry(key_id.to_owned()).or_default();
        flight.users += 1;
        let lock = Arc::clone(&flight.lock);
        Ok((Self { inflight, key_id }, lock))
    }
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flight) = map.get_mut(self.key_id) {
            flight.users = flight.users.saturating_sub(1);
            if flight.users == 0 {
                map.remove(self.key_id);
            }
        }
    }
}

/// Akahu key ids are short opaque tokens; anything else is not worth a request.
fn valid_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= 64
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl std::fmt::Debug for SignatureVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureVerifier")
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl SignatureVerifier {
    /// Verifier with an in-memory key cache. `client` needs an app secret.
    pub fn new(client: Client) -> Self {
        Self::with_cache(client, Arc::new(InMemoryKeyCache::default()))
    }

    pub fn with_cache(client: Client, cache: Arc<dyn SigningKeyCache>) -> Self {
        Self {
            client,
            cache,
            inflight: Arc::new(Mutex::new(HashMap::new())),
            fetch_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_KEY_FETCHES)),
            rejected: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Verify `body` (the exact raw bytes received) and parse it.
    pub async fn verify(&self, body: &[u8], signature: &str, key_id: &str) -> Result<WebhookEvent> {
        let signature = signature.trim();
        let key_id = key_id.trim();
        if signature.is_empty() || key_id.is_empty() {
            return Err(Error::WebhookVerification(
                "missing signature or signing key id".into(),
            ));
        }
        if !valid_key_id(key_id) {
            return Err(Error::WebhookVerification(
                "malformed signing key id".into(),
            ));
        }
        let sig = BASE64
            .decode(signature)
            .map_err(|_| Error::WebhookVerification("signature is not valid base64".into()))?;
        let key = self.public_key(key_id).await?;
        key.pkcs1v15_verify::<Sha256>(body, &sig)
            .map_err(|_| Error::WebhookVerification("signature does not match body".into()))?;
        WebhookEvent::from_slice(body)
    }

    /// Like [`Self::verify`], reading the signature and key id from request headers.
    pub async fn verify_headers(&self, body: &[u8], headers: &HeaderMap) -> Result<WebhookEvent> {
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        };
        self.verify(body, &header(HEADER_SIGNATURE), &header(HEADER_SIGNING_KEY))
            .await
    }

    fn cached_key(&self, key_id: &str) -> Option<PublicKey> {
        self.cache
            .get(key_id)
            .and_then(|pem| parse_public_key(&pem).ok())
    }

    fn recently_rejected(&self, key_id: &str) -> bool {
        let rejected = self.rejected.lock().unwrap_or_else(|e| e.into_inner());
        rejected
            .get(key_id)
            .is_some_and(|at| at.elapsed() < REJECTED_KEY_TTL)
    }

    fn remember_rejected(&self, key_id: &str) {
        let mut rejected = self.rejected.lock().unwrap_or_else(|e| e.into_inner());
        rejected.retain(|_, at| at.elapsed() < REJECTED_KEY_TTL);
        while rejected.len() >= REJECTED_KEY_MAX {
            let oldest = rejected
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => rejected.remove(&k),
                None => break,
            };
        }
        rejected.insert(key_id.to_owned(), Instant::now());
    }

    async fn public_key(&self, key_id: &str) -> Result<PublicKey> {
        if let Some(key) = self.cached_key(key_id) {
            return Ok(key);
        }
        if self.recently_rejected(key_id) {
            return Err(Error::WebhookVerification(format!(
                "signing key {key_id} was recently rejected by Akahu"
            )));
        }

        // Single-flight per key id: whoever waited may find the key already cached.
        // The guard releases the slot on every exit path, including cancellation.
        let (_slot, lock) = FlightGuard::join(&self.inflight, key_id)?;
        let _turn = lock.lock().await;
        if let Some(key) = self.cached_key(key_id) {
            return Ok(key);
        }
        if self.recently_rejected(key_id) {
            return Err(Error::WebhookVerification(format!(
                "signing key {key_id} was recently rejected by Akahu"
            )));
        }
        let _permit = self
            .fetch_permits
            .try_acquire()
            .map_err(|_| Error::WebhookKeyLookupBusy)?;
        self.fetch_key(key_id).await
    }

    async fn fetch_key(&self, key_id: &str) -> Result<PublicKey> {
        let env: ItemEnvelope<serde_json::Value> = match self
            .client
            .request_with_timeout(
                Method::GET,
                &["keys", key_id],
                Auth::App,
                &[],
                Body::Empty,
                Some(KEY_FETCH_TIMEOUT),
            )
            .await
        {
            Ok(env) => env,
            // Unknown or expired key ids mean the delivery can't be trusted.
            Err(Error::NotFound { message }) => {
                self.remember_rejected(key_id);
                return Err(Error::WebhookVerification(format!(
                    "unknown signing key {key_id}: {message}"
                )));
            }
            Err(Error::Api { status: 400, body }) => {
                self.remember_rejected(key_id);
                return Err(Error::WebhookVerification(format!(
                    "signing key {key_id} rejected: {body}"
                )));
            }
            Err(other) => return Err(other),
        };
        let pem = extract_pem(&env.item).ok_or_else(|| {
            Error::WebhookVerification(format!("Akahu returned no public key for {key_id}"))
        })?;
        let key = parse_public_key(&pem)?;
        self.cache.put(key_id, pem);
        Ok(key)
    }
}

/// Akahu documents `item` as the PEM string; tolerate an object wrapper too.
fn extract_pem(item: &serde_json::Value) -> Option<String> {
    match item {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Object(map) => ["key", "public_key", "pem"]
            .iter()
            .find_map(|k| map.get(*k).and_then(|v| v.as_str()).map(str::to_owned)),
        _ => None,
    }
}

fn parse_public_key(pem: &str) -> Result<PublicKey> {
    PublicKey::from_pkcs1_pem(pem)
        .or_else(|_| PublicKey::from_public_key_pem(pem))
        .map_err(|e| Error::WebhookVerification(format!("could not parse signing key: {e}")))
}
