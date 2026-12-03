//! Webhook payload parsing and RSA-SHA256 signature verification.

use std::sync::Arc;

use akahu::webhooks::{InMemoryKeyCache, SignatureVerifier, SigningKeyCache};
use akahu::{Client, Error, WebhookEvent, WebhookPayload, WebhookType};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use reqwest::header::HeaderMap;
use rsa::PrivateKey;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::sha2::Sha256;
use serde_json::json;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const APP: &str = "app_token_test";
const SECRET: &str = "app_secret_test";

fn read(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn sign(body: &[u8]) -> String {
    let key = PrivateKey::from_pkcs1_pem(&read("test_key.pem")).unwrap();
    BASE64.encode(key.pkcs1v15_sign::<Sha256>(body).unwrap())
}

fn basic_auth() -> String {
    format!("Basic {}", BASE64.encode(format!("{APP}:{SECRET}")))
}

async fn setup(pem_file: &str, expected_key_fetches: u64) -> (MockServer, SignatureVerifier) {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/keys/42"))
        .and(header("authorization", basic_auth().as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "success": true, "item": read(pem_file) })),
        )
        .expect(expected_key_fetches)
        .mount(&server)
        .await;
    let client = Client::builder(APP)
        .app_secret(SECRET)
        .base_url(format!("{}/v1", server.uri()))
        .build()
        .unwrap();
    (server, SignatureVerifier::new(client))
}

const BODY: &[u8] = br#"{"webhook_type":"TRANSACTION","webhook_code":"DEFAULT_UPDATE","state":"user-42","item_id":"acc_1","new_transactions":2,"new_transaction_ids":["trans_1","trans_2"]}"#;

#[tokio::test]
async fn verifies_valid_signature_and_caches_key() {
    // Key endpoint must be hit exactly once across two verifications.
    let (_server, verifier) = setup("test_pub_pkcs1.pem", 1).await;
    let sig = sign(BODY);

    for _ in 0..2 {
        let event = verifier.verify(BODY, &sig, "42").await.unwrap();
        assert_eq!(event.webhook_type, WebhookType::Transaction);
        assert_eq!(event.webhook_code, "DEFAULT_UPDATE");
        assert_eq!(event.state.as_deref(), Some("user-42"));
        assert_eq!(
            event.payload,
            WebhookPayload::TransactionDefaultUpdate {
                item_id: "acc_1".into(),
                new_transactions: 2,
                new_transaction_ids: vec!["trans_1".into(), "trans_2".into()],
            }
        );
    }
}

#[tokio::test]
async fn verifies_from_headers_with_spki_key() {
    let (_server, verifier) = setup("test_pub_spki.pem", 1).await;
    let mut headers = HeaderMap::new();
    headers.insert("x-akahu-signature", sign(BODY).parse().unwrap());
    headers.insert("x-akahu-signing-key", "42".parse().unwrap());
    let event = verifier.verify_headers(BODY, &headers).await.unwrap();
    assert!(matches!(
        event.payload,
        WebhookPayload::TransactionDefaultUpdate { .. }
    ));
}

#[tokio::test]
async fn rejects_tampered_body() {
    let (_server, verifier) = setup("test_pub_pkcs1.pem", 1).await;
    let sig = sign(BODY);
    let tampered = String::from_utf8(BODY.to_vec())
        .unwrap()
        .replace("acc_1", "acc_9");
    let err = verifier
        .verify(tampered.as_bytes(), &sig, "42")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::WebhookVerification(_)), "{err:?}");
}

#[tokio::test]
async fn rejects_missing_and_garbage_signatures() {
    let (_server, verifier) = setup("test_pub_pkcs1.pem", 0).await;
    for (sig, key) in [("", "42"), ("abc", ""), ("not base64!!", "42")] {
        let err = verifier.verify(BODY, sig, key).await.unwrap_err();
        assert!(
            matches!(err, Error::WebhookVerification(_)),
            "{sig:?}/{key:?}: {err:?}"
        );
    }
    let err = verifier
        .verify_headers(BODY, &HeaderMap::new())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::WebhookVerification(_)));
}

#[tokio::test]
async fn unknown_key_id_is_verification_error() {
    let (server, verifier) = setup("test_pub_pkcs1.pem", 0).await;
    Mock::given(method("GET"))
        .and(path("/v1/keys/99"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(json!({ "success": false, "message": "This key has expired" })),
        )
        .mount(&server)
        .await;
    let err = verifier.verify(BODY, &sign(BODY), "99").await.unwrap_err();
    assert!(
        matches!(err, Error::WebhookVerification(ref m) if m.contains("expired")),
        "{err:?}"
    );
}

#[tokio::test]
async fn uses_supplied_cache_without_fetching() {
    let server = MockServer::start().await; // no /keys mock: a fetch would 404
    let cache = Arc::new(InMemoryKeyCache::default());
    cache.put("42", read("test_pub_pkcs1.pem"));
    let client = Client::builder(APP)
        .app_secret(SECRET)
        .base_url(format!("{}/v1", server.uri()))
        .build()
        .unwrap();
    let verifier = SignatureVerifier::with_cache(client, cache);
    verifier.verify(BODY, &sign(BODY), "42").await.unwrap();
}

#[test]
fn in_memory_cache_rotates_keys() {
    let cache = InMemoryKeyCache::default();
    cache.put("1", "a".into());
    cache.put("2", "b".into());
    assert_eq!(cache.get("1"), None);
    assert_eq!(cache.get("2").as_deref(), Some("b"));

    let expired = InMemoryKeyCache::new(std::time::Duration::ZERO);
    expired.put("1", "a".into());
    assert_eq!(expired.get("1"), None);
}

#[test]
fn parses_every_payload_type() {
    let cases = [
        (
            json!({"webhook_type":"TOKEN","webhook_code":"DELETE","item_id":"user_token_x"}),
            WebhookPayload::TokenDelete {
                item_id: "user_token_x".into(),
            },
        ),
        (
            json!({"webhook_type":"ACCOUNT","webhook_code":"CREATE","item_id":"acc_1"}),
            WebhookPayload::AccountCreate {
                item_id: "acc_1".into(),
            },
        ),
        (
            json!({"webhook_type":"ACCOUNT","webhook_code":"UPDATE","item_id":"acc_1","updated_fields":["balance"]}),
            WebhookPayload::AccountUpdate {
                item_id: "acc_1".into(),
                updated_fields: vec!["balance".into()],
            },
        ),
        (
            json!({"webhook_type":"ACCOUNT","webhook_code":"MIGRATE","previous_item_id":"acc_1","new_item_id":"acc_2"}),
            WebhookPayload::AccountMigrate {
                previous_item_id: "acc_1".into(),
                new_item_id: "acc_2".into(),
            },
        ),
        (
            json!({"webhook_type":"ACCOUNT","webhook_code":"DELETE","item_id":"acc_1"}),
            WebhookPayload::AccountDelete {
                item_id: "acc_1".into(),
            },
        ),
        (
            json!({"webhook_type":"TRANSACTION","webhook_code":"INITIAL_UPDATE","item_id":"acc_1","new_transactions":1,"new_transaction_ids":["t1"]}),
            WebhookPayload::TransactionInitialUpdate {
                item_id: "acc_1".into(),
                new_transactions: 1,
                new_transaction_ids: vec!["t1".into()],
            },
        ),
        (
            json!({"webhook_type":"TRANSACTION","webhook_code":"DELETE","item_id":"acc_1","removed_transactions":["t1"]}),
            WebhookPayload::TransactionDelete {
                item_id: "acc_1".into(),
                removed_transactions: vec!["t1".into()],
            },
        ),
        (
            json!({"webhook_type":"PAYMENT","webhook_code":"UPDATE","item_id":"payment_1","status":"SENT","status_code":"OK"}),
            WebhookPayload::PaymentUpdate {
                item_id: "payment_1".into(),
                status: Some("SENT".into()),
                status_code: Some("OK".into()),
                status_text: None,
            },
        ),
        (
            json!({"webhook_type":"PAYMENT","webhook_code":"RECEIVED","item_id":"payment_1","received_at":"2026-12-01T00:00:00Z"}),
            WebhookPayload::PaymentReceived {
                item_id: "payment_1".into(),
                received_at: Some("2026-12-01T00:00:00Z".parse().unwrap()),
            },
        ),
        (
            json!({"webhook_type":"TRANSFER","webhook_code":"UPDATE","item_id":"transfer_1","status":"SENT"}),
            WebhookPayload::TransferUpdate {
                item_id: "transfer_1".into(),
                status: Some("SENT".into()),
                status_code: None,
                status_text: None,
            },
        ),
        (
            json!({"webhook_type":"TRANSACTION","webhook_code":"WEBHOOK_CANCELLED"}),
            WebhookPayload::WebhookCancelled,
        ),
    ];
    for (body, want) in cases {
        let event = WebhookEvent::from_slice(body.to_string().as_bytes()).unwrap();
        assert_eq!(event.payload, want, "{body}");
    }

    let unknown = json!({"webhook_type":"PARTY","webhook_code":"NEW_THING","item_id":"x"});
    let event = WebhookEvent::from_slice(unknown.to_string().as_bytes()).unwrap();
    assert_eq!(event.webhook_type, WebhookType::Other("PARTY".into()));
    assert_eq!(event.payload, WebhookPayload::Unknown(unknown));

    assert!(WebhookEvent::from_slice(b"not json").is_err());
}

#[tokio::test]
async fn rejected_key_ids_are_not_refetched_and_malformed_ids_never_fetched() {
    let (server, verifier) = setup("test_pub_pkcs1.pem", 0).await;
    Mock::given(method("GET"))
        .and(path("/v1/keys/99"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({ "success": false })))
        .expect(1)
        .mount(&server)
        .await;
    let sig = sign(BODY);
    for _ in 0..3 {
        let err = verifier.verify(BODY, &sig, "99").await.unwrap_err();
        assert!(matches!(err, Error::WebhookVerification(_)), "{err:?}");
    }
    let long = "x".repeat(65);
    for bad in ["../me", "a b", long.as_str()] {
        let err = verifier.verify(BODY, &sig, bad).await.unwrap_err();
        assert!(
            matches!(err, Error::WebhookVerification(ref m) if m.contains("malformed")),
            "{bad}: {err:?}"
        );
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn concurrent_deliveries_fetch_key_once() {
    let (_server, verifier) = setup("test_pub_pkcs1.pem", 1).await;
    let sig = sign(BODY);
    let results =
        futures::future::join_all((0..10).map(|_| verifier.verify(BODY, &sig, "42"))).await;
    assert!(results.iter().all(Result::is_ok));
}

#[test]
fn builder_debug_redacts_secrets() {
    let b = Client::builder(APP)
        .app_secret("super_secret")
        .user_token("user_secret");
    let dbg = format!("{b:?}");
    assert!(
        !dbg.contains("super_secret") && !dbg.contains("user_secret"),
        "{dbg}"
    );
    let c = b.build().unwrap();
    let dbg = format!("{c:?}");
    assert!(
        !dbg.contains("super_secret") && !dbg.contains("user_secret"),
        "{dbg}"
    );
}

async fn slow_unknown_keys(server: &MockServer, ids: &[&str]) {
    for id in ids {
        Mock::given(method("GET"))
            .and(path(format!("/v1/keys/{id}")))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_delay(std::time::Duration::from_millis(1500))
                    .set_body_json(json!({ "success": false })),
            )
            .mount(server)
            .await;
    }
}

#[tokio::test]
async fn slow_forged_key_lookup_does_not_block_genuine_key() {
    let (server, verifier) = setup("test_pub_pkcs1.pem", 1).await;
    slow_unknown_keys(&server, &["forged1"]).await;
    let sig = sign(BODY);

    let v = verifier.clone();
    let s = sig.clone();
    let forged = tokio::spawn(async move { v.verify(BODY, &s, "forged1").await });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let started = std::time::Instant::now();
    verifier.verify(BODY, &sig, "42").await.unwrap();
    assert!(started.elapsed() < std::time::Duration::from_millis(1000));
    assert!(forged.await.unwrap().is_err());
}

#[tokio::test]
async fn excess_concurrent_key_lookups_are_rejected_not_queued() {
    let (server, verifier) = setup("test_pub_pkcs1.pem", 0).await;
    let ids = ["f1", "f2", "f3", "f4"];
    slow_unknown_keys(&server, &ids).await;
    let sig = sign(BODY);

    let handles: Vec<_> = ids
        .iter()
        .map(|id| {
            let (v, s, id) = (verifier.clone(), sig.clone(), id.to_string());
            tokio::spawn(async move { v.verify(BODY, &s, &id).await })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let started = std::time::Instant::now();
    let err = verifier.verify(BODY, &sig, "f5").await.unwrap_err();
    assert!(started.elapsed() < std::time::Duration::from_millis(500));
    assert!(matches!(err, Error::WebhookKeyLookupBusy), "{err:?}");
    assert!(err.is_retryable());
    for h in handles {
        assert!(h.await.unwrap().is_err());
    }
}

#[tokio::test]
async fn cancelled_lookups_release_their_slot() {
    let (server, verifier) = setup("test_pub_pkcs1.pem", 1).await;
    let ids: Vec<String> = (0..40).map(|i| format!("gone{i}")).collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    slow_unknown_keys(&server, &refs).await;
    let sig = sign(BODY);

    // Start and then abort many lookups mid-flight (e.g. client disconnects).
    for id in &ids {
        let (v, s, id) = (verifier.clone(), sig.clone(), id.clone());
        let h = tokio::spawn(async move { v.verify(BODY, &s, &id).await });
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        h.abort();
        let _ = h.await;
    }
    // If aborted lookups leaked their slots, the in-flight cap would now
    // reject this genuine key with WebhookKeyLookupBusy.
    verifier.verify(BODY, &sig, "42").await.unwrap();
}
