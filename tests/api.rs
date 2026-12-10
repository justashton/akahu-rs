//! Endpoint tests against a wiremock Akahu.

use std::str::FromStr;
use std::time::Duration;

use akahu::chrono::{TimeZone, Utc};
use akahu::rust_decimal::Decimal;
use akahu::{AccountStatus, AccountType, Client, Error, Scope, TransactionType, WebhookType};
use futures::TryStreamExt;
use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

const APP: &str = "app_token_test";
const SECRET: &str = "app_secret_test";
const USER: &str = "user_token_test";

fn fixture(name: &str) -> Value {
    let raw = std::fs::read_to_string(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn client(server: &MockServer) -> Client {
    Client::builder(APP)
        .app_secret(SECRET)
        .user_token(USER)
        .base_url(format!("{}/v1", server.uri()))
        .build()
        .unwrap()
}

fn user_auth() -> (
    wiremock::matchers::HeaderExactMatcher,
    wiremock::matchers::HeaderExactMatcher,
) {
    (
        header("authorization", format!("Bearer {USER}").as_str()),
        header("x-akahu-id", APP),
    )
}

fn dec(s: &str) -> Decimal {
    Decimal::from_str(s).unwrap()
}

#[tokio::test]
async fn me() {
    let server = MockServer::start().await;
    let (bearer, id) = user_auth();
    Mock::given(method("GET"))
        .and(path("/v1/me"))
        .and(bearer)
        .and(id)
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "item": {
                "_id": "user_1",
                "email": "someone@example.com",
                "preferred_name": "Sam",
                "access_granted_at": "2026-01-01T00:00:00.000Z"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let me = client(&server).me().await.unwrap();
    assert_eq!(me.id, "user_1");
    assert_eq!(me.preferred_name.as_deref(), Some("Sam"));
    assert!(me.access_granted_at.is_some());
}

#[tokio::test]
async fn accounts_list_and_get() {
    let server = MockServer::start().await;
    let (bearer, id) = user_auth();
    Mock::given(method("GET"))
        .and(path("/v1/accounts"))
        .and(bearer)
        .and(id)
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "items": [fixture("account.json"), fixture("credit_card.json")]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts/acc_1111111111111111111111111"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "success": true, "item": fixture("account.json") })),
        )
        .mount(&server)
        .await;

    let akahu = client(&server);
    let accounts = akahu.accounts().list().await.unwrap();
    assert_eq!(accounts.len(), 2);

    let everyday = &accounts[0];
    assert_eq!(everyday.id, "acc_1111111111111111111111111");
    assert_eq!(everyday.kind, AccountType::Checking);
    assert_eq!(everyday.status, AccountStatus::Active);
    assert_eq!(everyday.connection.name, "ANZ");
    assert!(everyday.connection.logo.is_some());
    let bal = everyday.balance.as_ref().unwrap();
    assert_eq!(bal.current, dec("1234.56"));
    assert_eq!(bal.available, Some(dec("1100.1")));
    assert_eq!(bal.limit, None);
    assert_eq!(
        everyday.refreshed.as_ref().unwrap().balance,
        Some(Utc.with_ymd_and_hms(2026, 12, 1, 3, 21, 0).unwrap())
    );

    let card = &accounts[1];
    assert_eq!(card.kind, AccountType::CreditCard);
    assert_eq!(card.status, AccountStatus::Inactive);
    let bal = card.balance.as_ref().unwrap();
    assert_eq!(bal.current, dec("-512.3"));
    assert_eq!(bal.limit, Some(dec("5000")));
    assert_eq!(akahu::to_cents(bal.current), Some(-51230));

    let one = akahu
        .accounts()
        .get("acc_1111111111111111111111111")
        .await
        .unwrap();
    assert_eq!(one, *everyday);
}

#[tokio::test]
async fn unknown_enum_values_do_not_fail() {
    let server = MockServer::start().await;
    let mut acc = fixture("account.json");
    acc["type"] = json!("CRYPTO");
    Mock::given(method("GET"))
        .and(path("/v1/accounts"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "success": true, "items": [acc] })),
        )
        .mount(&server)
        .await;
    let accounts = client(&server).accounts().list().await.unwrap();
    assert_eq!(accounts[0].kind, AccountType::Other("CRYPTO".into()));
}

#[tokio::test]
async fn transactions_paginate_with_cursor() {
    let server = MockServer::start().await;
    let start = Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap();
    let end = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();

    let tx = |id: &str| {
        let mut t = fixture("transaction.json");
        t["_id"] = json!(id);
        t
    };

    // Page 1: no cursor param.
    Mock::given(method("GET"))
        .and(path("/v1/transactions"))
        .and(query_param("start", "2026-11-01T00:00:00.000Z"))
        .and(query_param("end", "2026-12-01T00:00:00.000Z"))
        .and(query_param_is_missing("cursor"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "items": [tx("trans_1"), tx("trans_2")],
            "cursor": { "next": "cursor_page_2" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Page 2: same start/end, plus the cursor.
    Mock::given(method("GET"))
        .and(path("/v1/transactions"))
        .and(query_param("start", "2026-11-01T00:00:00.000Z"))
        .and(query_param("end", "2026-12-01T00:00:00.000Z"))
        .and(query_param("cursor", "cursor_page_2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "items": [tx("trans_3")],
            "cursor": { "next": null }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let txs: Vec<_> = client(&server)
        .transactions()
        .list(start, end)
        .try_collect()
        .await
        .unwrap();
    let ids: Vec<_> = txs.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, ["trans_1", "trans_2", "trans_3"]);

    let t = &txs[0];
    assert_eq!(t.account, "acc_1111111111111111111111111");
    assert_eq!(t.amount, dec("-12.34"));
    assert_eq!(t.amount_cents(), Some(-1234));
    assert_eq!(t.kind, TransactionType::Eftpos);
    assert_eq!(t.merchant.as_ref().unwrap().name, "Countdown");
    let cat = t.category.as_ref().unwrap();
    assert_eq!(cat.name, "Supermarkets and grocery stores");
    assert_eq!(cat.groups["personal_finance"].name, "Food");
    let meta = t.meta.as_ref().unwrap();
    assert_eq!(meta.particulars.as_deref(), Some("PARTIC"));
    assert_eq!(meta.code.as_deref(), Some("CODE"));
    assert_eq!(meta.reference.as_deref(), Some("REF"));
    assert_eq!(meta.other_account.as_deref(), Some("12-3456-7890123-00"));
}

#[tokio::test]
async fn transaction_stream_surfaces_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/transactions"))
        .and(query_param_is_missing("cursor"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "items": [fixture("transaction.json")],
            "cursor": { "next": "c2" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/transactions"))
        .and(query_param("cursor", "c2"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;

    let akahu = client(&server);
    let mut stream = Box::pin(akahu.transactions().list(Utc::now(), Utc::now()));
    assert!(stream.try_next().await.unwrap().is_some());
    let err = stream.try_next().await.unwrap_err();
    assert!(matches!(err, Error::Api { status: 500, ref body } if body == "boom"));
    assert!(err.is_retryable());
}

#[tokio::test]
async fn account_transactions_and_pending() {
    let server = MockServer::start().await;
    let acc = "acc_1111111111111111111111111";
    Mock::given(method("GET"))
        .and(path(format!("/v1/accounts/{acc}/transactions")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "items": [fixture("transaction.json")],
            "cursor": { "next": null }
        })))
        .expect(1)
        .mount(&server)
        .await;
    let pending = json!({
        "success": true,
        "items": [{
            "_account": acc,
            "_user": "user_1",
            "_connection": "conn_1",
            "updated_at": "2026-12-02T00:00:00.000Z",
            "date": "2026-12-02T00:00:00.000Z",
            "description": "PENDING UBER",
            "amount": -23.5,
            "type": "CREDIT CARD"
        }]
    });
    Mock::given(method("GET"))
        .and(path("/v1/transactions/pending"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pending.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/accounts/{acc}/transactions/pending")))
        .respond_with(ResponseTemplate::new(200).set_body_json(pending))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/transactions/trans_1111111111111111111111111"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "success": true, "item": fixture("transaction.json") })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let akahu = client(&server);
    let txs: Vec<_> = akahu
        .accounts()
        .transactions(acc)
        .list(Utc::now(), Utc::now())
        .try_collect()
        .await
        .unwrap();
    assert_eq!(txs.len(), 1);

    let all_pending = akahu.transactions().pending().await.unwrap();
    assert_eq!(all_pending[0].kind, TransactionType::CreditCard);
    assert_eq!(all_pending[0].amount_cents(), Some(-2350));

    let acc_pending = akahu.accounts().transactions(acc).pending().await.unwrap();
    assert_eq!(acc_pending.len(), 1);

    let one = akahu
        .transactions()
        .get("trans_1111111111111111111111111")
        .await
        .unwrap();
    assert_eq!(one.description, "COUNTDOWN PONSONBY");
}

#[tokio::test]
async fn refresh_all_and_account() {
    let server = MockServer::start().await;
    let (bearer, id) = user_auth();
    Mock::given(method("POST"))
        .and(path("/v1/refresh"))
        .and(bearer)
        .and(id)
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/refresh/acc_1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .expect(1)
        .mount(&server)
        .await;

    let akahu = client(&server);
    akahu.refresh().all().await.unwrap();
    akahu.refresh().account("acc_1").await.unwrap();
}

#[tokio::test]
async fn per_call_user_token_overrides_default() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/refresh"))
        .and(header("authorization", "Bearer other_user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .expect(1)
        .mount(&server)
        .await;

    client(&server)
        .with_user_token("other_user")
        .refresh()
        .all()
        .await
        .unwrap();
}

#[tokio::test]
async fn missing_user_token_is_config_error() {
    let akahu = Client::builder(APP)
        .base_url("http://127.0.0.1:9/v1")
        .build()
        .unwrap();
    let err = akahu.accounts().list().await.unwrap_err();
    assert!(matches!(err, Error::Config(_)), "{err:?}");
}

#[tokio::test]
async fn oauth_authorize_url() {
    let akahu = Client::builder(APP).app_secret(SECRET).build().unwrap();
    let url = akahu
        .authorize_url(
            "https://mayhem.test/akahu/callback",
            &[Scope::EnduringConsent],
            Some("csrf state"),
        )
        .unwrap();
    let parsed = url::Url::parse(&url).unwrap();
    assert_eq!(parsed.host_str(), Some("oauth.akahu.nz"));
    let q: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], APP);
    assert_eq!(q["redirect_uri"], "https://mayhem.test/akahu/callback");
    assert_eq!(q["scope"], "ENDURING_CONSENT");
    assert_eq!(q["state"], "csrf state");

    let no_secret = Client::builder(APP).build().unwrap();
    assert!(matches!(
        no_secret.authorize_url("https://x.test", &[], None),
        Err(Error::Config(_))
    ));
}

#[tokio::test]
async fn oauth_exchange_code_and_revoke() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/token"))
        .and(body_json(json!({
            "grant_type": "authorization_code",
            "code": "code_123",
            "redirect_uri": "https://mayhem.test/cb",
            "client_id": APP,
            "client_secret": SECRET
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "access_token": "user_token_new",
            "token_type": "bearer",
            "scope": "ENDURING_CONSENT ACCOUNTS"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/v1/token"))
        .and(header("authorization", "Bearer user_token_new"))
        .and(header("x-akahu-id", APP))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .expect(1)
        .mount(&server)
        .await;

    let akahu = Client::builder(APP)
        .app_secret(SECRET)
        .base_url(format!("{}/v1", server.uri()))
        .build()
        .unwrap();
    let token = akahu
        .exchange_code("code_123", "https://mayhem.test/cb")
        .await
        .unwrap();
    assert_eq!(token.access_token, "user_token_new");
    assert_eq!(token.scope.as_deref(), Some("ENDURING_CONSENT ACCOUNTS"));

    akahu
        .with_user_token(&token.access_token)
        .revoke()
        .await
        .unwrap();
}

#[tokio::test]
async fn oauth_exchange_error_maps_to_auth() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/token"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({ "success": false, "error": "invalid_grant" })),
        )
        .mount(&server)
        .await;
    let err = client(&server)
        .exchange_code("bad", "https://x.test")
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Unauthorized { ref message } if message == "invalid_grant"),
        "{err:?}"
    );
}

#[tokio::test]
async fn webhooks_list_subscribe_unsubscribe() {
    let server = MockServer::start().await;
    let (bearer, id) = user_auth();
    Mock::given(method("GET"))
        .and(path("/v1/webhooks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "items": [{
                "_id": "hook_1",
                "type": "TRANSACTION",
                "state": "user-42",
                "url": "https://mayhem.test/webhooks/akahu",
                "created_at": "2026-11-01T00:00:00.000Z",
                "updated_at": "2026-11-01T00:00:00.000Z",
                "last_called_at": "2026-12-01T00:00:00.000Z"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/webhooks"))
        .and(bearer)
        .and(id)
        .and(body_json(
            json!({ "webhook_type": "TRANSACTION", "state": "user-42" }),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "success": true, "item_id": "hook_2" })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/v1/webhooks/hook_2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .expect(1)
        .mount(&server)
        .await;

    let akahu = client(&server);
    let hooks = akahu.webhooks().list().await.unwrap();
    assert_eq!(hooks[0].kind, WebhookType::Transaction);
    assert_eq!(hooks[0].state.as_deref(), Some("user-42"));

    let id = akahu
        .webhooks()
        .subscribe(WebhookType::Transaction, Some("user-42"))
        .await
        .unwrap();
    assert_eq!(id, "hook_2");
    akahu.webhooks().unsubscribe(&id).await.unwrap();
}

#[tokio::test]
async fn error_mapping() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts/missing"))
        .respond_with(
            ResponseTemplate::new(404)
                .set_body_json(json!({ "success": false, "message": "Account not found" })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("retry-after", "7")
                .set_body_json(json!({ "success": false, "message": "slow down" })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/me"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({ "success": false, "message": "Unauthorized" })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/refresh"))
        .respond_with(ResponseTemplate::new(400).set_body_string("{\"success\":false}"))
        .mount(&server)
        .await;

    let akahu = client(&server);

    let err = akahu.accounts().get("missing").await.unwrap_err();
    assert!(matches!(err, Error::NotFound { ref message } if message == "Account not found"));

    let err = akahu.accounts().list().await.unwrap_err();
    assert!(matches!(
        err,
        Error::RateLimited { retry_after: Some(d) } if d == Duration::from_secs(7)
    ));
    assert!(err.is_retryable());

    let err = akahu.me().await.unwrap_err();
    assert!(matches!(err, Error::Unauthorized { .. }));
    assert!(!err.is_retryable());

    let err = akahu.refresh().all().await.unwrap_err();
    assert!(matches!(err, Error::Api { status: 400, .. }));
}

#[tokio::test]
async fn transport_error() {
    // Nothing listens on port 9 (discard) on test machines.
    let akahu = Client::builder(APP)
        .user_token(USER)
        .base_url("http://127.0.0.1:9/v1")
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let err = akahu.me().await.unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
}

#[test]
fn decimal_amounts_are_exact() {
    for (raw, want) in [
        ("-12.34", "-12.34"),
        ("0.1", "0.1"),
        ("1e2", "100"),
        ("\"5.05\"", "5.05"),
    ] {
        let v: Value = serde_json::from_str(&format!(
            r#"{{"_account":"a","date":"2026-01-01T00:00:00Z","description":"d","amount":{raw},"type":"DEBIT"}}"#
        ))
        .unwrap();
        let p: akahu::PendingTransaction = serde_json::from_value(v).unwrap();
        assert_eq!(p.amount, dec(want), "{raw}");
    }
    assert_eq!(akahu::to_cents(dec("0.005")), Some(1));
    assert_eq!(akahu::to_cents(dec("-0.005")), Some(-1));
    assert_eq!(akahu::to_cents(dec("19.99")), Some(1999));
}

#[test]
fn amounts_decode_when_serde_json_arbitrary_precision_is_on() {
    // What `deserialize_any` sees for a number once any crate in the build enables the feature.
    let exact = |digits: &str| json!({ "$serde_json::private::Number": digits });
    let balance: akahu::Balance = serde_json::from_value(json!({
        "currency": "NZD",
        "current": exact("-446332.83"),
        "available": exact("12.5"),
    }))
    .unwrap();

    assert_eq!(balance.current, dec("-446332.83"));
    assert_eq!(balance.available, Some(dec("12.5")));
    assert_eq!(balance.limit, None);

    let other_map = serde_json::from_value::<akahu::Balance>(json!({ "current": { "amount": 1 } }));
    assert!(other_map.is_err());
}

#[tokio::test]
async fn account_meta_carries_loan_details_and_connection_type() {
    let server = MockServer::start().await;
    let mut loan = fixture("account.json");
    loan["type"] = json!("LOAN");
    loan["connection"]["connection_type"] = json!("official");
    loan["meta"] = json!({
        "holder": "A Baker",
        "has_unlisted_holders": true,
        "loan_details": {
            "purpose": "HOME",
            "type": "TABLE",
            "interest": { "rate": 6.49, "type": "FIXED", "expires_at": "2027-03-01T00:00:00Z" },
            "is_interest_only": false,
            "term": { "years": 30 },
            "matures_at": "2050-03-01T00:00:00Z",
            "initial_principal": 650000,
            "repayment": { "frequency": "MONTHLY", "next_date": "2026-12-15T00:00:00Z", "next_amount": 3912.55 }
        }
    });
    Mock::given(method("GET"))
        .and(path("/v1/accounts"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "success": true, "items": [loan] })),
        )
        .mount(&server)
        .await;

    let account = &client(&server).accounts().list().await.unwrap()[0];
    assert_eq!(
        account.connection.connection_type,
        Some(akahu::ConnectionType::Official)
    );

    let meta = account.meta.as_ref().unwrap();
    assert_eq!(meta.holder.as_deref(), Some("A Baker"));
    assert_eq!(meta.has_unlisted_holders, Some(true));

    let details = meta.loan_details.as_ref().unwrap();
    assert_eq!(details.purpose.as_deref(), Some("HOME"));
    assert_eq!(details.kind.as_deref(), Some("TABLE"));
    assert_eq!(details.initial_principal, Some(dec("650000")));
    assert_eq!(details.term, Some(json!({ "years": 30 })));
    assert_eq!(
        details.matures_at,
        Some(Utc.with_ymd_and_hms(2050, 3, 1, 0, 0, 0).unwrap())
    );

    let interest = details.interest.as_ref().unwrap();
    assert_eq!(interest.rate, Some(dec("6.49")));
    assert_eq!(interest.kind.as_deref(), Some("FIXED"));

    let repayment = details.repayment.as_ref().unwrap();
    assert_eq!(repayment.frequency.as_deref(), Some("MONTHLY"));
    assert_eq!(repayment.next_amount, Some(dec("3912.55")));
}

#[tokio::test]
async fn unreadable_meta_never_fails_the_account() {
    let server = MockServer::start().await;
    let mut odd = fixture("account.json");
    odd["connection"]["connection_type"] = json!("carrier pigeon");
    odd["meta"] = json!({
        "holder": "A Baker",
        "loan_details": { "interest": { "rate": "not a number" }, "matures_at": "someday" },
        "payment_details": "see branch"
    });
    let mut broken = fixture("credit_card.json");
    broken["meta"] = json!("unexpected");
    Mock::given(method("GET"))
        .and(path("/v1/accounts"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "success": true, "items": [odd, broken] })),
        )
        .mount(&server)
        .await;

    let accounts = client(&server).accounts().list().await.unwrap();
    assert_eq!(
        accounts[0].connection.connection_type,
        Some(akahu::ConnectionType::Other("carrier pigeon".into()))
    );
    let meta = accounts[0].meta.as_ref().unwrap();
    assert_eq!(meta.holder.as_deref(), Some("A Baker"));
    assert_eq!(meta.payment_details, None);
    let details = meta.loan_details.as_ref().unwrap();
    assert_eq!(details.interest, None);
    assert_eq!(details.matures_at, None);
    assert_eq!(accounts[1].meta, None);
}

#[test]
fn loan_amounts_decode_when_serde_json_arbitrary_precision_is_on() {
    let exact = |digits: &str| json!({ "$serde_json::private::Number": digits });
    let meta: akahu::AccountMeta = serde_json::from_value(json!({
        "loan_details": {
            "interest": { "rate": exact("6.49") },
            "initial_principal": exact("650000.00"),
        }
    }))
    .unwrap();

    let details = meta.loan_details.unwrap();
    assert_eq!(details.interest.unwrap().rate, Some(dec("6.49")));
    assert_eq!(details.initial_principal, Some(dec("650000.00")));
}

#[tokio::test]
async fn oversized_responses_are_refused() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "success": true, "items": [fixture("account.json")] })),
        )
        .mount(&server)
        .await;

    let small = Client::builder(APP)
        .user_token(USER)
        .base_url(format!("{}/v1", server.uri()))
        .max_response_bytes(64)
        .build()
        .unwrap();
    assert!(matches!(
        small.accounts().list().await,
        Err(Error::ResponseTooLarge { limit: 64 })
    ));

    assert_eq!(client(&server).accounts().list().await.unwrap().len(), 1);
}

#[tokio::test]
async fn forbidden_is_not_unauthorized() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/transactions/pending"))
        .respond_with(
            ResponseTemplate::new(403)
                .set_body_json(json!({ "success": false, "message": "Forbidden" })),
        )
        .mount(&server)
        .await;

    let err = client(&server).transactions().pending().await.unwrap_err();

    assert!(matches!(err, Error::Forbidden { ref message } if message == "Forbidden"));
    assert!(!err.is_retryable());
}

#[tokio::test]
async fn retry_after_may_be_an_http_date() {
    let server = MockServer::start().await;
    let at = Utc::now() + akahu::chrono::Duration::seconds(30);
    Mock::given(method("GET"))
        .and(path("/v1/accounts"))
        .respond_with(
            ResponseTemplate::new(429).insert_header("retry-after", at.to_rfc2822().as_str()),
        )
        .mount(&server)
        .await;

    let err = client(&server).accounts().list().await.unwrap_err();

    let Error::RateLimited {
        retry_after: Some(wait),
    } = err
    else {
        panic!("expected a rate limit, got {err:?}");
    };
    assert!(
        wait > Duration::from_secs(25) && wait <= Duration::from_secs(30),
        "{wait:?}"
    );
}

#[tokio::test]
async fn transactions_by_ids() {
    let server = MockServer::start().await;
    let (bearer, id) = user_auth();
    Mock::given(method("POST"))
        .and(path("/v1/transactions/ids"))
        .and(bearer)
        .and(id)
        .and(body_json(json!(["trans_1", "trans_2"])))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "items": [fixture("transaction.json")],
        })))
        .expect(1)
        .mount(&server)
        .await;

    let akahu = client(&server);
    let txs = akahu
        .transactions()
        .by_ids(&["trans_1", "trans_2"])
        .await
        .unwrap();
    let none = akahu.transactions().by_ids(&[] as &[&str]).await.unwrap();

    assert_eq!(txs.len(), 1);
    assert!(none.is_empty());
}

#[test]
fn foreign_currency_conversion_decodes_and_bad_meta_is_dropped() {
    let mut tx = fixture("transaction.json");
    tx["meta"] = json!({
        "card_suffix": "1234",
        "conversion": { "amount": -20.5, "currency": "AUD", "rate": 1.0921 },
    });
    let tx: akahu::Transaction = serde_json::from_value(tx).unwrap();
    let conversion = tx.meta.unwrap().conversion.unwrap();
    assert_eq!(conversion.amount, dec("-20.5"));
    assert_eq!(conversion.currency, "AUD");
    assert_eq!(conversion.rate, dec("1.0921"));

    let mut tx = fixture("transaction.json");
    tx["meta"] = json!("not an object");
    let tx: akahu::Transaction = serde_json::from_value(tx).unwrap();
    assert!(tx.meta.is_none());
}

fn retrying(server: &MockServer) -> Client {
    Client::builder(APP)
        .user_token(USER)
        .base_url(format!("{}/v1", server.uri()))
        .retry(akahu::RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(20),
        })
        .build()
        .unwrap()
}

#[tokio::test]
async fn reads_are_retried_after_a_rate_limit() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts"))
        .respond_with(ResponseTemplate::new(429))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "success": true, "items": [] })),
        )
        .mount(&server)
        .await;

    let accounts = retrying(&server).accounts().list().await.unwrap();

    assert!(accounts.is_empty());
}

#[tokio::test]
async fn retries_stop_after_max_attempts() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/me"))
        .respond_with(ResponseTemplate::new(503))
        .expect(3)
        .mount(&server)
        .await;

    let err = retrying(&server).me().await.unwrap_err();

    assert!(matches!(err, Error::Api { status: 503, .. }));
}

#[tokio::test]
async fn a_long_retry_after_is_returned_not_slept() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/me"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "120"))
        .expect(1)
        .mount(&server)
        .await;

    let err = retrying(&server).me().await.unwrap_err();

    assert!(matches!(err, Error::RateLimited { .. }));
}

#[tokio::test]
async fn writes_and_client_errors_are_never_retried() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/refresh"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/transactions/pending"))
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&server)
        .await;

    let akahu = retrying(&server);

    assert!(akahu.refresh().all().await.is_err());
    assert!(akahu.transactions().pending().await.is_err());
}

#[derive(Default)]
struct CountingThrottle {
    acquired: std::sync::atomic::AtomicUsize,
    limited: std::sync::Mutex<Vec<Option<Duration>>>,
}

impl akahu::Throttle for CountingThrottle {
    fn acquire(&self) -> akahu::futures_util::future::BoxFuture<'_, ()> {
        self.acquired
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async {})
    }

    fn rate_limited(&self, retry_after: Option<Duration>) {
        self.limited.lock().unwrap().push(retry_after);
    }
}

#[tokio::test]
async fn the_throttle_sees_every_attempt_and_every_rate_limit() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "success": true, "items": [] })),
        )
        .mount(&server)
        .await;
    let throttle = std::sync::Arc::new(CountingThrottle::default());
    let akahu = Client::builder(APP)
        .user_token(USER)
        .base_url(format!("{}/v1", server.uri()))
        .retry(akahu::RetryPolicy::default())
        .throttle(throttle.clone())
        .build()
        .unwrap();

    akahu.accounts().list().await.unwrap();

    assert_eq!(
        throttle.acquired.load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    assert_eq!(
        *throttle.limited.lock().unwrap(),
        vec![Some(Duration::ZERO)]
    );
}
