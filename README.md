# akahu-rs

Async Rust SDK for the [Akahu](https://developers.akahu.nz) NZ open banking API.
It's built on `reqwest`, `serde`, `thiserror` and `tokio`, and uses `rust_decimal` for money.

It isn't on crates.io, so add it as a git dependency pinned to a commit:

```toml
[dependencies]
akahu = { git = "https://github.com/justashton/akahu-rs.git", rev = "<commit>" }
```

## Client

```rust
let akahu = akahu::Client::builder("app_token_...")
    .app_secret("app_secret_...")      // OAuth, webhook verification
    .user_token("user_token_...")      // optional default user token
    // .base_url("http://localhost:8080/v1")   // e.g. a mock server
    // .max_response_bytes(8 * 1024 * 1024)    // the default; bigger bodies are refused
    .build()?;

// Per-user handle (cheap: shares the connection pool)
let user = akahu.with_user_token(&token_from_db);
```

`Client` is `Clone + Send + Sync`. Build one at startup and share it.

## OAuth

```rust
use akahu::Scope;

let url = akahu.authorize_url("https://app.test/akahu/callback", &[Scope::EnduringConsent], Some(&csrf_state))?;
// ...redirect the user, then on callback (within 60s):
let token = akahu.exchange_code(&code, "https://app.test/akahu/callback").await?;
// later
akahu.with_user_token(&token.access_token).revoke().await?;
```

## Accounts, transactions and refresh

```rust
use akahu::chrono::{Duration, Utc};
use akahu::futures_util::TryStreamExt;

let me = user.me().await?;
let accounts = user.accounts().list().await?;
let account = user.accounts().get("acc_...").await?;

// Settled transactions in (start, end], following Akahu's cursor across pages.
let end = Utc::now();
let txs: Vec<akahu::Transaction> = user
    .transactions()
    .list(end - Duration::days(30), end)
    .try_collect()
    .await?;

// One page at a time, if you want to persist the cursor yourself
let page = user.transactions().list_page(start, end, None).await?;   // page.next_cursor

let pending = user.transactions().pending().await?;

// Exactly these ids, such as a webhook's new_transaction_ids
let txs = user.transactions().by_ids(&["trans_..."]).await?;

// Per account
let acc_txs = user.accounts().transactions("acc_...").list(start, end);
let acc_pending = user.accounts().transactions("acc_...").pending().await?;

user.refresh().all().await?;
user.refresh().account("acc_...").await?;
```

Amounts are `rust_decimal::Decimal`. They're parsed exactly from Akahu's JSON numbers, so `-12.34` stays `-12.34`.
To get integer cents, call `tx.amount_cents()` or `akahu::to_cents(decimal)`. Both round half away from zero and return `Option<i64>`.

Enums (`AccountType`, `TransactionType`, `ConnectionType`, `WebhookType`, …) have an `Other(String)` fallback, so a new value from Akahu won't break deserialisation.

`account.connection.connection_type` says whether the institution is reached through its official open-banking API or Akahu's classic integration.

`account.meta` carries what Akahu calls loosely specified extras: the holder name, payment details for accounts like KiwiSaver, investment breakdowns, and `loan_details` (purpose, interest rate and type, interest-only period, term, maturity, initial principal and next repayment).
Every field is optional, and a part Akahu sends in an unexpected shape becomes `None` instead of failing the account.

## Webhooks

```rust
use akahu::{WebhookType, WebhookPayload};
use akahu::webhooks::SignatureVerifier;

let id = user.webhooks().subscribe(WebhookType::Transaction, Some(&user_id)).await?;
user.webhooks().unsubscribe(&id).await?;

// In your handler: build the verifier once and reuse it, because it caches signing keys.
let verifier = SignatureVerifier::new(akahu.clone());     // client needs app_secret
let event = verifier.verify_headers(&raw_body, &headers).await?;   // or .verify(body, sig, key_id)
match event.payload {
    WebhookPayload::TransactionDefaultUpdate { item_id, new_transaction_ids, .. } => { /* ... */ }
    WebhookPayload::TokenDelete { item_id } => { /* user revoked access */ }
    _ => {}
}
```

Verification checks the RSA-SHA256 (PKCS#1 v1.5) signature in `X-Akahu-Signature` against the raw body.
It fetches the key named in `X-Akahu-Signing-Key` from `GET /keys/{id}` with app Basic auth and caches it.
The default cache is in-memory with a 12h TTL, and it drops old keys when the key id changes.
To share keys across processes, implement `webhooks::SigningKeyCache` (Redis, DB) and pass it to `SignatureVerifier::with_cache`.

### Hardening the webhook route

`SignatureVerifier` looks up unknown key ids on demand, so it bounds the work that forged deliveries can cause:
- It rejects malformed key ids before making any request.
- It shares one `/keys` fetch between deliveries signed with the same key id.
- It runs at most 4 fetches and tracks at most 16 key ids at once.
- It times out each fetch after 4 seconds.
- It remembers key ids Akahu rejected for 5 minutes.

When those limits are hit, `verify` returns `Error::WebhookKeyLookupBusy`, which is retryable. Keys already in the cache are never blocked.
The SDK can't tell a forged unknown key id from a genuinely new one without asking Akahu.
That means a sustained flood of forged key ids can still delay verifying deliveries signed with a newly rotated key until the flood stops.
To protect against that, rate-limit the webhook route by source IP before calling the verifier.

How to respond to Akahu, depending on what `verify` returns:

| Result | Respond with |
|---|---|
| `Ok(event)` | 200, then process the event asynchronously. Akahu expects a reply within 5 seconds. |
| `err.is_retryable()` is true | 503. Akahu retries for up to a day. |
| `Error::WebhookVerification` | 401. Don't process it. |

`WebhookEvent::from_slice` parses a body *without* verifying it. Use it only for bodies you've already verified.

## Errors

`akahu::Error`:

| Variant | When |
|---|---|
| `Unauthorized { message }` | 401. The token or app credentials were rejected, or consent was revoked |
| `Forbidden { message }` | 403. Valid credentials without the scope for this request (for example transactions) |
| `RateLimited { retry_after }` | 429. `retry_after` comes from the `Retry-After` header (seconds or an HTTP date) |
| `NotFound { message }` | 404 |
| `Api { status, body }` | Any other non-2xx response |
| `Transport(reqwest::Error)` | Network, TLS or timeout errors |
| `Decode` | A 2xx response with an unexpected shape |
| `ResponseTooLarge { limit }` | The body exceeded `max_response_bytes` |
| `Config` | Missing user token or app secret |
| `WebhookVerification` | Bad signature, unknown or expired key, or a malformed body |
| `WebhookKeyLookupBusy` | Too many signing-key lookups are in progress. Retryable |

`err.is_retryable()` is true for rate limits, 5xx responses, transport errors and `WebhookKeyLookupBusy`.

## Retries and rate limits

Retries are off by default. `ClientBuilder::retry(RetryPolicy { .. })` retries read requests (`GET`, and `transactions().by_ids`) on a 429, 5xx or transport error, with exponential backoff and full jitter. A `Retry-After` longer than `max_delay` is returned as `Error::RateLimited` instead of slept on, so a job can reschedule itself. Writes such as `refresh` are never retried.

`ClientBuilder::throttle(Arc<dyn Throttle>)` sends every attempt through your own limiter first (`acquire`), and reports each 429 to it (`rate_limited`), so one budget can be shared across workers.

## Development

```sh
cargo test                          # wiremock fixtures for every endpoint, pagination, webhook signatures
cargo clippy --all-targets -- -D warnings
AKAHU_APP_TOKEN=... AKAHU_USER_TOKEN=... cargo run --example smoke
```

Test RSA keys in `tests/fixtures/*.pem` are throwaway keys generated for the test suite.
