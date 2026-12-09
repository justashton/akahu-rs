//! Async Rust SDK for the [Akahu](https://developers.akahu.nz) NZ open banking API.
//!
//! ```no_run
//! use futures_util::TryStreamExt;
//!
//! # async fn run() -> akahu::Result<()> {
//! let akahu = akahu::Client::builder(std::env::var("AKAHU_APP_TOKEN").unwrap())
//!     .user_token(std::env::var("AKAHU_USER_TOKEN").unwrap())
//!     .build()?;
//!
//! for account in akahu.accounts().list().await? {
//!     println!("{} {:?}", account.name, account.balance.map(|b| b.current));
//! }
//!
//! let end = chrono::Utc::now();
//! let start = end - chrono::Duration::days(30);
//! let txs: Vec<_> = akahu.transactions().list(start, end).try_collect().await?;
//! # Ok(()) }
//! ```

mod client;
mod error;
pub mod models;
mod resources;
mod retry;
pub mod webhooks;

pub use client::{
    Client, ClientBuilder, DEFAULT_BASE_URL, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_OAUTH_URL,
};
pub use error::{Error, Result};
pub use models::{
    Account, AccountMeta, AccountStatus, AccountType, Balance, Category, CategoryGroup, Connection,
    ConnectionType, Conversion, LoanDetails, LoanInterest, LoanRepayment, Merchant, Page,
    PaymentDetails, PendingTransaction, Refreshed, Transaction, TransactionMeta, TransactionType,
    User, to_cents,
};
pub use resources::{Accounts, Refresh, Scope, TokenResponse, Transactions};
pub use retry::{RetryPolicy, Throttle};
pub use webhooks::{SignatureVerifier, WebhookEvent, WebhookPayload, WebhookType, Webhooks};

// Re-exported so callers don't need matching versions of these crates.
pub use chrono;
pub use futures_util;
pub use rust_decimal;
