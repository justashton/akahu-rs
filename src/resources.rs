use std::collections::VecDeque;

use chrono::{DateTime, SecondsFormat, Utc};
use futures_util::Stream;
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::client::{Auth, Body, Client};
use crate::error::{Error, Result};
use crate::models::{
    Account, ItemEnvelope, ItemsEnvelope, Page, PageEnvelope, PendingTransaction, Transaction, User,
};

fn iso(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

// ---------------------------------------------------------------- me

impl Client {
    /// `GET /me` — the user who owns the current user token.
    pub async fn me(&self) -> Result<User> {
        let env: ItemEnvelope<User> = self.get(&["me"], &[]).await?;
        Ok(env.item)
    }

    pub fn accounts(&self) -> Accounts<'_> {
        Accounts { client: self }
    }

    pub fn transactions(&self) -> Transactions<'_> {
        Transactions {
            client: self,
            account: None,
        }
    }

    pub fn refresh(&self) -> Refresh<'_> {
        Refresh { client: self }
    }
}

// ---------------------------------------------------------------- accounts

/// `/accounts` endpoints.
#[derive(Debug, Clone, Copy)]
pub struct Accounts<'a> {
    client: &'a Client,
}

impl<'a> Accounts<'a> {
    /// `GET /accounts`
    pub async fn list(&self) -> Result<Vec<Account>> {
        let env: ItemsEnvelope<Account> = self.client.get(&["accounts"], &[]).await?;
        Ok(env.items)
    }

    /// `GET /accounts/{id}`
    pub async fn get(&self, id: &str) -> Result<Account> {
        let env: ItemEnvelope<Account> = self.client.get(&["accounts", id], &[]).await?;
        Ok(env.item)
    }

    /// Transactions scoped to one account (`/accounts/{id}/transactions...`).
    pub fn transactions(&self, account_id: &'a str) -> Transactions<'a> {
        Transactions {
            client: self.client,
            account: Some(account_id),
        }
    }
}

// ---------------------------------------------------------------- transactions

/// `/transactions` endpoints, optionally scoped to a single account.
#[derive(Debug, Clone, Copy)]
pub struct Transactions<'a> {
    client: &'a Client,
    account: Option<&'a str>,
}

impl Transactions<'_> {
    fn segments<'s>(&'s self, tail: &[&'s str]) -> Vec<&'s str> {
        let mut segs = match self.account {
            Some(id) => vec!["accounts", id],
            None => vec![],
        };
        segs.push("transactions");
        segs.extend_from_slice(tail);
        segs
    }

    /// Fetch one page of settled transactions in `(start, end]`.
    pub async fn list_page(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        cursor: Option<&str>,
    ) -> Result<Page<Transaction>> {
        let mut query = vec![("start", iso(start)), ("end", iso(end))];
        if let Some(c) = cursor {
            query.push(("cursor", c.to_owned()));
        }
        let env: PageEnvelope<Transaction> = self.client.get(&self.segments(&[]), &query).await?;
        Ok(env.into())
    }

    /// All settled transactions with `start < date <= end`, following
    /// Akahu's cursor across pages. The stream ends after the first error.
    ///
    /// The returned stream owns a clone of the client, so it is `'static`.
    pub fn list(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> impl Stream<Item = Result<Transaction>> + Send + 'static {
        struct State {
            client: Client,
            account: Option<String>,
            start: DateTime<Utc>,
            end: DateTime<Utc>,
            cursor: Option<String>,
            buf: VecDeque<Transaction>,
            done: bool,
        }

        let state = State {
            client: self.client.clone(),
            account: self.account.map(str::to_owned),
            start,
            end,
            cursor: None,
            buf: VecDeque::new(),
            done: false,
        };

        futures_util::stream::try_unfold(state, |mut st| async move {
            loop {
                if let Some(tx) = st.buf.pop_front() {
                    return Ok(Some((tx, st)));
                }
                if st.done {
                    return Ok(None);
                }
                let txs = Transactions {
                    client: &st.client,
                    account: st.account.as_deref(),
                };
                let page = txs
                    .list_page(st.start, st.end, st.cursor.as_deref())
                    .await?;
                st.done = page.next_cursor.is_none() || page.items.is_empty();
                st.cursor = page.next_cursor;
                st.buf.extend(page.items);
            }
        })
    }

    /// `GET /transactions/pending` (or the per-account equivalent).
    pub async fn pending(&self) -> Result<Vec<PendingTransaction>> {
        let env: ItemsEnvelope<PendingTransaction> =
            self.client.get(&self.segments(&["pending"]), &[]).await?;
        Ok(env.items)
    }

    /// `GET /transactions/{id}`
    pub async fn get(&self, id: &str) -> Result<Transaction> {
        let env: ItemEnvelope<Transaction> = self.client.get(&["transactions", id], &[]).await?;
        Ok(env.item)
    }

    /// `POST /transactions/ids`: the settled transactions with these ids, such as
    /// a webhook's `new_transaction_ids`. Ids Akahu no longer has are left out.
    pub async fn by_ids(&self, ids: &[impl AsRef<str>]) -> Result<Vec<Transaction>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<&str> = ids.iter().map(AsRef::as_ref).collect();
        let env: ItemsEnvelope<Transaction> = self
            .client
            .post_read(&["transactions", "ids"], Body::json(&ids)?)
            .await?;
        Ok(env.items)
    }
}

// ---------------------------------------------------------------- refresh

/// `POST /refresh` — ask Akahu to re-fetch data from the bank. Data arrives
/// asynchronously (subscribe to webhooks to hear about it).
#[derive(Debug, Clone, Copy)]
pub struct Refresh<'a> {
    client: &'a Client,
}

impl Refresh<'_> {
    /// Refresh every account the user has connected.
    pub async fn all(&self) -> Result<()> {
        let _: serde::de::IgnoredAny = self.client.post(&["refresh"], Body::Empty).await?;
        Ok(())
    }

    /// Refresh one account (or connection) by id.
    pub async fn account(&self, id: &str) -> Result<()> {
        let _: serde::de::IgnoredAny = self.client.post(&["refresh", id], Body::Empty).await?;
        Ok(())
    }
}

// ---------------------------------------------------------------- oauth

/// OAuth scope requested on the consent screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    EnduringConsent,
    OneOff,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::EnduringConsent => "ENDURING_CONSENT",
            Scope::OneOff => "ONEOFF",
        }
    }
}

/// Response from `POST /token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub token_type: Option<String>,
    /// Space-separated scopes that were granted.
    #[serde(default)]
    pub scope: Option<String>,
}

impl Client {
    /// URL to send the user to for consent. `state` should be a random,
    /// per-request value you check on the redirect back.
    pub fn authorize_url(
        &self,
        redirect_uri: &str,
        scopes: &[Scope],
        state: Option<&str>,
    ) -> Result<String> {
        if self.app_secret().is_none() {
            return Err(Error::Config(
                "OAuth requires an app secret (personal apps use a static user token)".into(),
            ));
        }
        let scope = scopes
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let mut url = self.oauth_url().clone();
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", self.app_token())
                .append_pair("redirect_uri", redirect_uri);
            if !scope.is_empty() {
                q.append_pair("scope", &scope);
            }
            if let Some(state) = state {
                q.append_pair("state", state);
            }
        }
        Ok(url.into())
    }

    /// Exchange the `code` from the OAuth redirect for a user access token.
    /// Must happen within 60 seconds of the redirect.
    pub async fn exchange_code(&self, code: &str, redirect_uri: &str) -> Result<TokenResponse> {
        let secret = self
            .app_secret()
            .ok_or_else(|| Error::Config("OAuth code exchange requires an app secret".into()))?;
        #[derive(Serialize)]
        struct Req<'a> {
            grant_type: &'a str,
            code: &'a str,
            redirect_uri: &'a str,
            client_id: &'a str,
            client_secret: &'a str,
        }
        let body = Body::json(&Req {
            grant_type: "authorization_code",
            code,
            redirect_uri,
            client_id: self.app_token(),
            client_secret: secret,
        })?;
        self.request(Method::POST, &["token"], Auth::None, &[], body)
            .await
    }

    /// Revoke the current user token (`DELETE /token`).
    pub async fn revoke(&self) -> Result<()> {
        self.delete(&["token"]).await
    }
}
