use std::sync::Arc;
use std::time::Duration;

use reqwest::{Method, Response, StatusCode, header};
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::Url;

use crate::error::{Error, Result};
use crate::retry::{RetryPolicy, Throttle};

/// Default Akahu API base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.akahu.io/v1";
/// Default Akahu OAuth consent screen URL.
pub const DEFAULT_OAUTH_URL: &str = "https://oauth.akahu.nz";

/// Default ceiling on a response body (8 MiB), well above a full page of transactions.
pub const DEFAULT_MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_USER_AGENT: &str = concat!("akahu-rs/", env!("CARGO_PKG_VERSION"));

/// Which credentials a request is sent with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Auth {
    /// `Authorization: Bearer <user_token>` + `X-Akahu-Id: <app_token>`.
    User,
    /// `Authorization: Basic base64(app_token:app_secret)`.
    App,
    /// No credentials in headers (e.g. `/token`, which takes them in the body).
    None,
}

#[derive(Clone)]
pub(crate) enum Body {
    Empty,
    /// Pre-serialised JSON.
    Json(Vec<u8>),
}

impl Body {
    pub(crate) fn json<B: Serialize + ?Sized>(value: &B) -> Result<Self> {
        Ok(Body::Json(serde_json::to_vec(value)?))
    }
}

struct Inner {
    http: reqwest::Client,
    app_token: String,
    app_secret: Option<String>,
    base_url: Url,
    oauth_url: Url,
    max_response_bytes: u64,
    retry: Option<RetryPolicy>,
    throttle: Option<Arc<dyn Throttle>>,
}

/// Async Akahu API client.
///
/// Cheap to clone (an `Arc` inside). Use [`Client::with_user_token`] to get a
/// handle scoped to a particular user's access token:
///
/// ```no_run
/// # async fn run() -> akahu::Result<()> {
/// let akahu = akahu::Client::builder("app_token_...")
///     .app_secret("app_secret_...")
///     .build()?;
/// let accounts = akahu.with_user_token("user_token_...").accounts().list().await?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
    user_token: Option<Arc<str>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("app_token", &self.inner.app_token)
            .field(
                "app_secret",
                &self.inner.app_secret.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "user_token",
                &self.user_token.as_ref().map(|_| "<redacted>"),
            )
            .field("base_url", &self.inner.base_url.as_str())
            .finish()
    }
}

/// Builder for [`Client`].
pub struct ClientBuilder {
    app_token: String,
    app_secret: Option<String>,
    user_token: Option<String>,
    base_url: String,
    oauth_url: String,
    timeout: Duration,
    max_response_bytes: u64,
    user_agent: String,
    http: Option<reqwest::Client>,
    retry: Option<RetryPolicy>,
    throttle: Option<Arc<dyn Throttle>>,
}

impl std::fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("app_token", &self.app_token)
            .field(
                "app_secret",
                &self.app_secret.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "user_token",
                &self.user_token.as_ref().map(|_| "<redacted>"),
            )
            .field("base_url", &self.base_url)
            .field("oauth_url", &self.oauth_url)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("retry", &self.retry)
            .field("throttle", &self.throttle.is_some())
            .finish_non_exhaustive()
    }
}

impl ClientBuilder {
    /// App secret. Required for OAuth code exchange, `/keys` (webhook signature
    /// verification) and other app-scoped endpoints.
    pub fn app_secret(mut self, secret: impl Into<String>) -> Self {
        self.app_secret = Some(secret.into());
        self
    }

    /// Default user access token for user-scoped endpoints. Can be overridden
    /// per call with [`Client::with_user_token`].
    pub fn user_token(mut self, token: impl Into<String>) -> Self {
        self.user_token = Some(token.into());
        self
    }

    /// Override the API base URL (e.g. to point at a mock server).
    pub fn base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = url.into();
        self
    }

    /// Override the OAuth consent screen URL.
    pub fn oauth_url(mut self, url: impl Into<String>) -> Self {
        self.oauth_url = url.into();
        self
    }

    /// Total request timeout (default 30s). Ignored when [`Self::http_client`] is set.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Largest response body to read (default [`DEFAULT_MAX_RESPONSE_BYTES`]).
    /// Anything bigger fails with [`Error::ResponseTooLarge`] instead of being
    /// buffered into memory.
    pub fn max_response_bytes(mut self, bytes: u64) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    /// `User-Agent` header. Ignored when [`Self::http_client`] is set.
    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = ua.into();
        self
    }

    /// Retry read requests that fail with a 429, 5xx or transport error. Off by default.
    pub fn retry(mut self, policy: RetryPolicy) -> Self {
        self.retry = Some(policy);
        self
    }

    /// Send every request through `throttle` first, and tell it about 429s.
    pub fn throttle(mut self, throttle: Arc<dyn Throttle>) -> Self {
        self.throttle = Some(throttle);
        self
    }

    /// Bring your own `reqwest::Client` (connection pool, proxy, middleware...).
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http = Some(client);
        self
    }

    pub fn build(self) -> Result<Client> {
        if self.app_token.trim().is_empty() {
            return Err(Error::Config("app token must not be empty".into()));
        }
        let base_url = parse_base(&self.base_url, "base_url")?;
        let oauth_url = Url::parse(&self.oauth_url)
            .map_err(|e| Error::Config(format!("invalid oauth_url: {e}")))?;
        let http = match self.http {
            Some(c) => c,
            None => reqwest::Client::builder()
                .timeout(self.timeout)
                .user_agent(self.user_agent)
                .build()?,
        };
        Ok(Client {
            inner: Arc::new(Inner {
                http,
                app_token: self.app_token,
                app_secret: self.app_secret.filter(|s| !s.is_empty()),
                base_url,
                oauth_url,
                max_response_bytes: self.max_response_bytes,
                retry: self.retry,
                throttle: self.throttle,
            }),
            user_token: self.user_token.filter(|s| !s.is_empty()).map(Arc::from),
        })
    }
}

fn parse_base(raw: &str, what: &str) -> Result<Url> {
    let mut url = Url::parse(raw).map_err(|e| Error::Config(format!("invalid {what}: {e}")))?;
    if url.cannot_be_a_base() {
        return Err(Error::Config(format!("{what} cannot be a base URL")));
    }
    // Normalise so path segments are appended after the existing path.
    let trimmed = url.path().trim_end_matches('/').to_owned();
    url.set_path(&trimmed);
    Ok(url)
}

impl Client {
    /// Start building a client for the given Akahu app token (`app_token_...`).
    pub fn builder(app_token: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            app_token: app_token.into(),
            app_secret: None,
            user_token: None,
            base_url: DEFAULT_BASE_URL.into(),
            oauth_url: DEFAULT_OAUTH_URL.into(),
            timeout: DEFAULT_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            user_agent: DEFAULT_USER_AGENT.into(),
            http: None,
            retry: None,
            throttle: None,
        }
    }

    /// A handle that sends `token` as the user access token. Shares the
    /// connection pool with `self`.
    pub fn with_user_token(&self, token: impl AsRef<str>) -> Client {
        Client {
            inner: Arc::clone(&self.inner),
            user_token: Some(Arc::from(token.as_ref())),
        }
    }

    pub fn app_token(&self) -> &str {
        &self.inner.app_token
    }

    pub(crate) fn app_secret(&self) -> Option<&str> {
        self.inner.app_secret.as_deref()
    }

    pub(crate) fn oauth_url(&self) -> &Url {
        &self.inner.oauth_url
    }

    fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.inner.base_url.clone();
        url.path_segments_mut()
            .expect("base URL validated in build()")
            .pop_if_empty()
            .extend(segments);
        url
    }

    /// Send a request and decode a 2xx JSON response into `T`.
    pub(crate) async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        segments: &[&str],
        auth: Auth,
        query: &[(&str, String)],
        body: Body,
    ) -> Result<T> {
        self.request_with_timeout(method, segments, auth, query, body, None)
            .await
    }

    /// [`Self::request`] with an optional per-request timeout overriding the client's.
    pub(crate) async fn request_with_timeout<T: DeserializeOwned>(
        &self,
        method: Method,
        segments: &[&str],
        auth: Auth,
        query: &[(&str, String)],
        body: Body,
        timeout: Option<Duration>,
    ) -> Result<T> {
        let read = method == Method::GET;
        self.send(method, segments, auth, query, body, timeout, read)
            .await
    }

    /// Sends the request, retrying it under the client's [`RetryPolicy`] when
    /// `read` says repeating it can't change anything at Akahu.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        segments: &[&str],
        auth: Auth,
        query: &[(&str, String)],
        body: Body,
        timeout: Option<Duration>,
        read: bool,
    ) -> Result<T> {
        let policy = self.inner.retry.filter(|_| read);
        let mut retry = 0;
        loop {
            if let Some(throttle) = &self.inner.throttle {
                throttle.acquire().await;
            }
            let result = self
                .send_once(method.clone(), segments, auth, query, body.clone(), timeout)
                .await;
            let error = match result {
                Ok(value) => return Ok(value),
                Err(error) => error,
            };
            if let (Error::RateLimited { retry_after }, Some(throttle)) =
                (&error, &self.inner.throttle)
            {
                throttle.rate_limited(*retry_after);
            }
            retry += 1;
            match policy.and_then(|p| p.delay(retry, &error)) {
                Some(wait) => tokio::time::sleep(wait).await,
                None => return Err(error),
            }
        }
    }

    async fn send_once<T: DeserializeOwned>(
        &self,
        method: Method,
        segments: &[&str],
        auth: Auth,
        query: &[(&str, String)],
        body: Body,
        timeout: Option<Duration>,
    ) -> Result<T> {
        let mut req = self
            .inner
            .http
            .request(method, self.url(segments))
            .header(header::ACCEPT, "application/json");
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        if !query.is_empty() {
            req = req.query(query);
        }
        req = match auth {
            Auth::User => {
                let token = self.user_token.as_deref().ok_or_else(|| {
                    Error::Config(
                        "a user access token is required; use Client::with_user_token".into(),
                    )
                })?;
                req.header("X-Akahu-Id", &self.inner.app_token)
                    .bearer_auth(token)
            }
            Auth::App => {
                let secret = self.app_secret().ok_or_else(|| {
                    Error::Config("an app secret is required for this endpoint".into())
                })?;
                req.basic_auth(&self.inner.app_token, Some(secret))
            }
            Auth::None => req,
        };
        if let Body::Json(value) = body {
            req = req
                .header(header::CONTENT_TYPE, "application/json")
                .body(value);
        }
        let resp = req.send().await?;
        decode(resp, self.inner.max_response_bytes).await
    }

    pub(crate) async fn get<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        query: &[(&str, String)],
    ) -> Result<T> {
        self.request(Method::GET, segments, Auth::User, query, Body::Empty)
            .await
    }

    pub(crate) async fn post<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        body: Body,
    ) -> Result<T> {
        self.request(Method::POST, segments, Auth::User, &[], body)
            .await
    }

    /// A `POST` that only reads, so it may be retried like a `GET`.
    pub(crate) async fn post_read<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        body: Body,
    ) -> Result<T> {
        self.send(Method::POST, segments, Auth::User, &[], body, None, true)
            .await
    }

    pub(crate) async fn delete(&self, segments: &[&str]) -> Result<()> {
        let _: serde::de::IgnoredAny = self
            .request(Method::DELETE, segments, Auth::User, &[], Body::Empty)
            .await?;
        Ok(())
    }
}

async fn decode<T: DeserializeOwned>(resp: Response, limit: u64) -> Result<T> {
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_retry_after(v, chrono::Utc::now()));
    let bytes = read_body(resp, limit).await?;

    if status.is_success() {
        let slice: &[u8] = if bytes.iter().all(u8::is_ascii_whitespace) {
            b"null"
        } else {
            &bytes
        };
        return Ok(serde_json::from_slice(slice)?);
    }

    let body = String::from_utf8_lossy(&bytes).into_owned();
    Err(match status {
        StatusCode::UNAUTHORIZED => Error::Unauthorized {
            message: error_message(&body).unwrap_or_else(|| body.clone()),
        },
        StatusCode::FORBIDDEN => Error::Forbidden {
            message: error_message(&body).unwrap_or_else(|| body.clone()),
        },
        StatusCode::NOT_FOUND => Error::NotFound {
            message: error_message(&body).unwrap_or_else(|| body.clone()),
        },
        StatusCode::TOO_MANY_REQUESTS => Error::RateLimited { retry_after },
        _ => Error::Api {
            status: status.as_u16(),
            body,
        },
    })
}

/// `Retry-After` is either delay-seconds or an HTTP date (RFC 9110 §10.2.3).
fn parse_retry_after(value: &str, now: chrono::DateTime<chrono::Utc>) -> Option<Duration> {
    let value = value.trim();
    if let Ok(secs) = value.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let at = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    Some(
        (at.with_timezone(&chrono::Utc) - now)
            .to_std()
            .unwrap_or(Duration::ZERO),
    )
}

/// Reads the body, giving up as soon as it is known to exceed `limit` so an
/// oversized or endless response is never buffered whole.
async fn read_body(mut resp: Response, limit: u64) -> Result<Vec<u8>> {
    let too_large = || Error::ResponseTooLarge { limit };
    if resp.content_length().is_some_and(|len| len > limit) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if (body.len() + chunk.len()) as u64 > limit {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Akahu errors look like `{"success":false,"message":"..."}`; OAuth ones use `error`.
fn error_message(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    ["message", "error_description", "error"]
        .iter()
        .find_map(|k| v.get(*k).and_then(|m| m.as_str()).map(str::to_owned))
}
