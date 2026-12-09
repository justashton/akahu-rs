use std::time::Duration;

/// Result alias used throughout the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Every error the SDK can return.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// 401: the app token, app secret or user token was rejected, or the
    /// user's consent was revoked. The user has to authorise again.
    #[error("Akahu rejected the credentials (HTTP 401): {message}")]
    Unauthorized { message: String },

    /// 403: the credentials are valid but not allowed this request, usually
    /// because the app or the user's consent lacks a scope (for example
    /// transactions). Other endpoints may still work with the same token.
    #[error("Akahu refused access (HTTP 403): {message}")]
    Forbidden { message: String },

    /// 429: back off for `retry_after` (when Akahu sent a `Retry-After`
    /// header, as seconds or an HTTP date).
    #[error("Akahu rate limit hit (retry after {retry_after:?})")]
    RateLimited { retry_after: Option<Duration> },

    /// 404: the account / transaction / webhook / key does not exist.
    #[error("Akahu resource not found: {message}")]
    NotFound { message: String },

    /// Any other non-2xx response. `body` is the raw response body.
    #[error("Akahu API error (HTTP {status}): {body}")]
    Api { status: u16, body: String },

    /// Network / TLS / timeout failure before a response was received.
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),

    /// The response body was larger than the client's `max_response_bytes`.
    #[error("Akahu response exceeded {limit} bytes")]
    ResponseTooLarge { limit: u64 },

    /// A 2xx response whose body did not match the expected shape.
    #[error("failed to decode Akahu response: {0}")]
    Decode(#[from] serde_json::Error),

    /// The client is missing something the call needs (e.g. a user token or app secret).
    #[error("Akahu client misconfigured: {0}")]
    Config(String),

    /// A webhook failed signature verification or could not be parsed.
    #[error("webhook verification failed: {0}")]
    WebhookVerification(String),

    /// Too many webhook signing-key lookups are already in progress (likely a
    /// flood of deliveries with forged key ids). Nothing was verified; respond
    /// with a 5xx so Akahu redelivers later.
    #[error("too many webhook signing key lookups in progress; retry later")]
    WebhookKeyLookupBusy,
}

impl Error {
    /// True for errors worth retrying later (rate limits, 5xx, transport).
    pub fn is_retryable(&self) -> bool {
        match self {
            Error::RateLimited { .. } | Error::Transport(_) | Error::WebhookKeyLookupBusy => true,
            Error::Api { status, .. } => *status >= 500,
            _ => false,
        }
    }
}
