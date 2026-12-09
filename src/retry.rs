//! Opt-in retries for read requests, and a hook for a caller's own rate limiter.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::Duration;

use futures_util::future::BoxFuture;

use crate::error::Error;

/// How a [`Client`](crate::Client) retries read requests (`GET`, and reads sent
/// as `POST` such as [`Transactions::by_ids`](crate::Transactions::by_ids)) that
/// fail with a retryable error: 429, 5xx or a transport failure.
///
/// Delays grow exponentially from `base_delay` up to `max_delay`, with full
/// jitter so many clients don't retry in step. A `Retry-After` from Akahu is
/// used as the delay instead; when it asks for longer than `max_delay`, the
/// error is returned at once so the caller can schedule the work for later.
/// Writes are never retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Attempts in total, including the first. `1` disables retries.
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(10),
        }
    }
}

impl RetryPolicy {
    /// The pause before retry number `retry` (1 for the first retry), or `None`
    /// to give up and return `error`.
    pub(crate) fn delay(&self, retry: u32, error: &Error) -> Option<Duration> {
        if retry >= self.max_attempts || !error.is_retryable() {
            return None;
        }
        if let Error::RateLimited {
            retry_after: Some(wait),
        } = error
        {
            return (*wait <= self.max_delay).then_some(*wait);
        }
        let ceiling = self
            .base_delay
            .saturating_mul(2u32.saturating_pow(retry - 1))
            .min(self.max_delay);
        Some(ceiling.mul_f64(jitter()))
    }
}

/// A fraction in `[0, 1)` that differs between calls.
fn jitter() -> f64 {
    let bits = RandomState::new().build_hasher().finish();
    (bits >> 11) as f64 / (1u64 << 53) as f64
}

/// A caller-supplied limiter every request passes through, so one budget can
/// be shared across clients, tasks or processes (for example a token bucket
/// in Redis).
pub trait Throttle: Send + Sync {
    /// Resolves when the request may be sent. Called once per attempt.
    fn acquire(&self) -> BoxFuture<'_, ()>;

    /// Akahu answered 429. Lets the limiter slow every caller down, not only
    /// the one that was refused.
    fn rate_limited(&self, retry_after: Option<Duration>) {
        let _ = retry_after;
    }
}
