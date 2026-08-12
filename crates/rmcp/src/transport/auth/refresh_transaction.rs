//! Optional ownership of the complete read-refresh-persist OAuth transaction.

use std::{future::Future, pin::Pin};

use super::{AuthError, StoredCredentials};

/// Future that acquires a credential transaction and returns its owned guard.
pub type OAuthRefreshTransactionFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn OAuthRefreshTransaction>, AuthError>> + Send + 'a>>;

/// Future that loads the latest authoritative credentials under a transaction guard.
pub type OAuthRefreshCredentialsFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<StoredCredentials>, AuthError>> + Send + 'a>>;

/// Future that persists a refreshed credential under a transaction guard.
pub type OAuthRefreshPersistenceFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(), AuthError>> + Send + 'a>>;

/// Coordinates the complete lifecycle of a rotating OAuth refresh token.
///
/// Implementations should acquire any cross-process credential lock in [`Self::begin_refresh`].
/// The returned transaction remains alive until the latest credential has been loaded, the
/// authorization server has responded, and the rotated credential has been durably persisted.
pub trait OAuthRefreshCoordinator: Send + Sync {
    /// Acquire the transaction before the SDK reads or uses a refresh token.
    fn begin_refresh(&self) -> OAuthRefreshTransactionFuture<'_>;
}

/// Owns coordination for one complete OAuth refresh attempt.
///
/// Implementations must retain their cross-process lock until this value is dropped. The SDK
/// always loads from this authority before refreshing and persists the provider response through
/// this guard before exposing refreshed credentials in its in-memory store.
pub trait OAuthRefreshTransaction: Send {
    /// Read the current authoritative credential while the transaction lock is held.
    fn load_credentials(&mut self) -> OAuthRefreshCredentialsFuture<'_>;

    /// Persist the complete refreshed credential before it becomes observable to SDK callers.
    fn persist_credentials(
        &mut self,
        credentials: StoredCredentials,
    ) -> OAuthRefreshPersistenceFuture<'_>;
}

#[cfg(test)]
#[path = "refresh_transaction_tests.rs"]
mod tests;
