use std::collections::HashMap;

use http::{HeaderName, HeaderValue};
use tracing::debug;

use crate::transport::{
    auth::{AuthClient, AuthError},
    streamable_http_client::{StreamableHttpClient, StreamableHttpError},
};

impl<C> AuthClient<C> {
    async fn refresh_after_rejection(&self) -> Result<String, AuthError> {
        // The authorization server may rotate the refresh token before the
        // credential store saves it. Keep that transaction alive if the MCP
        // request that encountered the 401 is cancelled.
        let auth_manager = self.auth_manager.clone();
        tokio::spawn(async move {
            let manager = auth_manager.lock().await;
            manager.try_refresh_or_reauth().await
        })
        .await
        .map_err(|error| AuthError::InternalError(format!("token refresh task failed: {error}")))?
    }
}

impl<C> AuthClient<C>
where
    C: StreamableHttpClient + Send + Sync,
{
    /// Run `call` with a token when one is available, reacting to the
    /// server's auth verdict instead of requiring credentials up front:
    ///
    /// - no usable credentials → the request goes out unauthenticated, and a
    ///   401 propagates as [`StreamableHttpError::AuthRequired`] carrying the
    ///   `WWW-Authenticate` challenge for the caller to authorize with;
    /// - a token the server rejects (e.g. revoked) → one silent refresh, one
    ///   retry, then the challenge propagates.
    async fn call_reacting_to_challenges<T, F, Fut>(
        &self,
        auth_token: Option<String>,
        call: F,
    ) -> Result<T, StreamableHttpError<C::Error>>
    where
        F: Fn(Option<String>) -> Fut,
        Fut: Future<Output = Result<T, StreamableHttpError<C::Error>>>,
    {
        // Missing credentials are not an error in the reactive model: the
        // request goes out unauthenticated and the server's 401 challenge
        // drives authorization.
        let auth_token = match auth_token {
            None => match self.get_access_token().await {
                Ok(token) => Some(token),
                Err(AuthError::AuthorizationRequired) => None,
                Err(error) => return Err(error.into()),
            },
            token => token,
        };
        match call(auth_token.clone()).await {
            Err(StreamableHttpError::AuthRequired(challenge)) => {
                // One silent recovery attempt: refresh the rejected token and
                // retry only when the refresh actually produced a new one.
                let Some(sent_token) = auth_token else {
                    return Err(StreamableHttpError::AuthRequired(challenge));
                };
                let refreshed = self.refresh_after_rejection().await;
                match refreshed {
                    Ok(fresh_token) if fresh_token != sent_token => call(Some(fresh_token)).await,
                    Ok(_) => Err(StreamableHttpError::AuthRequired(challenge)),
                    Err(error) => {
                        debug!("token refresh after server rejection failed: {error}");
                        Err(StreamableHttpError::AuthRequired(challenge))
                    }
                }
            }
            result => result,
        }
    }
}

impl<C> StreamableHttpClient for AuthClient<C>
where
    C: StreamableHttpClient + Send + Sync,
{
    type Error = C::Error;

    async fn delete_session(
        &self,
        uri: std::sync::Arc<str>,
        session_id: std::sync::Arc<str>,
        auth_token: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<(), crate::transport::streamable_http_client::StreamableHttpError<Self::Error>>
    {
        self.call_reacting_to_challenges(auth_token, |token| {
            let uri = uri.clone();
            let session_id = session_id.clone();
            let custom_headers = custom_headers.clone();
            async move {
                self.http_client
                    .delete_session(uri, session_id, token, custom_headers)
                    .await
            }
        })
        .await
    }

    async fn get_stream(
        &self,
        uri: std::sync::Arc<str>,
        session_id: Option<std::sync::Arc<str>>,
        last_event_id: Option<String>,
        auth_token: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<
        futures::stream::BoxStream<'static, Result<sse_stream::Sse, sse_stream::Error>>,
        crate::transport::streamable_http_client::StreamableHttpError<Self::Error>,
    > {
        self.call_reacting_to_challenges(auth_token, |token| {
            let uri = uri.clone();
            let session_id = session_id.clone();
            let last_event_id = last_event_id.clone();
            let custom_headers = custom_headers.clone();
            async move {
                self.http_client
                    .get_stream(uri, session_id, last_event_id, token, custom_headers)
                    .await
            }
        })
        .await
    }

    async fn get_stream_with_max_sse_event_size(
        &self,
        uri: std::sync::Arc<str>,
        session_id: Option<std::sync::Arc<str>>,
        last_event_id: Option<String>,
        auth_token: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        max_sse_event_size: usize,
    ) -> Result<
        futures::stream::BoxStream<'static, Result<sse_stream::Sse, sse_stream::Error>>,
        crate::transport::streamable_http_client::StreamableHttpError<Self::Error>,
    > {
        self.call_reacting_to_challenges(auth_token, |token| {
            let uri = uri.clone();
            let session_id = session_id.clone();
            let last_event_id = last_event_id.clone();
            let custom_headers = custom_headers.clone();
            async move {
                self.http_client
                    .get_stream_with_max_sse_event_size(
                        uri,
                        session_id,
                        last_event_id,
                        token,
                        custom_headers,
                        max_sse_event_size,
                    )
                    .await
            }
        })
        .await
    }

    async fn post_message(
        &self,
        uri: std::sync::Arc<str>,
        message: crate::model::ClientJsonRpcMessage,
        session_id: Option<std::sync::Arc<str>>,
        auth_token: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<
        crate::transport::streamable_http_client::StreamableHttpPostResponse,
        StreamableHttpError<Self::Error>,
    > {
        self.call_reacting_to_challenges(auth_token, |token| {
            let uri = uri.clone();
            let message = message.clone();
            let session_id = session_id.clone();
            let custom_headers = custom_headers.clone();
            async move {
                self.http_client
                    .post_message(uri, message, session_id, token, custom_headers)
                    .await
            }
        })
        .await
    }

    async fn post_message_with_max_sse_event_size(
        &self,
        uri: std::sync::Arc<str>,
        message: crate::model::ClientJsonRpcMessage,
        session_id: Option<std::sync::Arc<str>>,
        auth_token: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        max_sse_event_size: usize,
    ) -> Result<
        crate::transport::streamable_http_client::StreamableHttpPostResponse,
        StreamableHttpError<Self::Error>,
    > {
        self.call_reacting_to_challenges(auth_token, |token| {
            let uri = uri.clone();
            let message = message.clone();
            let session_id = session_id.clone();
            let custom_headers = custom_headers.clone();
            async move {
                self.http_client
                    .post_message_with_max_sse_event_size(
                        uri,
                        message,
                        session_id,
                        token,
                        custom_headers,
                        max_sse_event_size,
                    )
                    .await
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use async_trait::async_trait;
    use oauth2::TokenResponse;
    use tokio::sync::{Notify, RwLock};

    use super::*;
    use crate::transport::auth::{
        AuthorizationManager, AuthorizationMetadata, CredentialStore, OAuthClientConfig,
        OAuthHttpClient, OAuthHttpClientFuture, OAuthTokenResponse, StoredCredentials,
    };

    #[derive(Clone)]
    struct PausedSaveStore {
        credentials: Arc<RwLock<Option<StoredCredentials>>>,
        save_started: Arc<Notify>,
        allow_save: Arc<Notify>,
        saved: Arc<Notify>,
    }

    #[async_trait]
    impl CredentialStore for PausedSaveStore {
        async fn load(&self) -> Result<Option<StoredCredentials>, AuthError> {
            Ok(self.credentials.read().await.clone())
        }

        async fn save(&self, credentials: StoredCredentials) -> Result<(), AuthError> {
            self.save_started.notify_one();
            self.allow_save.notified().await;
            *self.credentials.write().await = Some(credentials);
            self.saved.notify_one();
            Ok(())
        }

        async fn clear(&self) -> Result<(), AuthError> {
            *self.credentials.write().await = None;
            Ok(())
        }
    }

    struct RotatingOAuthClient;

    impl OAuthHttpClient for RotatingOAuthClient {
        fn execute(
            &self,
            _request: crate::transport::auth::OAuthHttpRequest,
        ) -> OAuthHttpClientFuture<'_> {
            Box::pin(async {
                Ok(oauth2::http::Response::builder()
                    .status(200)
                    .body(
                        serde_json::to_vec(&serde_json::json!({
                            "access_token": "new-access",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                            "refresh_token": "new-refresh",
                        }))
                        .unwrap(),
                    )
                    .unwrap())
            })
        }
    }

    fn token(access_token: &str, refresh_token: &str) -> OAuthTokenResponse {
        serde_json::from_value(serde_json::json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": refresh_token,
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn cancelled_request_does_not_cancel_reactive_refresh_save() {
        let store = PausedSaveStore {
            credentials: Arc::new(RwLock::new(Some(StoredCredentials::new(
                "client".to_string(),
                Some(token("old-access", "old-refresh")),
                Vec::new(),
                None,
            )))),
            save_started: Arc::new(Notify::new()),
            allow_save: Arc::new(Notify::new()),
            saved: Arc::new(Notify::new()),
        };
        let mut manager = AuthorizationManager::new_with_oauth_http_client(
            "https://mcp.example.com",
            Arc::new(RotatingOAuthClient),
        )
        .await
        .unwrap();
        manager.set_credential_store(store.clone());
        manager.set_metadata(AuthorizationMetadata {
            authorization_endpoint: "https://auth.example.com/authorize".to_string(),
            token_endpoint: "https://auth.example.com/token".to_string(),
            ..Default::default()
        });
        manager
            .configure_client(OAuthClientConfig::new(
                "client",
                "http://localhost/callback",
            ))
            .unwrap();
        let client = AuthClient::new((), manager);

        let request = tokio::spawn(async move { client.refresh_after_rejection().await });

        tokio::time::timeout(Duration::from_secs(5), store.save_started.notified())
            .await
            .expect("refresh should reach the durable save");
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());

        store.allow_save.notify_one();
        tokio::time::timeout(Duration::from_secs(5), store.saved.notified())
            .await
            .expect("refresh save should outlive the cancelled request");

        let credentials = store.credentials.read().await;
        let saved_token = credentials
            .as_ref()
            .and_then(|credentials| credentials.token_response.as_ref())
            .expect("refreshed credentials should be saved");
        assert_eq!(saved_token.access_token().secret(), "new-access");
        assert_eq!(
            saved_token
                .refresh_token()
                .map(|token| token.secret().as_str()),
            Some("new-refresh")
        );
    }
}
