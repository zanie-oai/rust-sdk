use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{Router, body::Body, http::Response, routing::post};
use oauth2::{AccessToken, RefreshToken, TokenResponse, basic::BasicTokenType};

use super::{
    super::{
        AuthError, AuthorizationManager, AuthorizationMetadata, OAuthClientConfig,
        OAuthTokenResponse, StoredCredentials, VendorExtraTokenFields,
    },
    OAuthRefreshCoordinator, OAuthRefreshCredentialsFuture, OAuthRefreshPersistenceFuture,
    OAuthRefreshTransaction, OAuthRefreshTransactionFuture,
};

#[derive(Default)]
struct TestRefreshCoordinator {
    authority: Mutex<Option<StoredCredentials>>,
    events: Mutex<Vec<&'static str>>,
    fail_persistence: bool,
}

struct TestRefreshTransaction {
    coordinator: Arc<TestRefreshCoordinator>,
}

impl OAuthRefreshCoordinator for Arc<TestRefreshCoordinator> {
    fn begin_refresh(&self) -> OAuthRefreshTransactionFuture<'_> {
        Box::pin(async move {
            self.events.lock().unwrap().push("begin");
            let transaction: Box<dyn OAuthRefreshTransaction> = Box::new(TestRefreshTransaction {
                coordinator: self.clone(),
            });
            Ok(transaction)
        })
    }
}

impl OAuthRefreshTransaction for TestRefreshTransaction {
    fn load_credentials(&mut self) -> OAuthRefreshCredentialsFuture<'_> {
        Box::pin(async move {
            self.coordinator.events.lock().unwrap().push("load");
            Ok(self.coordinator.authority.lock().unwrap().clone())
        })
    }

    fn persist_credentials(
        &mut self,
        credentials: StoredCredentials,
    ) -> OAuthRefreshPersistenceFuture<'_> {
        Box::pin(async move {
            self.coordinator.events.lock().unwrap().push("persist");
            if self.coordinator.fail_persistence {
                return Err(AuthError::InternalError("durable save failed".to_string()));
            }
            *self.coordinator.authority.lock().unwrap() = Some(credentials);
            Ok(())
        })
    }
}

impl Drop for TestRefreshTransaction {
    fn drop(&mut self) {
        self.coordinator.events.lock().unwrap().push("release");
    }
}

#[tokio::test]
async fn transaction_spans_authoritative_read_provider_and_persistence() {
    let initial = credentials("old-access", "old-refresh");
    let coordinator = Arc::new(TestRefreshCoordinator {
        authority: Mutex::new(Some(initial.clone())),
        ..Default::default()
    });
    let manager = manager_with_provider(coordinator.clone(), initial).await;

    let response = manager.refresh_token().await.unwrap();

    assert_eq!(response.access_token().secret(), "new-access");
    assert_eq!(
        response
            .refresh_token()
            .map(|token| token.secret().as_str()),
        Some("new-refresh")
    );
    assert_eq!(
        response.scopes().map(|scopes| {
            scopes
                .iter()
                .map(|scope| scope.as_str())
                .collect::<Vec<_>>()
        }),
        Some(vec!["scope-a"])
    );
    assert_eq!(
        coordinator.events.lock().unwrap().as_slice(),
        ["begin", "load", "provider", "persist", "release"]
    );
    let durable = coordinator.authority.lock().unwrap().clone().unwrap();
    assert_eq!(
        durable
            .token_response
            .unwrap()
            .refresh_token()
            .map(|token| token.secret().as_str()),
        Some("new-refresh")
    );
}

#[tokio::test]
async fn transaction_adopts_a_durable_cross_process_winner() {
    let coordinator = Arc::new(TestRefreshCoordinator {
        authority: Mutex::new(Some(credentials("winner-access", "winner-refresh"))),
        ..Default::default()
    });
    let manager = manager_with_provider(
        coordinator.clone(),
        credentials("stale-access", "stale-refresh"),
    )
    .await;

    let response = manager.refresh_token().await.unwrap();

    assert_eq!(response.access_token().secret(), "winner-access");
    assert_eq!(
        coordinator.events.lock().unwrap().as_slice(),
        ["begin", "load", "release"]
    );
}

#[tokio::test]
async fn persistence_failure_never_exposes_rotated_credentials_in_memory() {
    let initial = credentials("old-access", "old-refresh");
    let coordinator = Arc::new(TestRefreshCoordinator {
        authority: Mutex::new(Some(initial.clone())),
        fail_persistence: true,
        ..Default::default()
    });
    let manager = manager_with_provider(coordinator.clone(), initial).await;

    let error = manager.refresh_token().await.unwrap_err();

    assert!(matches!(error, AuthError::InternalError(_)));
    assert_eq!(
        manager
            .credential_store
            .load()
            .await
            .unwrap()
            .unwrap()
            .token_response
            .unwrap()
            .access_token()
            .secret(),
        "old-access"
    );
    assert_eq!(
        coordinator.events.lock().unwrap().as_slice(),
        ["begin", "load", "provider", "persist", "release"]
    );
}

async fn manager_with_provider(
    coordinator: Arc<TestRefreshCoordinator>,
    initial: StoredCredentials,
) -> AuthorizationManager {
    let server_coordinator = coordinator.clone();
    let app = Router::new().route(
        "/token",
        post(move || async move {
            server_coordinator.events.lock().unwrap().push("provider");
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "access_token": "new-access",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "refresh_token": "new-refresh",
                    })
                    .to_string(),
                ))
                .unwrap()
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut manager = AuthorizationManager::new(format!("http://{address}"))
        .await
        .unwrap();
    manager.set_metadata(AuthorizationMetadata {
        authorization_endpoint: format!("http://{address}/authorize"),
        token_endpoint: format!("http://{address}/token"),
        ..Default::default()
    });
    manager
        .configure_client(OAuthClientConfig::new(
            "test-client",
            format!("http://{address}/callback"),
        ))
        .unwrap();
    *manager.current_scopes.write().await = vec!["stale-scope".to_string()];
    manager.credential_store.save(initial).await.unwrap();
    manager.set_refresh_coordinator(Arc::new(coordinator));
    manager
}

fn credentials(access_token: &str, refresh_token: &str) -> StoredCredentials {
    let mut token_response = OAuthTokenResponse::new(
        AccessToken::new(access_token.to_string()),
        BasicTokenType::Bearer,
        VendorExtraTokenFields::default(),
    );
    token_response.set_refresh_token(Some(RefreshToken::new(refresh_token.to_string())));
    token_response.set_expires_in(Some(&Duration::from_secs(3600)));
    StoredCredentials::new(
        "test-client".to_string(),
        Some(token_response),
        vec!["scope-a".to_string()],
        Some(AuthorizationManager::now_epoch_secs()),
    )
}
