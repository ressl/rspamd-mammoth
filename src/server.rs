use crate::audit::AuditLogger;
use crate::cache::{FlightError, SingleflightCache};
use crate::circuit_breaker::{BreakerState, CircuitBreaker};
use crate::config::{AppConfig, ResolvedSecrets};
use crate::mammoth_client::{FallbackLlmClient, MammothClient, UpstreamError};
use crate::metrics::Metrics;
use crate::model::{AuditRecord, BackendSource, ClassifyRequest, ClassifyResponse, SignalScores};
use crate::policy::evaluate_policy;
use crate::sanitize::sanitize_request;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tower_http::limit::RequestBodyLimitLayer;
use tracing::{info, warn};

pub struct AppState {
    pub config: AppConfig,
    pub mammoth: MammothClient,
    pub fallback: FallbackLlmClient,
    pub cache: SingleflightCache<String, (SignalScores, BackendSource)>,
    pub breaker: CircuitBreaker,
    pub metrics: Metrics,
    pub audit: AuditLogger,
    pub semaphore: Semaphore,
    pub auth_token: Option<String>,
}

impl AppState {
    pub fn build(config: AppConfig, secrets: ResolvedSecrets) -> Result<Arc<Self>, UpstreamError> {
        let mammoth = MammothClient::new(config.mammoth.clone(), secrets.mammoth_api_key)?;
        let fallback = FallbackLlmClient::new(config.fallback.clone(), secrets.fallback_api_key)?;
        let cache = SingleflightCache::new(
            config.cache.enabled,
            config.cache.capacity,
            Duration::from_secs(config.cache.ttl_secs),
        );
        let breaker = CircuitBreaker::new(
            config.circuit_breaker.failure_threshold,
            Duration::from_secs(config.circuit_breaker.cooldown_secs),
        );
        let audit = AuditLogger::spawn(&config.audit);
        let semaphore = Semaphore::new(config.server.max_concurrency);

        Ok(Arc::new(Self {
            config,
            mammoth,
            fallback,
            cache,
            breaker,
            metrics: Metrics::default(),
            audit,
            semaphore,
            auth_token: secrets.server_auth_token,
        }))
    }

    pub async fn classify_request(
        self: &Arc<Self>,
        req: ClassifyRequest,
    ) -> Result<ClassifyResponse, (StatusCode, String)> {
        let started = Instant::now();
        self.metrics.record_request_start();

        let sanitized = sanitize_request(&req, &self.config.sanitize);
        let cache_key = sanitized.content_hash.clone();
        let state_json = sanitized.state_json;

        let loaded =
            self.cache
                .get_or_load(cache_key.clone(), || async {
                    let _permit = self.semaphore.acquire().await.map_err(|_| {
                        UpstreamError::InvalidPayload("server shutting down".into())
                    })?;

                    if let Some(call) = self.breaker.try_acquire() {
                        match self.mammoth.classify(&state_json).await {
                            Ok(res) => {
                                call.record_success();
                                self.metrics.record_mammoth_ok();
                                return Ok(res);
                            }
                            Err(err) => {
                                call.record_failure();
                                self.metrics.record_mammoth_err();
                                warn!(error = %err, "mammoth upstream call failed");
                                if !self.fallback.is_enabled() {
                                    return Err(err);
                                }
                            }
                        }
                    } else {
                        self.metrics.record_circuit_skip();
                        if !self.fallback.is_enabled() {
                            return Err(UpstreamError::Status {
                                status: 503,
                                body: "mammoth circuit breaker open".into(),
                            });
                        }
                    }

                    match self.fallback.classify(&state_json).await {
                        Ok(res) => {
                            self.metrics.record_fallback_ok();
                            Ok(res)
                        }
                        Err(err) => {
                            self.metrics.record_fallback_err();
                            Err(err)
                        }
                    }
                })
                .await;

        let ((signals, backend), lookup_meta) = match loaded {
            Ok(v) => v,
            Err(FlightError::Loader(err)) => {
                self.metrics.record_error();
                return Err((StatusCode::BAD_GATEWAY, err.to_string()));
            }
            Err(FlightError::LeaderFailed) => {
                self.metrics.record_error();
                return Err((
                    StatusCode::BAD_GATEWAY,
                    "coalesced upstream request failed".into(),
                ));
            }
            Err(FlightError::LeaderAborted) => {
                self.metrics.record_error();
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "coalesced leader request aborted".into(),
                ));
            }
        };

        if lookup_meta.cached {
            self.metrics.record_cache_hit(lookup_meta.coalesced);
        }

        let decision = evaluate_policy(&signals, &sanitized.obfuscation, &self.config.policy);
        // Include queue wait time in the response, the audit log and the
        // histogram. There is no further await before the result is returned.
        let slot = self.audit.reserve().await.unwrap_or_else(|err| {
            warn!(error = %err, "could not reserve audit queue capacity");
            None
        });
        let latency_ms = started.elapsed().as_millis() as u64;
        if let Some(slot) = slot {
            let record = AuditRecord {
                ts: Utc::now().to_rfc3339(),
                queue_id: req.queue_id,
                content_hash: cache_key.clone(),
                from_domain: sanitized.from_domain,
                subject: self
                    .audit
                    .include_subject()
                    .then_some(sanitized.clean_subject),
                shadow_mode: self.config.policy.shadow_mode,
                cached: lookup_meta.cached,
                backend,
                latency_ms,
                verdict: decision.verdict.clone(),
                signals: signals.clone(),
                obfuscation: sanitized.obfuscation.clone(),
                symbols: decision.symbols.clone(),
                rspamd_score: req.rspamd_score,
                existing_gpt_probability: req.existing_gpt_probability,
            };
            if let Err(err) = slot.submit(record) {
                warn!(error = %err, "could not queue audit record");
            }
        }

        let sym_names: Vec<&str> = decision.symbols.iter().map(|s| s.name.as_str()).collect();
        self.metrics
            .record_classification(latency_ms, &decision.verdict, &sym_names);
        Ok(ClassifyResponse {
            verdict: decision.verdict,
            shadow_mode: self.config.policy.shadow_mode,
            cached: lookup_meta.cached,
            backend,
            latency_ms,
            content_hash: cache_key,
            signals,
            obfuscation: sanitized.obfuscation,
            symbols: decision.symbols,
            summary: decision.summary,
        })
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_auth(headers: &HeaderMap, expected: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .or_else(|| {
            headers
                .get("x-rspamd-mammoth-token")
                .and_then(|v| v.to_str().ok())
        });

    match supplied {
        Some(tok) => constant_time_eq(tok.trim().as_bytes(), expected.as_bytes()),
        None => false,
    }
}

async fn handle_classify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ClassifyRequest>,
) -> Response {
    if !check_auth(&headers, state.auth_token.as_deref()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }

    let timeout = Duration::from_millis(state.config.server.request_timeout_ms);
    match tokio::time::timeout(timeout, state.classify_request(req)).await {
        Ok(Ok(resp)) => (StatusCode::OK, Json(resp)).into_response(),
        Ok(Err((code, msg))) => (code, Json(json!({ "error": msg }))).into_response(),
        Err(_) => {
            state.metrics.record_error();
            (
                StatusCode::GATEWAY_TIMEOUT,
                Json(json!({ "error": "classification timeout exceeded" })),
            )
                .into_response()
        }
    }
}

async fn handle_healthz(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "shadow_mode": state.config.policy.shadow_mode,
        "circuit_breaker": format!("{:?}", state.breaker.state()),
    }))
}

async fn handle_readyz(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let breaker = state.breaker.state();
    if breaker == BreakerState::Open && !state.fallback.is_enabled() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "degraded", "circuit_breaker": "Open" })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({ "status": "ready", "circuit_breaker": format!("{breaker:?}") })),
    )
}

async fn handle_metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let body = state
        .metrics
        .render_prometheus(state.breaker.state(), state.config.policy.shadow_mode);
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let max_body = state.config.server.max_body_bytes;
    Router::new()
        .route("/v1/classify", post(handle_classify))
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .route("/metrics", get(handle_metrics))
        .layer(RequestBodyLimitLayer::new(max_body))
        .with_state(state)
}

pub async fn serve(state: Arc<AppState>) -> Result<(), Box<dyn std::error::Error>> {
    let bind = state.config.server.bind.clone();
    let shadow = state.config.policy.shadow_mode;
    let audit = state.audit.clone();
    let router = build_router(state);
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    info!(bind = %bind, shadow_mode = shadow, "rspamd-mammoth listening");

    let result = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await;
    audit.flush().await?;
    result?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
