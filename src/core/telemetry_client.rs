//! Telemetry API client for OMG
//!
//! Sends persisted telemetry batches to the API with a cancellation-safe
//! circuit breaker. Queueing and retry persistence live in `core::telemetry`;
//! this module owns only the network boundary and wire payloads.
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::core::license::get_machine_id;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

const CIRCUIT_FAILURE_THRESHOLD: u32 = 5;
const CIRCUIT_OPEN_DURATION: Duration = Duration::from_mins(5);
static CIRCUIT: Mutex<CircuitState> = Mutex::new(CircuitState::Closed(0));

/// Command-level telemetry event
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandEvent {
    /// Command name (e.g., "install", "search", "update")
    pub command: String,
    /// Duration in milliseconds
    pub duration_ms: u64,
    /// Whether the command succeeded
    pub success: bool,
    /// Compiled package-manager backend.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
}

/// Session tracking event
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEvent {
    /// Session ID (UUID)
    pub session_id: String,
    /// Event type: "start", "heartbeat", "end"
    pub event_type: String,
    /// Session start timestamp (ISO 8601)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<String>,
    /// Session end timestamp (ISO 8601)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<String>,
    /// Commands run in this session
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commands_run: Option<u32>,
    /// Duration in seconds
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<u64>,
}

/// Performance metrics event
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerformanceEvent {
    /// Metric type: "startup", "search", "install", "sync", etc.
    pub metric_type: String,
    /// Duration in milliseconds
    pub duration_ms: u64,
}

/// Feature usage event
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureEvent {
    /// Feature name: "daemon", "parallel", "sbom", "fleet", "aur", etc.
    pub feature: String,
    /// Whether the feature is enabled/used
    pub enabled: bool,
}

/// Unified telemetry event wrapper
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TelemetryEvent {
    Command(CommandEvent),
    Session(SessionEvent),
    Performance(PerformanceEvent),
    Feature(FeatureEvent),
}

/// Telemetry event with metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryPayload {
    /// The event data
    pub event: TelemetryEvent,
    /// Timestamp (ISO 8601)
    pub timestamp: String,
    /// Machine ID
    pub machine_id: String,
    /// OMG version
    pub version: String,
    /// Platform (e.g., "linux-x86_64")
    pub platform: String,
    /// License key fingerprint (if this machine is linked to the dashboard).
    /// A truncated SHA-256, never the raw key: the raw key is a bearer
    /// credential and must not land in ingestion logs or queues.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_key: Option<String>,
}

/// Batch telemetry payload
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchPayload {
    /// List of events
    pub events: Vec<TelemetryPayload>,
    /// Batch timestamp
    pub batch_timestamp: String,
    /// Machine ID
    pub machine_id: String,
}

impl TelemetryPayload {
    /// Create a new telemetry payload
    #[must_use]
    pub fn new(event: TelemetryEvent) -> Self {
        Self::with_fingerprint(event, license_fingerprint())
    }

    fn with_fingerprint(event: TelemetryEvent, license_key: Option<String>) -> Self {
        Self {
            event,
            timestamp: crate::core::telemetry::now_iso8601_ms(),
            machine_id: get_machine_id(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            license_key,
        }
    }
}

fn license_fingerprint() -> Option<String> {
    use sha2::Digest as _;
    crate::core::license::load_license()
        .map(|license| hex::encode(&sha2::Sha256::digest(license.key.as_bytes())[..8]))
}

#[derive(Debug, Clone, Copy)]
enum CircuitState {
    Closed(u32),
    Open(Instant),
    HalfOpen,
}

/// Holds the probe slot across await points without holding the mutex.
struct RequestPermit<'a> {
    circuit: &'a Mutex<CircuitState>,
    probe_since: Option<Instant>,
}

impl<'a> RequestPermit<'a> {
    fn acquire(circuit: &'a Mutex<CircuitState>, now: Instant) -> Result<Self> {
        let mut state = circuit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let probe_since = match *state {
            CircuitState::Closed(_) => None,
            CircuitState::Open(since)
                if now.saturating_duration_since(since) >= CIRCUIT_OPEN_DURATION =>
            {
                *state = CircuitState::HalfOpen;
                Some(since)
            }
            CircuitState::Open(_) | CircuitState::HalfOpen => {
                anyhow::bail!("Telemetry circuit breaker is open")
            }
        };
        Ok(Self {
            circuit,
            probe_since,
        })
    }

    fn finish(mut self, success: bool, now: Instant) {
        let mut state = self
            .circuit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let failures = match (*state, self.probe_since.take()) {
            (CircuitState::Closed(count), None) => count,
            (CircuitState::HalfOpen, Some(_)) => CIRCUIT_FAILURE_THRESHOLD,
            // A request started before the breaker opened cannot resolve its probe.
            _ => return,
        };
        *state = if success {
            CircuitState::Closed(0)
        } else if failures + 1 >= CIRCUIT_FAILURE_THRESHOLD {
            CircuitState::Open(now)
        } else {
            CircuitState::Closed(failures + 1)
        };
    }
}

impl Drop for RequestPermit<'_> {
    fn drop(&mut self) {
        if let Some(since) = self.probe_since {
            // Cancellation restores the expired cooldown so a new probe can run.
            *self
                .circuit
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = CircuitState::Open(since);
        }
    }
}

/// Send batched telemetry events with circuit breaker support
pub async fn send_batch(events: Vec<TelemetryEvent>) -> Result<()> {
    send_batch_if(
        crate::core::telemetry::is_enhanced_telemetry_enabled(),
        events,
    )
    .await
}

async fn send_batch_if(enabled: bool, events: Vec<TelemetryEvent>) -> Result<()> {
    if !enabled || events.is_empty() {
        return Ok(());
    }
    send_batch_to(super::service_api::CLI_BATCH, &CIRCUIT, events).await
}

async fn send_batch_to(
    endpoint: &str,
    circuit: &Mutex<CircuitState>,
    events: Vec<TelemetryEvent>,
) -> Result<()> {
    let permit = RequestPermit::acquire(circuit, Instant::now())?;
    let fingerprint = license_fingerprint();
    let payloads = events
        .into_iter()
        .map(|event| TelemetryPayload::with_fingerprint(event, fingerprint.clone()))
        .collect();

    let batch = BatchPayload {
        events: payloads,
        batch_timestamp: crate::core::telemetry::now_iso8601_ms(),
        machine_id: get_machine_id(),
    };

    let client = crate::core::http::shared_client();

    let response = client
        .post(endpoint)
        .json(&batch)
        .timeout(REQUEST_TIMEOUT)
        .send()
        .await;

    permit.finish(
        response
            .as_ref()
            .is_ok_and(|resp| resp.status().is_success()),
        Instant::now(),
    );
    match response {
        Ok(resp) if resp.status().is_success() => {
            tracing::debug!(
                "Telemetry batch sent successfully ({} events)",
                batch.events.len()
            );
            Ok(())
        }
        Ok(resp) => {
            let status = resp.status();
            tracing::debug!("Telemetry batch failed with status: {status}");
            anyhow::bail!("Telemetry batch rejected with status {status}")
        }
        Err(error) => {
            tracing::debug!("Telemetry batch send error: {error}");
            Err(error.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_creation_fills_metadata() {
        let event = TelemetryEvent::Command(CommandEvent {
            command: "install".to_string(),
            duration_ms: 1500,
            success: true,
            backend: Some("arch".to_string()),
        });

        let payload = TelemetryPayload::new(event);
        assert!(!payload.timestamp.is_empty());
        assert!(!payload.machine_id.is_empty());
        assert!(!payload.version.is_empty());
        assert!(!payload.platform.is_empty());
    }

    #[test]
    fn command_event_serializes_payload_fields() {
        let event = CommandEvent {
            command: "search".to_string(),
            duration_ms: 50,
            success: true,
            backend: Some("arch".to_string()),
        };

        assert_eq!(
            serde_json::to_value(TelemetryEvent::Command(event)).expect("command serializes"),
            serde_json::json!({
                "type": "command",
                "command": "search",
                "duration_ms": 50,
                "success": true,
                "backend": "arch"
            })
        );
    }

    #[test]
    fn session_event_serializes_session_fields() {
        let event = SessionEvent {
            session_id: "test-session-123".to_string(),
            event_type: "start".to_string(),
            start_time: Some("2024-01-01T00:00:00.000Z".to_string()),
            end_time: None,
            commands_run: None,
            duration_secs: None,
        };

        assert_eq!(
            serde_json::to_value(TelemetryEvent::Session(event)).expect("session serializes"),
            serde_json::json!({
                "type": "session",
                "session_id": "test-session-123",
                "event_type": "start",
                "start_time": "2024-01-01T00:00:00.000Z"
            })
        );
    }

    #[test]
    fn late_responses_cannot_release_a_probe_and_cancellation_allows_retry() {
        let circuit = Mutex::new(CircuitState::Closed(0));
        let now = Instant::now();
        let late = RequestPermit::acquire(&circuit, now).expect("initial request");
        for _ in 0..CIRCUIT_FAILURE_THRESHOLD {
            RequestPermit::acquire(&circuit, now)
                .expect("below threshold")
                .finish(false, now);
        }
        assert!(RequestPermit::acquire(&circuit, now).is_err());

        let retry = now + CIRCUIT_OPEN_DURATION;
        let probe = RequestPermit::acquire(&circuit, retry).expect("cooldown elapsed");
        late.finish(true, retry);
        assert!(RequestPermit::acquire(&circuit, retry).is_err());
        drop(probe);
        RequestPermit::acquire(&circuit, retry)
            .expect("cancelled probe")
            .finish(false, retry);
        assert!(RequestPermit::acquire(&circuit, retry).is_err());

        let recovery = retry + CIRCUIT_OPEN_DURATION;
        RequestPermit::acquire(&circuit, recovery)
            .expect("second cooldown elapsed")
            .finish(true, recovery);
        assert!(RequestPermit::acquire(&circuit, recovery).is_ok());
    }

    #[tokio::test]
    async fn send_batch_to_delivers_payload_and_records_circuit_status() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            for status in ["200 OK", "500 Internal Server Error"] {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await.expect("read req");
                let reply = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                stream
                    .write_all(reply.as_bytes())
                    .await
                    .expect("write resp");
            }
        });

        let circuit = Mutex::new(CircuitState::Closed(0));
        let event = TelemetryEvent::Command(CommandEvent {
            command: "search".to_string(),
            duration_ms: 12,
            success: true,
            backend: Some("alpm".to_string()),
        });
        let url = format!("http://{addr}/batch");
        send_batch_to(&url, &circuit, vec![event.clone()])
            .await
            .expect("200 OK batch");
        assert!(send_batch_to(&url, &circuit, vec![event]).await.is_err());
        server.await.expect("server done");
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn send_batch_if_respects_open_global_circuit_without_network() {
        *CIRCUIT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            CircuitState::Open(Instant::now());
        let event = TelemetryEvent::Command(CommandEvent {
            command: "status".to_string(),
            duration_ms: 1,
            success: true,
            backend: None,
        });
        let result = send_batch_if(true, vec![event]).await;
        *CIRCUIT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = CircuitState::Closed(0);
        assert!(result.is_err());
    }
}
