//! S-tier Integration Tests: Telemetry System
//!
//! Comprehensive tests for privacy-first telemetry including:
//! - Event batching and queue management structures
//! - Session tracking with 30-minute timeout
//! - Privacy guarantees and wire serialization of telemetry events
//!
//! Run: cargo test --test telemetry_tests
//!
//! Note: These tests verify the data structures and logic without
//! requiring actual network calls or environment manipulation.

use anyhow::Result;
use serial_test::serial;
use std::sync::atomic::Ordering;
use tokio::time::Duration;

use omg_lib::core::telemetry::{
    TelemetrySession, Timer, get_session_id, get_startup_duration_ms, record_startup_time,
};
use omg_lib::core::telemetry_client::{
    BatchPayload, CommandEvent, FeatureEvent, PerformanceEvent, SessionEvent, TelemetryEvent,
    TelemetryPayload,
};

// =============================================================================
// AUDIT NOTE (tst-08)
// =============================================================================
// The former `TelemetryTestFixture`-based tests (queue/session persistence,
// corrupted-queue recovery, empty queue, queue path location, file permissions)
// were DELETED as VACUOUS: they only wrote JSON with `serde_json` and read it
// back through the fixture's own helpers, exercising zero product code. The
// real queue/session persistence paths (`EventQueue::load`,
// `TelemetrySession::load_from/save`) are private to the `omg_lib` telemetry
// module and are covered by unit tests inside that module.

// =============================================================================
// SESSION TRACKING TESTS
// =============================================================================

#[test]
fn test_session_creation() {
    let session = TelemetrySession::new();

    assert!(!session.session_id.is_empty());
    assert!(!session.started_at.is_empty());
    assert_eq!(session.commands_run.load(Ordering::Relaxed), 0);
    assert!(session.last_activity.load(Ordering::Relaxed) > 0);
}

#[test]
fn test_session_expiry_30_minutes() {
    let session = TelemetrySession::new();

    // Session should not be expired immediately
    assert!(!session.is_expired());

    // Set last activity to 31 minutes ago
    let now = jiff::Timestamp::now().as_second();
    session.last_activity.store(now - 1860, Ordering::Relaxed); // 31 minutes in seconds

    assert!(
        session.is_expired(),
        "Session should be expired after 30 min"
    );
}

#[test]
fn test_session_not_expired_within_30_minutes() {
    let session = TelemetrySession::new();

    // Set last activity to 15 minutes ago
    let now = jiff::Timestamp::now().as_second();
    session.last_activity.store(now - 900, Ordering::Relaxed); // 15 minutes

    assert!(!session.is_expired(), "Session should NOT be expired");
}

#[test]
fn test_session_duration_calculation() {
    let session = TelemetrySession::new();

    // Just created, duration should be very small
    let duration = session.duration_secs();
    assert!(duration < 5, "Fresh session duration should be near 0");
}

#[test]
fn test_session_serialization() {
    // TelemetrySession uses atomics internally and isn't directly serializable.
    // Instead, we test that the session can be created and its values accessed.
    let session = TelemetrySession::new();

    // Verify session fields are accessible
    assert!(!session.session_id.is_empty());
    assert!(!session.started_at.is_empty());
    assert_eq!(session.commands_run.load(Ordering::Relaxed), 0);

    // Create a second session and verify they have different IDs
    let session2 = TelemetrySession::new();
    assert_ne!(session.session_id, session2.session_id);
}

#[test]
#[serial]
fn test_session_id_retrieval() {
    let session_id = get_session_id();
    assert!(!session_id.is_empty(), "Session ID should not be empty");

    // Should return the same session ID on subsequent calls
    let session_id_2 = get_session_id();
    assert_eq!(session_id, session_id_2, "Session ID should be stable");
}

// =============================================================================
// EVENT SERIALIZATION TESTS
// =============================================================================

#[test]
fn test_command_event_serialization() -> Result<()> {
    let event = CommandEvent {
        command: "install".to_string(),
        duration_ms: 2500,
        success: true,
        backend: Some("arch".to_string()),
    };

    let json = serde_json::to_string(&event)?;
    assert!(json.contains("install"));
    assert!(json.contains("arch"));
    assert!(json.contains("2500"));
    assert!(!json.contains("\"packages\":"));
    assert!(!json.contains("\"error\":"));

    let deserialized: CommandEvent = serde_json::from_str(&json)?;
    assert_eq!(deserialized.command, "install");
    assert_eq!(deserialized.backend.as_deref(), Some("arch"));
    assert_eq!(deserialized.duration_ms, 2500);
    assert!(deserialized.success);

    Ok(())
}

#[test]
fn test_performance_event_serialization() -> Result<()> {
    let event = PerformanceEvent {
        metric_type: "daemon_startup".to_string(),
        duration_ms: 150,
    };

    let json = serde_json::to_string(&event)?;
    assert!(json.contains("daemon_startup"));
    assert!(json.contains("150"));
    assert!(!json.contains("context"));

    let deserialized: PerformanceEvent = serde_json::from_str(&json)?;
    assert_eq!(deserialized.metric_type, "daemon_startup");
    assert_eq!(deserialized.duration_ms, 150);

    Ok(())
}

#[test]
fn test_session_event_serialization() -> Result<()> {
    let event = SessionEvent {
        session_id: "test-session-123".to_string(),
        event_type: "start".to_string(),
        start_time: Some("2024-01-01T00:00:00.000Z".to_string()),
        end_time: None,
        commands_run: None,
        duration_secs: None,
    };

    let json = serde_json::to_string(&event)?;
    assert!(json.contains("test-session-123"));
    assert!(json.contains("start"));

    Ok(())
}

#[test]
fn test_session_end_event() -> Result<()> {
    let event = SessionEvent {
        session_id: "test-session-123".to_string(),
        event_type: "end".to_string(),
        start_time: None,
        end_time: Some("2024-01-01T00:05:00.000Z".to_string()),
        commands_run: Some(10),
        duration_secs: Some(300),
    };

    let json = serde_json::to_string(&event)?;
    assert!(json.contains("\"commands_run\":10"));
    assert!(json.contains("\"duration_secs\":300"));

    Ok(())
}

#[test]
fn test_feature_event_serialization() -> Result<()> {
    let event = FeatureEvent {
        feature: "daemon".to_string(),
        enabled: true,
    };

    let json = serde_json::to_string(&event)?;
    assert!(json.contains("daemon"));
    assert!(json.contains("true"));
    assert!(!json.contains("metadata"));

    let deserialized: FeatureEvent = serde_json::from_str(&json)?;
    assert_eq!(deserialized.feature, "daemon");
    assert!(deserialized.enabled);

    Ok(())
}

#[test]
fn test_telemetry_payload_creation() -> Result<()> {
    let event = TelemetryEvent::Command(CommandEvent {
        command: "search".to_string(),
        duration_ms: 50,
        success: true,
        backend: None,
    });

    let payload = TelemetryPayload::new(event);

    assert!(!payload.timestamp.is_empty());
    assert!(!payload.machine_id.is_empty());
    assert!(!payload.version.is_empty());
    assert!(!payload.platform.is_empty());

    let json = serde_json::to_string(&payload)?;
    assert!(json.contains("timestamp"));
    assert!(json.contains("machine_id"));
    assert!(json.contains("version"));
    assert!(json.contains("platform"));
    assert!(json.contains("search"));
    assert!(!json.contains("packages"));

    Ok(())
}

#[test]
fn test_batch_payload_structure() -> Result<()> {
    let events = vec![
        TelemetryPayload::new(TelemetryEvent::Performance(PerformanceEvent {
            metric_type: "test1".to_string(),
            duration_ms: 100,
        })),
        TelemetryPayload::new(TelemetryEvent::Performance(PerformanceEvent {
            metric_type: "test2".to_string(),
            duration_ms: 200,
        })),
    ];

    let machine_id = omg_lib::core::license::get_machine_id();
    let batch = BatchPayload {
        events,
        batch_timestamp: jiff::Timestamp::now()
            .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string(),
        machine_id,
    };

    assert_eq!(batch.events.len(), 2);
    assert!(!batch.batch_timestamp.is_empty());
    assert!(!batch.machine_id.is_empty());

    let json = serde_json::to_string(&batch)?;
    assert!(json.contains("batch_timestamp"));
    assert!(json.contains("machine_id"));
    assert!(json.contains("events"));

    Ok(())
}

#[test]
fn test_empty_batch_payload() -> Result<()> {
    let batch = BatchPayload {
        events: Vec::new(),
        batch_timestamp: jiff::Timestamp::now()
            .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string(),
        machine_id: "test-machine".to_string(),
    };

    assert_eq!(batch.events.len(), 0, "Empty batch should have 0 events");

    let json = serde_json::to_string(&batch)?;
    assert!(json.contains("\"events\":[]"));

    Ok(())
}

#[test]
fn test_event_type_discrimination() -> Result<()> {
    let cmd_event = TelemetryEvent::Command(CommandEvent {
        command: "test".to_string(),
        duration_ms: 100,
        success: true,
        backend: None,
    });

    let perf_event = TelemetryEvent::Performance(PerformanceEvent {
        metric_type: "test".to_string(),
        duration_ms: 100,
    });

    let feat_event = TelemetryEvent::Feature(FeatureEvent {
        feature: "test".to_string(),
        enabled: true,
    });

    let cmd_json = serde_json::to_string(&cmd_event)?;
    let perf_json = serde_json::to_string(&perf_event)?;
    let feat_json = serde_json::to_string(&feat_event)?;

    assert!(cmd_json.contains("\"type\":\"command\""));
    assert!(perf_json.contains("\"type\":\"performance\""));
    assert!(feat_json.contains("\"type\":\"feature\""));

    let _: TelemetryEvent = serde_json::from_str(&cmd_json)?;
    let _: TelemetryEvent = serde_json::from_str(&perf_json)?;
    let _: TelemetryEvent = serde_json::from_str(&feat_json)?;

    Ok(())
}

#[test]
fn test_optional_fields_omitted_when_none() -> Result<()> {
    let without_backend = CommandEvent {
        command: "search".to_string(),
        duration_ms: 50,
        success: true,
        backend: None,
    };

    let without_value = serde_json::to_value(&without_backend)?;
    let without_obj = without_value
        .as_object()
        .expect("CommandEvent must serialize as a JSON object");
    assert!(
        !without_obj.contains_key("backend"),
        "backend must be omitted when None: {without_obj:?}"
    );
    for forbidden in [
        "subcommand",
        "packages",
        "error",
        "result_count",
        "updated_count",
    ] {
        assert!(
            !without_obj.contains_key(forbidden),
            "{forbidden} must not appear in CommandEvent JSON"
        );
    }

    let with_backend = CommandEvent {
        command: "install".to_string(),
        duration_ms: 50,
        success: true,
        backend: Some("arch".to_string()),
    };

    let with_value = serde_json::to_value(&with_backend)?;
    let with_obj = with_value
        .as_object()
        .expect("CommandEvent must serialize as a JSON object");
    assert_eq!(
        with_obj.get("backend").and_then(serde_json::Value::as_str),
        Some("arch"),
        "backend must be present when Some: {with_obj:?}"
    );

    Ok(())
}

#[test]
fn test_round_trip_serialization() -> Result<()> {
    let original = CommandEvent {
        command: "install".to_string(),
        duration_ms: 5000,
        success: true,
        backend: None,
    };

    let json = serde_json::to_string(&original)?;
    let deserialized: CommandEvent = serde_json::from_str(&json)?;

    assert_eq!(deserialized.command, original.command);
    assert_eq!(deserialized.duration_ms, original.duration_ms);
    assert_eq!(deserialized.success, original.success);
    assert_eq!(deserialized.backend, original.backend);

    Ok(())
}

// =============================================================================
// TIMER AND STARTUP TRACKING TESTS
// =============================================================================

#[tokio::test]
async fn test_timer_helper() -> Result<()> {
    let timer = Timer::new("test_operation");

    tokio::time::sleep(Duration::from_millis(10)).await;

    let elapsed = timer.elapsed_ms();
    assert!(elapsed >= 10, "Timer should record at least 10ms");

    Ok(())
}

#[tokio::test]
async fn test_timer_multiple_operations() -> Result<()> {
    let timer1 = Timer::new("operation_1");
    tokio::time::sleep(Duration::from_millis(5)).await;

    let timer2 = Timer::new("operation_2");
    tokio::time::sleep(Duration::from_millis(15)).await;
    let elapsed2 = timer2.elapsed_ms();
    let elapsed1 = timer1.elapsed_ms();

    assert!(elapsed1 >= 5);
    assert!(elapsed2 >= 15);
    assert!(elapsed1 >= elapsed2);

    Ok(())
}

#[tokio::test]
#[serial]
async fn test_startup_time_recording() -> Result<()> {
    record_startup_time();

    tokio::time::sleep(Duration::from_millis(50)).await;

    let duration = get_startup_duration_ms().expect("Startup duration should be recorded");
    assert!(
        duration >= 50,
        "Startup duration should be at least 50ms, got {duration}"
    );

    Ok(())
}

// =============================================================================
// PRIVACY CONTRACT TESTS (EVENT TYPES)
// =============================================================================

#[test]
fn test_positional_values_are_absent_from_events() -> Result<()> {
    let event = TelemetryEvent::Command(CommandEvent {
        command: "search".to_string(),
        duration_ms: 100,
        success: true,
        backend: None,
    });

    let json = serde_json::to_string(&event)?;
    assert!(!json.contains("lib++"));
    assert!(!json.contains("g++"));
    assert!(!json.contains("packages"));

    Ok(())
}

#[test]
fn test_failed_event_does_not_contain_error_text() -> Result<()> {
    let event = TelemetryEvent::Command(CommandEvent {
        command: "install".to_string(),
        duration_ms: 150,
        success: false,
        backend: None,
    });

    let json = serde_json::to_value(&event)?;
    assert_eq!(json["success"].as_bool(), Some(false));
    assert!(json.get("error").is_none());

    Ok(())
}

#[test]
fn test_search_event_contains_no_query_details() -> Result<()> {
    let event = TelemetryEvent::Command(CommandEvent {
        command: "search".to_string(),
        duration_ms: 35,
        success: true,
        backend: None,
    });

    let json = serde_json::to_value(&event)?;
    assert_eq!(json["duration_ms"].as_u64(), Some(35));
    assert!(json.get("query").is_none());
    assert!(json.get("result_count").is_none());

    Ok(())
}

#[test]
fn test_update_event_contains_no_package_details() -> Result<()> {
    let event = TelemetryEvent::Command(CommandEvent {
        command: "update".to_string(),
        duration_ms: 45000,
        success: true,
        backend: None,
    });

    let json = serde_json::to_value(&event)?;
    assert_eq!(json["duration_ms"].as_u64(), Some(45000));
    assert!(json.get("updated_count").is_none());

    Ok(())
}

// =============================================================================
// LICENSE AND OPT-OUT DETECTION TESTS
// =============================================================================

#[test]
fn test_machine_id_generation() {
    let machine_id = omg_lib::core::license::get_machine_id();

    assert!(!machine_id.is_empty());
    assert!(machine_id.len() > 10, "Machine ID should be substantial");

    // Should be stable across calls
    let machine_id2 = omg_lib::core::license::get_machine_id();
    assert_eq!(machine_id, machine_id2);
}

// =============================================================================
// DATA STRUCTURE TESTS
// =============================================================================

#[test]
fn test_session_id_format() {
    let session = TelemetrySession::new();

    // Verify UUID v4 format (8-4-4-4-12 hex chars)
    assert_eq!(session.session_id.len(), 36);
    assert_eq!(session.session_id.chars().filter(|c| *c == '-').count(), 4);
}

#[test]
fn test_timestamp_format() -> Result<()> {
    let event = TelemetryEvent::Performance(PerformanceEvent {
        metric_type: "test".to_string(),
        duration_ms: 100,
    });

    let payload = TelemetryPayload::new(event);

    // Verify ISO 8601 format with milliseconds
    let timestamp_regex = regex::Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")?;
    assert!(
        timestamp_regex.is_match(&payload.timestamp),
        "Timestamp should be ISO 8601 format, got: {}",
        payload.timestamp
    );

    Ok(())
}

#[test]
fn test_platform_string_format() {
    let event = TelemetryEvent::Performance(PerformanceEvent {
        metric_type: "test".to_string(),
        duration_ms: 100,
    });

    let payload = TelemetryPayload::new(event);

    // Platform should be "os-arch"
    let parts: Vec<&str> = payload.platform.split('-').collect();
    assert_eq!(parts.len(), 2, "Platform should have exactly 2 parts");
    assert!(
        ["linux", "macos"].contains(&parts[0]),
        "Invalid OS: {}",
        parts[0]
    );
    assert!(
        ["x86_64", "aarch64", "arm"]
            .iter()
            .any(|&arch| parts[1].contains(arch)),
        "Invalid architecture: {}",
        parts[1]
    );
}

#[test]
fn test_version_populated() {
    let payload = TelemetryPayload::new(TelemetryEvent::Command(CommandEvent {
        command: "test".to_string(),
        duration_ms: 100,
        success: true,
        backend: None,
    }));

    assert!(!payload.version.is_empty(), "Version should not be empty");
    assert!(
        payload.version.split('.').count() >= 2,
        "Version should have at least major.minor"
    );
}
