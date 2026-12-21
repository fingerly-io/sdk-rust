//! The SDK against the server's own contract fixtures.
//!
//! The vendored snapshot in `contract/` makes these tests independent of
//! sibling repositories. Refresh it with:
//!
//! ```sh
//! FINGERLY_CONTRACT_DIR=../../contract cargo run --example sync_contract
//! ```

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{Canned, TestServer, SECRET_KEY};
use fingerly::{
    parse_webhook, AgentSighting, AiAgentId, AiProvider, AiPurpose, AiRuntime,
    AiVerificationMethod, AiVerificationResult, Anonymity, AttestSkippedReason, Attestation,
    AttestationState, AttestationStatus, CheckReason, CheckResult, Confidence, DeviceKind,
    Environment, Error, EventDocument, EventListParams, EventObject, EventSignals, EventState,
    Fingerly, OperatingSystem, RefusalReason, RiskPlatform, SdkPlatform, Signal, StateReason,
    SuspectLevel, VisitorKind, WebhookData, WebhookEventType, WebhookVerifier,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

fn contract_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("contract")
}

#[derive(Deserialize)]
struct Fixtures {
    schema: u32,
    groups: Vec<String>,
    responses: Vec<ResponseFixture>,
    webhooks: Vec<WebhookFixture>,
}

#[derive(Clone, Deserialize)]
struct ResponseFixture {
    name: String,
    schema: String,
    status: u16,
    body: serde_json::Value,
}

#[derive(Deserialize)]
struct WebhookFixture {
    name: String,
    secret: String,
    payload: String,
    timestamp: String,
    signature: String,
    valid: bool,
}

fn fixtures() -> Fixtures {
    let raw = std::fs::read(contract_dir().join("fixtures.json")).expect("read fixtures.json");
    serde_json::from_slice(&raw).expect("decode fixtures.json")
}

fn openapi() -> serde_json::Value {
    let raw = std::fs::read(contract_dir().join("openapi.json")).expect("read openapi.json");
    serde_json::from_slice(&raw).expect("decode openapi.json")
}

/// A schema property's closed set, without the `null` a nullable key adds.
fn enum_of(openapi: &serde_json::Value, schema: &str, property: &str) -> Vec<String> {
    openapi["components"]["schemas"][schema]["properties"][property]["enum"]
        .as_array()
        .unwrap_or_else(|| panic!("{schema}.{property} has no enum"))
        .iter()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect()
}

fn wire<T: AsRef<str>>(known: &[T]) -> Vec<String> {
    known
        .iter()
        .map(|value| value.as_ref().to_owned())
        .collect()
}

/// Answers with a fixture body exactly as the server recorded it.
async fn serving(fixture: &ResponseFixture) -> TestServer {
    TestServer::always(Canned::json(fixture.status, fixture.body.to_string())).await
}

fn client(server: &TestServer) -> Fingerly {
    Fingerly::builder(SECRET_KEY)
        .endpoint(&server.base_url)
        .allow_insecure_loopback(true)
        .build()
        .unwrap()
}

fn response_fixture(name: &str) -> ResponseFixture {
    fixtures()
        .responses
        .into_iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("the snapshot records no {name} fixture"))
}

/// The snapshot must be the one the server recorded, or the tests below prove
/// nothing about the real contract.
#[test]
fn the_snapshot_matches_its_manifest() {
    #[derive(Deserialize)]
    struct Manifest {
        files: std::collections::BTreeMap<String, String>,
    }

    let raw = std::fs::read(contract_dir().join("manifest.json")).expect("read manifest.json");
    let manifest: Manifest = serde_json::from_slice(&raw).expect("decode manifest.json");
    assert!(!manifest.files.is_empty(), "the manifest records no files");

    for (name, expected) in manifest.files {
        let content = std::fs::read(contract_dir().join(&name)).expect("read a recorded file");
        let actual = format!("{:x}", Sha256::digest(&content));
        assert_eq!(
            actual, expected,
            "{name} is stale; run `cargo run --example sync_contract`"
        );
    }
}

/// What every decoded event object must agree with in its own body: the
/// null rules of the contract, read through the typed fields.
fn check_event(name: &str, event: &EventObject, body: &serde_json::Value) {
    assert_eq!(event.request_id, body["request_id"], "{name}");
    assert_eq!(event.project_id, body["project_id"], "{name}");
    assert_eq!(event.occurred_at, body["occurred_at"], "{name}");
    assert_eq!(event.tag.as_deref(), body["tag"].as_str(), "{name}");
    assert_eq!(event.origin.as_deref(), body["origin"].as_str(), "{name}");
    assert_eq!(event.state, body["state"].as_str().unwrap(), "{name}");
    assert_eq!(
        event.state_reason.is_some(),
        event.state == EventState::Unavailable,
        "{name}: state_reason is set exactly when the event is unavailable"
    );

    // An unidentifiable visitor has no id; an identifiable one always has.
    assert_eq!(
        event.is_identifiable(),
        body["visitor"]["identifiable"],
        "{name}"
    );
    assert_eq!(
        event.visitor.id.is_some(),
        event.visitor.identifiable,
        "{name}"
    );
    assert_eq!(
        event.visitor.ai.is_some(),
        event.visitor.kind == VisitorKind::AiBot,
        "{name}"
    );

    // An unscored event has no score, and is never read as zero.
    match &body["risk"] {
        serde_json::Value::Null => {
            assert_eq!(event.score(), None, "{name}");
            assert!(event.signals.is_none(), "{name}");
        }
        risk => assert_eq!(
            event.score().map(u64::from),
            risk["score"].as_u64(),
            "{name}"
        ),
    }

    if let Some(signals) = &event.signals {
        let mut complete = true;
        let mut sum = 0i64;
        for (group, entry) in signals.iter() {
            let Some(entry) = entry else {
                complete = false;
                assert!(body["signals"][group].is_null(), "{name}: {group}");
                continue;
            };
            assert_eq!(
                entry.is_found(),
                !entry.fired.is_empty(),
                "{name}: {group} is found exactly when a signal fired"
            );
            assert_eq!(
                entry.reason.is_some(),
                entry.result == CheckResult::NotChecked,
                "{name}: {group}"
            );
            sum += entry.fired.iter().map(|f| i64::from(f.weight)).sum::<i64>();
        }
        if complete {
            let risk = event.risk.as_ref().expect("a scored event has risk");
            assert_eq!(i64::from(risk.score), sum.min(65_535), "{name}");
        }
    }

    // The object as it arrived is kept whole.
    assert_eq!(&event.raw, body, "{name}");

    // Every key this build knows serialises back exactly as it arrived; only
    // keys it does not know are left out.
    let mut known = body.clone();
    known.as_object_mut().unwrap().retain(|key, _| {
        [
            "request_id",
            "project_id",
            "occurred_at",
            "environment",
            "origin",
            "tag",
            "state",
            "state_reason",
            "page",
            "visitor",
            "risk",
            "signals",
            "device",
            "sdk",
            "network",
            "velocity",
        ]
        .contains(&key.as_str())
    });
    assert_eq!(
        serde_json::to_value(event).unwrap(),
        known,
        "{name}: a key was not modelled"
    );
}

/// Every fixture in the snapshot is read here, each by the SDK path that
/// reads its shape. A fixture of a shape this test does not know fails it,
/// so a new fixture cannot go untested.
#[tokio::test]
async fn reads_every_fixture() {
    let fixtures = fixtures();
    assert_eq!(fixtures.schema, 2, "the fixtures changed shape");
    assert!(!fixtures.responses.is_empty());

    for fixture in &fixtures.responses {
        let name = fixture.name.as_str();
        let body = &fixture.body;
        match fixture.schema.as_str() {
            "EventObject" => {
                let event: EventObject = serde_json::from_value(body.clone())
                    .unwrap_or_else(|error| panic!("{name}: {error}"));
                check_event(name, &event, body);
            }
            "EventReadOut" => {
                let server = serving(fixture).await;
                let read = client(&server)
                    .events()
                    .get("req_1")
                    .await
                    .unwrap_or_else(|error| panic!("{name}: {error}"));
                check_event(name, &read.event, &body["event"]);
                assert_eq!(read.has_document, body["has_document"], "{name}");
                assert_eq!(
                    read.consumed_at.as_deref(),
                    body["consumed_at"].as_str(),
                    "{name}"
                );
                assert_eq!(read.document.is_some(), !body["document"].is_null());
                if let Some(document) = read.parse_document().unwrap() {
                    assert_eq!(document.request_id, read.event.request_id, "{name}");
                }
                assert_eq!(&read.raw, body, "{name}");
            }
            "EventListOut" => {
                let server = serving(fixture).await;
                let list = client(&server)
                    .events()
                    .list(EventListParams::new())
                    .await
                    .unwrap_or_else(|error| panic!("{name}: {error}"));
                assert_eq!(list.page, body["page"].as_i64().unwrap(), "{name}");
                assert_eq!(list.page_size, body["page_size"].as_i64().unwrap());
                let rows = body["rows"].as_array().unwrap();
                assert_eq!(list.rows.len(), rows.len(), "{name}");
                for (row, expected) in list.rows.iter().zip(rows) {
                    check_event(name, row, expected);
                }
            }
            "WebhookEnvelope" => {
                let delivery = parse_webhook(body.to_string().as_bytes())
                    .unwrap_or_else(|error| panic!("{name}: {error}"));
                assert_eq!(delivery.id, body["id"], "{name}");
                assert_eq!(delivery.event_type, body["type"].as_str().unwrap());
                match (&delivery.event_type, &delivery.data) {
                    (
                        WebhookEventType::IdentificationCompleted
                        | WebhookEventType::VisitorSuspect,
                        WebhookData::Event(event),
                    ) => check_event(name, event, &body["data"]),
                    (WebhookEventType::IdentificationRefused, WebhookData::Refusal(refusal)) => {
                        assert_eq!(refusal.request_id, body["data"]["request_id"]);
                        assert_eq!(refusal.reason, body["data"]["reason"].as_str().unwrap());
                        assert_eq!(refusal.raw, body["data"]);
                    }
                    (event_type, data) => panic!("{name}: {event_type} decoded as {data:?}"),
                }
            }
            // The answer /identify gives a secret key called directly. The
            // SDK has no identify call, but the event inside is the event
            // object, and a replay has none.
            "IdentifyBackendOut" => {
                let event: Option<EventObject> = serde_json::from_value(body["event"].clone())
                    .unwrap_or_else(|error| panic!("{name}: {error}"));
                match event {
                    Some(event) => check_event(name, &event, &body["event"]),
                    None => assert_eq!(body["duplicate"], true, "{name}"),
                }
            }
            // The client contract and its flat fallback: what browsers and
            // apps read from /identify and /ingest. A server SDK reads events
            // instead, so there is nothing of its own to decode.
            "IdentifyOut" | "IdentifyLegacyFlat" => {
                assert!(name.starts_with("identify_"), "{name}");
                assert!(body["request_id"].is_string(), "{name}");
            }
            "AgentSightingsOut" => assert_eq!(name, "agent_sightings"),
            // Read by maps_every_error_fixture.
            "ErrorResponse" => assert!(fixture.status >= 400, "{name}"),
            other => panic!("{name}: no test reads fixtures of schema {other}"),
        }
    }
}

/// A key, a group and an enum value a newer server adds decode rather than
/// failing the read: the key stays in `raw`, the group in `other`, the value
/// as `Other`.
#[test]
fn reads_what_a_newer_server_adds() {
    let fixture = response_fixture("forward_compat");
    let event: EventObject = serde_json::from_value(fixture.body.clone()).unwrap();

    assert_eq!(event.raw["future_key"]["added"], "later");
    assert_eq!(event.visitor.kind, VisitorKind::Other("future_kind".into()));
    let signals = event.signals.as_ref().unwrap();
    let future = signals.get("future_group").expect("the new group is kept");
    assert_eq!(future.result, CheckResult::Found);
    assert_eq!(
        future.fired[0].signal,
        Signal::Other("future_signal".into())
    );
    assert!(signals.other.contains_key("future_group"));
    let found: Vec<&str> = signals.found().map(|(group, _)| group).collect();
    assert_eq!(found, ["bot", "future_group"]);

    // The new group is written back out beside the known ones.
    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(
        json["signals"]["future_group"],
        fixture.body["signals"]["future_group"]
    );
}

/// Every key the contract requires is required here: removing any one, at
/// any depth, fails the decode instead of reading as "no value".
#[test]
fn every_required_key_is_required() {
    let openapi = openapi();
    let required = |schema: &str| -> Vec<String> {
        openapi["components"]["schemas"][schema]["required"]
            .as_array()
            .unwrap_or_else(|| panic!("{schema} requires nothing"))
            .iter()
            .map(|key| key.as_str().unwrap().to_owned())
            .collect()
    };
    let web = response_fixture("event_web").body;
    let ai = response_fixture("event_unidentifiable").body;
    let cases: [(&str, &serde_json::Value, &[&str]); 16] = [
        ("EventObject", &web, &[]),
        ("EventPage", &web, &["page"]),
        ("EventVisitor", &web, &["visitor"]),
        ("EventAI", &ai, &["visitor", "ai"]),
        (
            "EventAIVerification",
            &ai,
            &["visitor", "ai", "verification"],
        ),
        ("EventRisk", &web, &["risk"]),
        ("EventSignals", &web, &["signals"]),
        ("EventSignalGroup", &web, &["signals", "bot"]),
        ("EventDevice", &web, &["device"]),
        ("EventDeviceAgent", &web, &["device", "agent"]),
        ("EventSDK", &web, &["sdk"]),
        ("EventNetwork", &web, &["network"]),
        ("EventASN", &web, &["network", "asn"]),
        ("EventLocation", &web, &["network", "location"]),
        ("EventVelocity", &web, &["velocity"]),
        ("EventVelocityWindow", &web, &["velocity", "minutes_5"]),
    ];
    for (schema, body, path) in cases {
        let keys = required(schema);
        assert!(!keys.is_empty(), "{schema}");
        for key in keys {
            let mut trimmed = body.clone();
            let mut object = &mut trimmed;
            for step in path {
                object = &mut object[*step];
            }
            assert!(
                object.as_object_mut().unwrap().remove(&key).is_some(),
                "{schema}.{key} is not in the fixture"
            );
            assert!(
                serde_json::from_value::<EventObject>(trimmed).is_err(),
                "{schema}.{key} decoded while missing"
            );
        }
    }

    let mut fired = web.clone();
    fired["signals"]["bot"]["fired"][0]
        .as_object_mut()
        .unwrap()
        .remove("confidence");
    assert!(serde_json::from_value::<EventObject>(fired).is_err());

    // And the read around it.
    let read = response_fixture("event_read").body;
    for key in required("EventReadOut") {
        let mut trimmed = read.clone();
        trimmed.as_object_mut().unwrap().remove(&key);
        assert!(
            serde_json::from_value::<fingerly::EventRead>(trimmed).is_err(),
            "EventReadOut.{key}"
        );
    }
    let refusal = response_fixture("webhook_refused").body["data"].clone();
    for key in required("Refusal") {
        let mut trimmed = refusal.clone();
        trimmed.as_object_mut().unwrap().remove(&key);
        assert!(
            serde_json::from_value::<fingerly::Refusal>(trimmed).is_err(),
            "Refusal.{key}"
        );
    }
}

/// The group fields are the server's groups in catalogue order, every one of
/// them a named signal constant.
#[test]
fn signal_groups_are_the_server_groups() {
    let fixtures = fixtures();
    let groups: Vec<&str> = fixtures.groups.iter().map(String::as_str).collect();
    assert_eq!(EventSignals::GROUPS, groups.as_slice());
    for group in EventSignals::GROUPS {
        assert!(Signal::from(*group).is_known(), "{group}");
    }

    let openapi = openapi();
    let mut required: Vec<String> = openapi["components"]["schemas"]["EventSignals"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap().to_owned())
        .collect();
    required.sort_unstable();
    let mut known = wire(EventSignals::GROUPS);
    known.sort_unstable();
    assert_eq!(required, known);
    // Each group, a later one included, is a group entry or null.
    let nullable_group = serde_json::json!({
        "oneOf": [{ "$ref": "#/components/schemas/EventSignalGroup" }, { "type": "null" }],
    });
    let signals = &openapi["components"]["schemas"]["EventSignals"];
    assert_eq!(signals["additionalProperties"], nullable_group);
    for group in EventSignals::GROUPS {
        assert_eq!(signals["properties"][*group], nullable_group, "{group}");
    }
}

/// Every closed set the event object and the refusal declare has a named
/// constant for each of its values, and no constant the contract lacks.
#[test]
fn event_constants_match_the_contract() {
    let openapi = openapi();
    let exact = [
        ("EventObject", "environment", wire(Environment::KNOWN)),
        ("EventObject", "state", wire(EventState::KNOWN)),
        ("EventObject", "state_reason", wire(StateReason::KNOWN)),
        ("EventRisk", "level", wire(SuspectLevel::KNOWN)),
        ("EventSignalGroup", "result", wire(CheckResult::KNOWN)),
        ("EventSignalGroup", "confidence", wire(Confidence::KNOWN)),
        ("EventSignalGroup", "reason", wire(CheckReason::KNOWN)),
        ("EventFiredSignal", "confidence", wire(Confidence::KNOWN)),
        ("EventDevice", "platform", wire(RiskPlatform::KNOWN)),
        ("EventDevice", "kind", wire(DeviceKind::KNOWN)),
        ("EventDevice", "os", wire(OperatingSystem::KNOWN)),
        ("EventSDK", "platform", wire(SdkPlatform::KNOWN)),
        ("EventNetwork", "anonymity", wire(Anonymity::KNOWN)),
        ("EventAI", "id", wire(AiAgentId::KNOWN)),
        ("EventAI", "provider", wire(AiProvider::KNOWN)),
        ("EventAI", "purpose", wire(AiPurpose::KNOWN)),
        ("EventAI", "runtime", wire(AiRuntime::KNOWN)),
        (
            "EventAIVerification",
            "method",
            wire(AiVerificationMethod::KNOWN),
        ),
        (
            "EventAIVerification",
            "result",
            wire(AiVerificationResult::KNOWN),
        ),
    ];
    for (schema, property, mut known) in exact {
        let mut declared = enum_of(&openapi, schema, property);
        declared.sort_unstable();
        known.sort_unstable();
        assert_eq!(declared, known, "{schema}.{property}");
    }

    // Wider sets than the event's: VisitorKind also names the sightings-only
    // `unknown`, RefusalReason the key refusals, Signal the groups.
    for (schema, property, known) in [
        ("EventVisitor", "kind", wire(VisitorKind::KNOWN)),
        ("Refusal", "reason", wire(RefusalReason::KNOWN)),
        ("EventFiredSignal", "signal", wire(Signal::KNOWN)),
    ] {
        for value in enum_of(&openapi, schema, property) {
            assert!(known.contains(&value), "{schema}.{property}: {value}");
        }
    }
}

/// The contract publishes only the grouped shapes, and the routes and
/// envelope this build relies on.
#[test]
fn openapi_publishes_the_grouped_shapes() {
    let openapi = openapi();
    let paths = openapi["paths"].as_object().expect("openapi paths");
    assert!(paths.contains_key("/api/v1/ingest"));
    assert!(!paths.contains_key("/api/v1/events/{request_id}/supplement"));
    let response = |path: &str| {
        openapi["paths"][path]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
            ["$ref"]
            .clone()
    };
    assert_eq!(
        response("/api/v1/events/{request_id}"),
        "#/components/schemas/EventReadOut"
    );
    assert_eq!(
        response("/api/v1/events"),
        "#/components/schemas/EventListOut"
    );

    let schemas = openapi["components"]["schemas"]
        .as_object()
        .expect("openapi schemas");
    assert!(schemas.contains_key("AttestEnvelope"));
    for gone in [
        "SupplementOut",
        "SDKEventOut",
        "SDKEventsOut",
        "CheckOut",
        "EventTriggerOut",
    ] {
        assert!(!schemas.contains_key(gone), "{gone}");
    }
    let webhooks = openapi["webhooks"].as_object().expect("openapi webhooks");
    for event_type in [
        WebhookEventType::IdentificationCompleted,
        WebhookEventType::IdentificationRefused,
        WebhookEventType::VisitorSuspect,
    ] {
        assert!(webhooks.contains_key(event_type.as_str()), "{event_type}");
    }
}

/// The archived document stays opaque on the read, and its typed view reads
/// the attestation and risk parts this build knows.
#[test]
fn the_archived_document_parses() {
    let document: EventDocument = serde_json::from_value(serde_json::json!({
        "schema": 1,
        "request_id": "req_1",
        "occurred_at": "2026-11-16T08:00:00Z",
        "sdk": {"platform": "react-native-android", "version": "1.0.0"},
        "attestation": {
            "state": "failed",
            "platform": "android",
            "status": "invalid",
            "reason": "bootloader_unlocked",
            "mode": "android_key_register",
            "chain_length": 4,
            "device_locked": false,
            "verified_boot_state": "orange",
            "revocation_checked": true,
            "package_bound": true,
            "signer_bound": false
        },
        "risk": {
            "platform": "android",
            "score": 51,
            "level": "high",
            "threshold": 50,
            "source": "default",
            "triggers": [
                {"signal": "attestation_failed", "weight": 35, "confidence": "high"},
                {"signal": "instrumentation", "weight": 16, "confidence": "high"}
            ]
        }
    }))
    .expect("decode the document");

    assert_eq!(document.sdk.platform, SdkPlatform::ReactNativeAndroid);
    let attestation = document.attestation.expect("attestation present");
    assert_eq!(attestation.state, AttestationState::Failed);
    assert_eq!(attestation.status, AttestationStatus::Invalid);
    assert_eq!(attestation.device_locked, Some(false));
    assert!(attestation.revocation_checked && attestation.package_bound);
    assert!(!attestation.signer_bound && !attestation.downgrade);
    let risk = document.risk.expect("risk present");
    let signals: Vec<&Signal> = risk.triggers.iter().map(|t| &t.signal).collect();
    assert_eq!(
        signals,
        [&Signal::AttestationFailed, &Signal::Instrumentation]
    );
}

#[tokio::test]
async fn reads_the_ai_agent_on_an_event() {
    let fixture = response_fixture("event_unidentifiable");
    let event: EventObject = serde_json::from_value(fixture.body).unwrap();

    assert_eq!(event.visitor.kind, VisitorKind::AiBot);
    let ai = event.visitor.ai.expect("an ai_bot event names its agent");
    assert_eq!(ai.id, Some(AiAgentId::ChatgptUser));
    assert_eq!(ai.name, "ChatGPT-User");
    assert_eq!(ai.provider, Some(AiProvider::Openai));
    assert_eq!(ai.provider_name, "OpenAI");
    assert_eq!(ai.purpose, AiPurpose::UserFetch);
    assert_eq!(ai.runtime, AiRuntime::ProviderCloud);
    assert!(ai.declared);
    assert_eq!(ai.verification.method, AiVerificationMethod::IpList);
    assert_eq!(ai.verification.result, AiVerificationResult::Pass);
}

#[test]
fn reads_the_golden_events() {
    let event = |name: &str| -> EventObject {
        serde_json::from_value(response_fixture(name).body).unwrap()
    };

    let web = event("event_web");
    let network = web.network.as_ref().unwrap();
    assert_eq!(network.anonymity, Some(Anonymity::None));
    assert_eq!(network.asn.as_ref().unwrap().number, 64502);
    assert_eq!(web.page.as_ref().unwrap().path, "/checkout");
    assert_eq!(web.device.platform, RiskPlatform::Web);
    assert_eq!(web.velocity.unwrap().minutes_5.events, Some(3));

    let unavailable = event("event_unavailable");
    assert_eq!(unavailable.state, EventState::Unavailable);
    assert_eq!(
        unavailable.state_reason,
        Some(StateReason::IpDatabaseNotLoaded)
    );

    assert!(event("event_no_address").network.is_none());
    assert!(event("event_no_page").page.is_none());
    assert!(event("event_not_counted").velocity.is_none());
    assert!(event("event_unscored").risk.is_none());
    assert_eq!(
        event("event_before_threshold").risk.unwrap().threshold,
        None
    );

    // Groups the event did not record are None, not "not found".
    let before = event("event_before_checks");
    let signals = before.signals.unwrap();
    assert!(signals.iter().all(|(_, entry)| entry.is_none()));
    assert_eq!(signals.found().count(), 0);

    // Stored old names read under the current ones.
    let old = event("event_stored_old_names");
    let group = old
        .signals
        .as_ref()
        .unwrap()
        .instrumentation_detected
        .as_ref()
        .expect("the instrumentation group");
    assert_eq!(group.fired[0].signal, Signal::Instrumentation);
    assert_eq!(group.confidence, Some(Confidence::High));

    let android = event("event_android");
    assert_eq!(android.device.platform, RiskPlatform::Android);
    assert_eq!(android.device.agent.as_ref().unwrap().version, None);
    let ios = event("event_ios");
    assert_eq!(ios.device.platform, RiskPlatform::Ios);
    let rooted = ios
        .signals
        .as_ref()
        .unwrap()
        .get(Signal::RootedDevice)
        .unwrap();
    assert_eq!(rooted.reason, Some(CheckReason::NotSupported));
}

#[tokio::test]
async fn reads_the_agent_sightings_fixture() {
    let fixture = response_fixture("agent_sightings");
    assert_eq!(fixture.schema, "AgentSightingsOut");
    let server = serving(&fixture).await;
    let items: Vec<AgentSighting> = (0..5)
        .map(|i| AgentSighting::new(format!("agent {i}"), "198.51.100.1"))
        .collect();
    let answers = client(&server).agents().sightings(&items).await.unwrap();

    assert_eq!(answers.rules_version, "0123456789abcdef");
    assert_eq!(answers.items.len(), 5);
    let [human, gptbot, user, agent, googlebot] = &answers.items[..] else {
        panic!("five answers");
    };
    assert_eq!(human.ttl, 3600);
    assert_eq!(human.visitor_kind, VisitorKind::Human);
    assert!(human.agent.is_none() && human.ai.is_none());

    assert_eq!(gptbot.visitor_kind, VisitorKind::AiBot);
    assert_eq!(gptbot.agent.as_deref(), Some("GPTBot"));
    let ai = gptbot.ai.as_ref().unwrap();
    assert_eq!(ai.id, Some(AiAgentId::Gptbot));
    assert_eq!(ai.provider, Some(AiProvider::Openai));
    assert_eq!(ai.purpose, AiPurpose::Training);
    assert_eq!(ai.verification.method, AiVerificationMethod::IpList);
    assert_eq!(ai.verification.result, AiVerificationResult::Pass);

    let ai = user.ai.as_ref().unwrap();
    assert_eq!(ai.purpose, AiPurpose::UserFetch);
    assert_eq!(ai.verification.result, AiVerificationResult::Fail);

    assert_eq!(agent.ttl, 0);
    let ai = agent.ai.as_ref().unwrap();
    assert_eq!(ai.id, Some(AiAgentId::ChatgptAgent));
    assert_eq!(ai.name, "ChatGPT agent");
    assert_eq!(ai.purpose, AiPurpose::Agent);
    assert_eq!(ai.verification.method, AiVerificationMethod::Signature);

    assert_eq!(googlebot.visitor_kind, VisitorKind::SearchCrawler);
    assert_eq!(googlebot.agent.as_deref(), Some("Googlebot"));
    assert!(googlebot.ai.is_none());
}

/// The agent and provider constants are exactly the closed sets the contract
/// declares, in the same order, on the `ai` object and on the events list's
/// filters.
#[test]
fn ai_agent_constants_match_the_contract() {
    let raw = std::fs::read(contract_dir().join("openapi.json")).expect("read openapi.json");
    let openapi: serde_json::Value = serde_json::from_slice(&raw).expect("decode openapi.json");
    let enum_of = |value: &serde_json::Value| -> Vec<String> {
        value["enum"]
            .as_array()
            .expect("an enum")
            .iter()
            .map(|v| v.as_str().expect("a string").to_owned())
            .collect()
    };
    let agents: Vec<String> = AiAgentId::KNOWN
        .iter()
        .map(|v| v.as_str().to_owned())
        .collect();
    let providers: Vec<String> = AiProvider::KNOWN
        .iter()
        .map(|v| v.as_str().to_owned())
        .collect();

    let props = &openapi["components"]["schemas"]["AIAgentOut"]["properties"];
    assert_eq!(enum_of(&props["id"]), agents);
    assert_eq!(enum_of(&props["provider"]), providers);

    let params = openapi["paths"]["/api/v1/events"]["get"]["parameters"]
        .as_array()
        .expect("events list parameters");
    let param = |name: &str| {
        params
            .iter()
            .find(|p| p["name"] == name)
            .unwrap_or_else(|| panic!("the events list takes no {name}"))
    };
    assert_eq!(enum_of(&param("ai_agent")["schema"]), agents);
    assert_eq!(enum_of(&param("ai_provider")["schema"]), providers);
}

#[tokio::test]
async fn maps_every_error_fixture() {
    let fixtures = fixtures();
    let errors: Vec<_> = fixtures
        .responses
        .iter()
        .filter(|f| f.schema == "ErrorResponse")
        .collect();
    assert!(!errors.is_empty(), "the snapshot records no error fixtures");

    for fixture in errors {
        let server = serving(fixture).await;
        let error = client(&server)
            .events()
            .get("req_1")
            .await
            .expect_err(&fixture.name);

        let Error::Api(api) = &error else {
            panic!("{} produced {error:?}", fixture.name);
        };
        assert_eq!(api.status, fixture.status, "{}", fixture.name);
        assert_eq!(
            api.code.as_deref(),
            fixture.body["error"]["code"].as_str(),
            "{}",
            fixture.name
        );
        assert_eq!(
            api.request_id.as_deref(),
            fixture.body.get("request_id").and_then(|v| v.as_str()),
            "{}",
            fixture.name
        );
    }
}

/// The retryable failure is recognised from the fixture the server records for
/// it, not from a status alone.
#[tokio::test]
async fn recognises_the_not_found_fixture_as_retryable() {
    let fixtures = fixtures();
    let fixture = fixtures
        .responses
        .iter()
        .find(|f| f.schema == "ErrorResponse" && f.status == 404)
        .expect("the snapshot records no 404 fixture");

    let server = serving(fixture).await;
    let error = client(&server).events().get("req_1").await.unwrap_err();
    assert!(error.is_event_not_found(), "got {error:?}");
}

#[test]
fn verifies_every_webhook_fixture() {
    let fixtures = fixtures();
    assert!(
        !fixtures.webhooks.is_empty(),
        "the snapshot records no webhook fixtures"
    );

    for fixture in &fixtures.webhooks {
        let signed_at: u64 = fixture.timestamp.parse().expect("a signing timestamp");
        let verified = WebhookVerifier::new(&fixture.secret)
            // Verify each delivery at the instant it was signed.
            .at_unix_seconds(signed_at)
            .verify(
                fixture.payload.as_bytes(),
                Some(&fixture.timestamp),
                Some(&fixture.signature),
            );
        assert_eq!(verified, fixture.valid, "{}", fixture.name);
    }

    // The same fixture, past the replay window, must be refused.
    let stale = fixtures
        .webhooks
        .iter()
        .find(|f| f.valid)
        .expect("the snapshot records no valid webhook");
    let signed_at: u64 = stale.timestamp.parse().unwrap();
    assert!(
        !WebhookVerifier::new(&stale.secret)
            .at_unix_seconds(signed_at + 301)
            .verify(
                stale.payload.as_bytes(),
                Some(&stale.timestamp),
                Some(&stale.signature)
            ),
        "a stale delivery was accepted"
    );
    // And it is accepted again with a window wide enough to cover it.
    assert!(WebhookVerifier::new(&stale.secret)
        .at_unix_seconds(signed_at + 301)
        .tolerance(Duration::from_secs(600))
        .verify(
            stale.payload.as_bytes(),
            Some(&stale.timestamp),
            Some(&stale.signature)
        ));
}

#[test]
fn attestation_reads_attest_skipped_and_downgrade() {
    let attestation: Attestation = serde_json::from_value(serde_json::json!({
        "state": "not_attested",
        "platform": "ios",
        "status": "absent",
        "attest_skipped": "timeout",
        "downgrade": true
    }))
    .expect("decode attestation");
    assert_eq!(
        attestation.attest_skipped,
        Some(AttestSkippedReason::Timeout)
    );
    assert!(attestation.downgrade);
}

/// The DeviceCheck routes and shapes the client calls are the ones the
/// contract publishes.
#[test]
fn device_check_routes_match_the_contract() {
    let raw = std::fs::read(contract_dir().join("openapi.json")).expect("read openapi.json");
    let openapi: serde_json::Value = serde_json::from_slice(&raw).expect("decode openapi.json");
    let paths = &openapi["paths"];
    let query = &paths["/api/v1/events/{request_id}/device-check/query"]["post"];
    let write = &paths["/api/v1/events/{request_id}/device-check"]["put"];
    assert!(query.is_object() && write.is_object());
    assert!(query.get("requestBody").is_none());
    for operation in [query, write] {
        for status in ["200", "404", "409", "422", "503"] {
            assert!(operation["responses"][status].is_object(), "{status}");
        }
    }
    let body = &write["requestBody"]["content"]["application/json"]["schema"]["properties"];
    assert!(body["bit0"].is_object() && body["bit1"].is_object());

    let schemas = &openapi["components"]["schemas"];
    let mut required: Vec<&str> = schemas["DeviceCheckQueryOut"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    required.sort_unstable();
    assert_eq!(required, ["bit0", "bit1", "found"]);
    assert!(schemas["DeviceCheckQueryOut"]["properties"]["last_update"].is_object());
    let out = schemas["DeviceCheckWriteOut"]["properties"]
        .as_object()
        .unwrap();
    assert_eq!(out.len(), 2);
    assert!(out.contains_key("bit0") && out.contains_key("bit1"));
}
