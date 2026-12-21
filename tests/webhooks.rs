//! Webhook signature verification.

mod common;

use std::time::Duration;

use common::{fixture_body, WEBHOOK_SECRET};
use fingerly::{
    parse_webhook, verify_webhook, Error, RateLimitScope, RefusalReason, WebhookData,
    WebhookEnvironment, WebhookEventType, WebhookVerifier,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;

const NOW: u64 = 1_789_646_400;
const PAYLOAD: &[u8] = br#"{"id":"evt_1","type":"identification.completed"}"#;

/// Signs a payload the way Fingerly does: the timestamp, a dot, then the bytes.
fn sign(secret: &str, timestamp: &str, payload: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(payload);
    let digest = mac.finalize().into_bytes();
    format!(
        "sha256={}",
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn verifier() -> WebhookVerifier {
    WebhookVerifier::new(WEBHOOK_SECRET).at_unix_seconds(NOW)
}

fn timestamp() -> String {
    NOW.to_string()
}

#[test]
fn accepts_a_delivery_it_signed() {
    let stamp = timestamp();
    let signature = sign(WEBHOOK_SECRET, &stamp, PAYLOAD);
    assert!(verifier().verify(PAYLOAD, Some(&stamp), Some(&signature)));
}

/// During a rotation Fingerly sends several signatures; any one matching is
/// enough.
#[test]
fn accepts_any_signature_in_a_rotation_header() {
    let stamp = timestamp();
    let current = sign(WEBHOOK_SECRET, &stamp, PAYLOAD);
    let previous = sign("whsec_previous", &stamp, PAYLOAD);

    for header in [
        format!("{previous},{current}"),
        format!("{current},{previous}"),
        format!("{previous}, {current}"),
    ] {
        assert!(
            verifier().verify(PAYLOAD, Some(&stamp), Some(&header)),
            "{header} was refused"
        );
    }
    assert!(!verifier().verify(PAYLOAD, Some(&stamp), Some(&previous)));
}

/// The signature covers the body, so one changed byte invalidates it.
#[test]
fn refuses_a_tampered_body() {
    let stamp = timestamp();
    let signature = sign(WEBHOOK_SECRET, &stamp, PAYLOAD);
    assert!(!verifier().verify(
        br#"{"id":"evt_1","type":"identification.failed"}"#,
        Some(&stamp),
        Some(&signature)
    ));
}

/// It covers the timestamp too, so a replay cannot be re-dated.
#[test]
fn refuses_a_signature_lifted_onto_another_timestamp() {
    let signature = sign(WEBHOOK_SECRET, &timestamp(), PAYLOAD);
    let moved = (NOW + 1).to_string();
    assert!(!verifier().verify(PAYLOAD, Some(&moved), Some(&signature)));
}

#[test]
fn refuses_a_delivery_outside_the_replay_window() {
    for drift in [301_i64, -301] {
        let stamp = (NOW as i64 + drift).to_string();
        let signature = sign(WEBHOOK_SECRET, &stamp, PAYLOAD);
        assert!(
            !verifier().verify(PAYLOAD, Some(&stamp), Some(&signature)),
            "a delivery {drift}s away was accepted"
        );
    }
}

#[test]
fn accepts_a_delivery_at_the_edge_of_the_window() {
    for drift in [300_i64, -300] {
        let stamp = (NOW as i64 + drift).to_string();
        let signature = sign(WEBHOOK_SECRET, &stamp, PAYLOAD);
        assert!(verifier().verify(PAYLOAD, Some(&stamp), Some(&signature)));
    }
}

#[test]
fn honours_a_custom_tolerance() {
    let stamp = (NOW - 600).to_string();
    let signature = sign(WEBHOOK_SECRET, &stamp, PAYLOAD);

    assert!(!verifier().verify(PAYLOAD, Some(&stamp), Some(&signature)));
    assert!(verifier().tolerance(Duration::from_secs(900)).verify(
        PAYLOAD,
        Some(&stamp),
        Some(&signature)
    ));
}

/// Malformed or missing input is a false result, never a panic.
#[test]
fn refuses_anything_that_is_not_a_signature_we_send() {
    let stamp = timestamp();
    let valid = sign(WEBHOOK_SECRET, &stamp, PAYLOAD);
    let digest = valid.strip_prefix("sha256=").unwrap().to_owned();

    let cases: Vec<(Option<&str>, Option<&str>)> = vec![
        (None, Some(valid.as_str())),
        (Some(stamp.as_str()), None),
        (None, None),
        (Some(""), Some(valid.as_str())),
        (Some(stamp.as_str()), Some("")),
        (Some("not-a-number"), Some(valid.as_str())),
        (Some("-1"), Some(valid.as_str())),
        (Some("1.5"), Some(valid.as_str())),
        (Some(&stamp), Some(&digest)),
        (Some(&stamp), Some("sha256=")),
        (Some(&stamp), Some("sha1=abc")),
        (Some(&stamp), Some("sha256=zz")),
        (Some(&stamp), Some(",,,")),
    ];
    for (stamp, signature) in cases {
        assert!(
            !verifier().verify(PAYLOAD, stamp, signature),
            "{stamp:?}/{signature:?} was accepted"
        );
    }
}

/// Fingerly sends lowercase hex; a lenient parser would be one more shape to
/// reason about.
#[test]
fn refuses_an_uppercase_digest() {
    let stamp = timestamp();
    let signature = sign(WEBHOOK_SECRET, &stamp, PAYLOAD).to_uppercase();
    assert!(!verifier().verify(PAYLOAD, Some(&stamp), Some(&signature)));
}

#[test]
fn refuses_an_empty_secret() {
    let stamp = timestamp();
    let signature = sign("", &stamp, PAYLOAD);
    assert!(!WebhookVerifier::new("").at_unix_seconds(NOW).verify(
        PAYLOAD,
        Some(&stamp),
        Some(&signature)
    ));
}

/// The free function is the verifier with the defaults, checked against the
/// real clock.
#[test]
fn the_free_function_verifies_a_fresh_delivery() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let signature = sign(WEBHOOK_SECRET, &stamp, PAYLOAD);

    assert!(verify_webhook(
        WEBHOOK_SECRET,
        PAYLOAD,
        Some(&stamp),
        Some(&signature)
    ));
}

/// The envelope decodes, and `data` follows the type: the event object for
/// the identification webhooks, the refusal for a refused request, and raw
/// JSON for any other type, so a new event type needs no SDK upgrade.
#[test]
fn decodes_the_delivery_envelope() {
    for name in ["webhook_completed", "webhook_suspect"] {
        let body = fixture_body(name);
        let delivery = parse_webhook(body.to_string().as_bytes()).unwrap();
        assert_eq!(delivery.version, 1, "{name}");
        assert_eq!(delivery.id, body["id"], "{name}");
        assert_eq!(delivery.raw, body, "{name}");
        let event = delivery.data.event().expect("an event object");
        assert_eq!(event.request_id, body["data"]["request_id"], "{name}");
        assert_eq!(event.raw, body["data"], "{name}");
        assert!(delivery.data.refusal().is_none());
    }

    let body = fixture_body("webhook_refused");
    let delivery = parse_webhook(body.to_string().as_bytes()).unwrap();
    assert_eq!(delivery.event_type, WebhookEventType::IdentificationRefused);
    let WebhookData::Refusal(refusal) = &delivery.data else {
        panic!("a refusal, got {:?}", delivery.data);
    };
    assert_eq!(refusal.reason, RefusalReason::RateLimited);
    assert_eq!(refusal.scope, Some(RateLimitScope::Key));
    assert_eq!(refusal.status, 429);
    assert_eq!(refusal.retry_after_seconds, Some(1));
    assert_eq!(refusal.suppressed, 2);
    assert_eq!(
        refusal.project_id.as_deref(),
        body["data"]["project_id"].as_str()
    );

    let delivery = parse_webhook(
        br#"{"id":"evt_1","type":"type.from_the_future","version":1,
            "organization_id":"org_1","environment":"live",
            "created_at":"2026-09-18T08:00:00Z",
            "data":{"request_id":"req_1","invented_later":true}}"#,
    )
    .unwrap();
    assert_eq!(delivery.event_type, "type.from_the_future");
    assert_eq!(delivery.environment, WebhookEnvironment::Live);
    let WebhookData::Other(data) = &delivery.data else {
        panic!("raw data, got {:?}", delivery.data);
    };
    assert_eq!(data["invented_later"], true);
}

/// A body that is not a delivery, or whose data is not the shape its type
/// names, is a decode error.
#[test]
fn refuses_a_delivery_it_cannot_read() {
    let mut body = fixture_body("webhook_completed");
    body["data"].as_object_mut().unwrap().remove("visitor");
    let error = parse_webhook(body.to_string().as_bytes()).unwrap_err();
    assert!(matches!(error, Error::Decode { .. }), "{error:?}");
    assert!(error.to_string().contains("visitor"), "{error}");

    let mut body = fixture_body("webhook_refused");
    body.as_object_mut().unwrap().remove("created_at");
    assert!(parse_webhook(body.to_string().as_bytes()).is_err());

    assert!(parse_webhook(b"not json").is_err());
}

/// Only the first 32 candidates are checked, so a header stuffed with
/// thousands costs no more than a rotation does.
#[test]
fn checks_at_most_32_signatures() {
    let stamp = timestamp();
    let good = sign(WEBHOOK_SECRET, &stamp, PAYLOAD);
    let decoy = sign("whsec_decoy", &stamp, PAYLOAD);
    let within = format!("{}{good}", format!("{decoy},").repeat(31));
    let past = format!("{}{good}", format!("{decoy},").repeat(32));
    assert!(verifier().verify(PAYLOAD, Some(&stamp), Some(&within)));
    assert!(!verifier().verify(PAYLOAD, Some(&stamp), Some(&past)));
}
