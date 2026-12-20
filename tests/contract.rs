//! The SDK against the server's own contract fixtures.
//!
//! The vendored snapshot in `contract/` makes these tests independent of
//! sibling repositories. Refresh it with:
//!
//! ```sh
//! cargo run --example sync_contract
//! ```

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{Canned, TestServer, SECRET_KEY};
use fingerly::{
    AgentSighting, AiAgentId, AiProvider, AiPurpose, AiRuntime, AiVerificationMethod,
    AiVerificationResult, AttestSkippedReason, Attestation, AttestationState, AttestationStatus,
    Check, CheckReason, CheckResult, Checks, Confidence, Error, Event, EventListParams, Fingerly,
    Signal, Velocity, VisitorKind, VisitorTimes, WebhookVerifier,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

fn contract_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("contract")
}

#[derive(Deserialize)]
struct Fixtures {
    groups: Vec<String>,
    responses: Vec<ResponseFixture>,
    webhooks: Vec<WebhookFixture>,
}

#[derive(Deserialize)]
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

#[tokio::test]
async fn reads_every_event_fixture() {
    let fixtures = fixtures();
    let events: Vec<_> = fixtures
        .responses
        .iter()
        .filter(|f| f.schema == "SDKEventOut")
        .collect();
    assert!(!events.is_empty(), "the snapshot records no event fixtures");

    for fixture in events {
        let server = serving(fixture).await;
        let event = client(&server)
            .events()
            .get("req_1")
            .await
            .unwrap_or_else(|error| panic!("{}: {error}", fixture.name));

        assert_eq!(event.request_id, fixture.body["request_id"]);
        assert_eq!(event.visitor_id, fixture.body["visitor_id"]);
        assert!(!event.occurred_at.is_empty(), "{}", fixture.name);
        assert_eq!(
            event.project_id.as_deref(),
            fixture.body.get("project_id").and_then(|p| p.as_str()),
            "{}",
            fixture.name
        );

        // A fixture without a score must not decode as zero.
        match fixture.body.get("suspect_score") {
            None | Some(serde_json::Value::Null) => assert_eq!(
                event.score(),
                None,
                "{} decoded an unscored event as a number",
                fixture.name
            ),
            Some(score) => assert_eq!(
                event.score().map(i64::from),
                score.as_i64(),
                "{}",
                fixture.name
            ),
        }
        // The archived submission stays opaque rather than becoming a second
        // public contract.
        assert_eq!(
            event.document.is_some(),
            fixture.body.get("document").is_some_and(|d| !d.is_null()),
            "{}",
            fixture.name
        );
        assert_eq!(
            event.reason.as_deref(),
            fixture.body.get("reason").and_then(|r| r.as_str()),
            "{}",
            fixture.name
        );
        assert_eq!(
            event.is_identifiable(),
            !event.visitor_id.is_empty(),
            "{}",
            fixture.name
        );
        if event.document.is_some() {
            let parsed = event
                .parse_document()
                .unwrap_or_else(|error| panic!("{}: {error}", fixture.name))
                .expect("parsed document");
            assert_eq!(parsed.request_id, event.request_id, "{}", fixture.name);
        }
        // `ai` is present exactly when the server sent it.
        assert_eq!(
            event.ai.is_some(),
            fixture.body.get("ai").is_some_and(|a| !a.is_null()),
            "{}",
            fixture.name
        );
        // Whatever this build did not model is still reachable.
        assert_eq!(event.raw, fixture.body, "{}", fixture.name);
    }
}

fn response_fixture(name: &str) -> ResponseFixture {
    fixtures()
        .responses
        .into_iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("the snapshot records no {name} fixture"))
}

#[tokio::test]
async fn reads_the_ai_agent_fixture() {
    let fixture = response_fixture("ai_agent");
    let server = serving(&fixture).await;
    let event = client(&server).events().get("req_1").await.unwrap();

    assert_eq!(event.visitor_kind, Some(VisitorKind::AiBot));
    let ai = event.ai.expect("an ai_bot event names its agent");
    assert_eq!(ai.id, Some(AiAgentId::ChatgptUser));
    assert_eq!(ai.name, "ChatGPT-User");
    assert_eq!(ai.provider, Some(AiProvider::Openai));
    assert_eq!(ai.provider_name, "OpenAI");
    assert_eq!(ai.purpose, AiPurpose::UserFetch);
    assert_eq!(ai.runtime, AiRuntime::ProviderCloud);
    assert!(ai.declared);
    assert_eq!(ai.verification.method, AiVerificationMethod::None);
    assert_eq!(ai.verification.result, AiVerificationResult::NotAttempted);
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

#[tokio::test]
async fn an_event_that_is_not_an_ai_agent_has_no_ai() {
    let fixture = response_fixture("event");
    let server = serving(&fixture).await;
    let event = client(&server).events().get("req_1").await.unwrap();

    assert_ne!(event.visitor_kind, Some(VisitorKind::AiBot));
    assert!(event.ai.is_none());
}

/// Values a newer server adds decode as `Other` rather than failing the read.
#[tokio::test]
async fn ai_agent_values_a_newer_server_adds_still_decode() {
    let mut fixture = response_fixture("ai_agent");
    fixture.body["visitor_kind"] = "kind_from_the_future".into();
    fixture.body["ai"]["id"] = "agent-from-the-future".into();
    fixture.body["ai"]["provider"] = "provider-from-the-future".into();
    fixture.body["ai"]["purpose"] = "purpose_from_the_future".into();
    fixture.body["ai"]["runtime"] = "runtime_from_the_future".into();
    fixture.body["ai"]["verification"]["method"] = "method_from_the_future".into();
    fixture.body["ai"]["verification"]["result"] = "result_from_the_future".into();
    let server = serving(&fixture).await;
    let event = client(&server).events().get("req_1").await.unwrap();

    assert_eq!(
        event.visitor_kind,
        Some(VisitorKind::Other("kind_from_the_future".into()))
    );
    let ai = event.ai.expect("ai decodes");
    assert_eq!(
        ai.id,
        Some(AiAgentId::Other("agent-from-the-future".into()))
    );
    assert_eq!(
        ai.provider,
        Some(AiProvider::Other("provider-from-the-future".into()))
    );
    assert_eq!(
        ai.purpose,
        AiPurpose::Other("purpose_from_the_future".into())
    );
    assert_eq!(ai.runtime, "runtime_from_the_future");
    assert!(!ai.verification.method.is_known());
    assert_eq!(ai.verification.result, "result_from_the_future");
}

#[tokio::test]
async fn reads_the_event_checks_fixture() {
    let fixture = response_fixture("event_checks");
    assert_eq!(fixture.schema, "SDKEventOut");
    let server = serving(&fixture).await;
    let event = client(&server).events().get("req_1").await.unwrap();

    let checks = event.checks.as_ref().expect("a scored event has checks");
    let check = |found: &Option<Check>| found.clone().expect("the group is reported");

    assert_eq!(
        check(&checks.tor),
        check_of(CheckResult::NotFound, None, None, false)
    );
    assert_eq!(
        check(&checks.residential_proxy),
        check_of(CheckResult::NotFound, None, None, true)
    );
    assert_eq!(
        check(&checks.vpn),
        check_of(CheckResult::Found, None, Some(Confidence::High), false)
    );
    assert_eq!(
        check(&checks.device_farm),
        check_of(
            CheckResult::NotChecked,
            Some(CheckReason::NoHistory),
            None,
            false
        )
    );
    assert_eq!(
        check(&checks.browser_tampering),
        check_of(
            CheckResult::NotChecked,
            Some(CheckReason::NotInReport),
            None,
            false
        )
    );
    assert_eq!(
        check(&checks.developer_tools),
        check_of(
            CheckResult::NotChecked,
            Some(CheckReason::NotSupported),
            None,
            false
        )
    );
    assert_eq!(
        check(&checks.high_activity),
        check_of(
            CheckResult::NotChecked,
            Some(CheckReason::Learning),
            None,
            false
        )
    );
    // Groups the server left out are absent, not "not found".
    assert!(checks.bot.is_none() && checks.ip_blocklist.is_none());
    assert!(checks.other.is_empty());
    assert_eq!(checks.iter().count(), 7);
    assert_eq!(checks.get(Signal::Vpn), checks.vpn.as_ref());
    assert_eq!(checks.get("tor"), checks.tor.as_ref());
    assert_eq!(checks.get(Signal::Bot), None);

    let visitor = event.visitor.as_ref().expect("visitor times");
    assert_eq!(visitor.first_seen_at, "2026-09-15T08:30:00.123Z");
    assert_eq!(
        visitor.last_seen_at.as_deref(),
        Some("2026-09-17T11:00:00.000Z")
    );

    let velocity = event.velocity.as_ref().expect("velocity");
    let events = velocity.events.expect("visitor counts");
    assert_eq!(
        (events.minutes_5, events.hours_1, events.hours_24),
        (1, 3, 12)
    );
    let ip_events = velocity.ip_events.expect("address counts");
    assert_eq!(
        (ip_events.minutes_5, ip_events.hours_1, ip_events.hours_24),
        (2, 7, 40)
    );
    let networks = velocity.distinct_networks.expect("distinct networks");
    assert_eq!(
        (networks.minutes_5, networks.hours_1, networks.hours_24),
        (1, 2, 3)
    );
    let countries = velocity.distinct_countries.expect("distinct countries");
    assert_eq!(
        (countries.minutes_5, countries.hours_1, countries.hours_24),
        (1, 1, 2)
    );

    let triggers: Vec<_> = event
        .triggers
        .iter()
        .map(|t| {
            (
                t.signal.clone(),
                t.group.clone(),
                t.weight,
                t.confidence.clone(),
            )
        })
        .collect();
    assert_eq!(
        triggers,
        [
            (
                Signal::VpnPublic,
                Some(Signal::Vpn),
                20,
                Some(Confidence::High)
            ),
            (
                Signal::VpnMobile,
                Some(Signal::Vpn),
                10,
                Some(Confidence::Medium)
            ),
        ]
    );

    // Encoding writes the wire shape back, keys and all.
    assert_eq!(
        serde_json::to_value(checks).unwrap(),
        fixture.body["checks"]
    );
    assert_eq!(
        serde_json::to_value(visitor).unwrap(),
        fixture.body["visitor"]
    );
    assert_eq!(
        serde_json::to_value(velocity).unwrap(),
        fixture.body["velocity"]
    );
}

#[cfg(feature = "time")]
#[tokio::test]
async fn visitor_times_parse() {
    let fixture = response_fixture("event_checks");
    let server = serving(&fixture).await;
    let event = client(&server).events().get("req_1").await.unwrap();
    let visitor = event.visitor.unwrap();

    let first = visitor.first_seen_at_time().unwrap();
    assert_eq!(first.unix_timestamp(), 1_789_461_000);
    assert_eq!(first.millisecond(), 123);
    let last = visitor
        .last_seen_at_time()
        .unwrap()
        .expect("a returning visitor");
    assert_eq!(last.unix_timestamp(), 1_789_642_800);

    let new_visitor: VisitorTimes =
        serde_json::from_str(r#"{"first_seen_at":"2026-09-17T12:00:00.000Z"}"#).unwrap();
    assert_eq!(new_visitor.last_seen_at_time().unwrap(), None);
}

fn check_of(
    result: CheckResult,
    reason: Option<CheckReason>,
    confidence: Option<Confidence>,
    partial: bool,
) -> Check {
    let mut check = Check::default();
    check.result = result;
    check.reason = reason;
    check.confidence = confidence;
    check.partial = partial;
    check
}

/// `Checks` has a field for exactly the groups the server catalogues.
#[test]
fn checks_fields_are_the_server_groups() {
    let groups = fixtures().groups;
    assert_eq!(groups.len(), 36, "the server catalogues 36 groups");

    let mut want: Vec<&str> = groups.iter().map(String::as_str).collect();
    let mut got = Checks::GROUPS.to_vec();
    want.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, want);

    // Every group decodes into its typed field, none into `other`, and
    // encodes back under the same key.
    let body: serde_json::Map<String, serde_json::Value> = groups
        .iter()
        .map(|g| (g.clone(), serde_json::json!({"result": "not_found"})))
        .collect();
    let checks: Checks = serde_json::from_value(body.clone().into()).unwrap();
    assert!(checks.other.is_empty(), "{:?}", checks.other.keys());
    for group in &groups {
        let check = checks.get(group).unwrap_or_else(|| panic!("{group}"));
        assert_eq!(check.result, CheckResult::NotFound, "{group}");
    }
    assert_eq!(
        serde_json::to_value(&checks).unwrap(),
        serde_json::Value::Object(body)
    );

    // Each group is also a `Signal` constant, as triggers carry it.
    for group in &groups {
        assert!(Signal::from(group.as_str()).is_known(), "{group}");
    }
}

/// A group or reason a newer server adds decodes and is kept.
#[tokio::test]
async fn checks_values_a_newer_server_adds_still_decode() {
    let mut fixture = response_fixture("event_checks");
    fixture.body["checks"]["group_from_the_future"] =
        serde_json::json!({"result": "not_checked", "reason": "reason_from_the_future"});
    fixture.body["checks"]["vpn"]["result"] = "result_from_the_future".into();
    fixture.body["checks"]["tor"] = serde_json::Value::Null;
    fixture.body["triggers"][0]["group"] = "group_from_the_future".into();
    let server = serving(&fixture).await;
    let event = client(&server).events().get("req_1").await.unwrap();

    let checks = event.checks.unwrap();
    let future = checks
        .other
        .get("group_from_the_future")
        .expect("an unknown group is kept");
    assert_eq!(future.result, CheckResult::NotChecked);
    assert_eq!(
        future.reason,
        Some(CheckReason::Other("reason_from_the_future".into()))
    );
    assert_eq!(checks.get("group_from_the_future"), Some(future));
    assert_eq!(
        checks.vpn.as_ref().unwrap().result,
        CheckResult::Other("result_from_the_future".into())
    );
    // A null group reads as one the server left out.
    assert!(checks.tor.is_none());
    assert_eq!(
        event.triggers[0].group,
        Some(Signal::Other("group_from_the_future".into()))
    );

    let encoded = serde_json::to_value(&checks).unwrap();
    assert_eq!(
        encoded["group_from_the_future"],
        serde_json::json!({"result": "not_checked", "reason": "reason_from_the_future"})
    );
}

/// Velocity from a server without the distinct windows decodes with both
/// absent, and encodes back without them.
#[test]
fn velocity_without_distinct_windows_decodes() {
    let window = serde_json::json!({"minutes_5": 1, "hours_1": 2, "hours_24": 3});
    let body = serde_json::json!({"events": window, "ip_events": window});
    let velocity: Velocity = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(velocity.events.map(|w| w.hours_24), Some(3));
    assert_eq!(velocity.ip_events.map(|w| w.hours_24), Some(3));
    assert_eq!(velocity.distinct_networks, None);
    assert_eq!(velocity.distinct_countries, None);
    assert_eq!(serde_json::to_value(velocity).unwrap(), body);
}

/// A server without checks, visitor times or velocity still decodes.
#[tokio::test]
async fn an_event_without_checks_decodes() {
    let fixture = response_fixture("event");
    let server = serving(&fixture).await;
    let event = client(&server).events().get("req_1").await.unwrap();
    for (name, present) in [
        ("checks", event.checks.is_some()),
        ("visitor", event.visitor.is_some()),
        ("velocity", event.velocity.is_some()),
    ] {
        assert_eq!(present, fixture.body.get(name).is_some(), "{name}");
    }
}

/// An agent that did not name itself carries no identifiers, only display
/// text.
#[tokio::test]
async fn an_undeclared_ai_agent_has_no_id_or_provider() {
    let mut fixture = response_fixture("ai_agent");
    let ai = fixture.body["ai"].as_object_mut().unwrap();
    ai.remove("id");
    ai.remove("provider");
    ai.insert("declared".into(), false.into());
    ai.insert("runtime".into(), "user_device".into());
    let server = serving(&fixture).await;
    let event = client(&server).events().get("req_1").await.unwrap();

    let ai = event.ai.expect("ai decodes");
    assert!(!ai.declared);
    assert_eq!(ai.id, None);
    assert_eq!(ai.provider, None);
    assert_eq!(ai.name, "ChatGPT-User");
    assert_eq!(ai.provider_name, "OpenAI");
    assert_eq!(ai.runtime, AiRuntime::UserDevice);
    let json = serde_json::to_value(&ai).unwrap();
    assert!(json.get("id").is_none() && json.get("provider").is_none());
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

/// The check and trigger constants cover the closed sets the contract
/// declares: every check result and confidence, every group in catalogue
/// order, and every raw signal.
#[test]
fn check_and_trigger_constants_match_the_contract() {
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
    let wire = |known: &[&str]| -> Vec<String> { known.iter().map(|v| (*v).to_owned()).collect() };

    let check = &openapi["components"]["schemas"]["CheckOut"]["properties"];
    let results: Vec<&str> = CheckResult::KNOWN.iter().map(|v| v.as_str()).collect();
    assert_eq!(enum_of(&check["result"]), wire(&results));
    let confidences: Vec<&str> = Confidence::KNOWN.iter().map(|v| v.as_str()).collect();
    assert_eq!(enum_of(&check["confidence"]), wire(&confidences));

    let trigger = &openapi["components"]["schemas"]["EventTriggerOut"]["properties"];
    assert_eq!(enum_of(&trigger["group"]), wire(Checks::GROUPS));
    for signal in enum_of(&trigger["signal"]) {
        assert!(Signal::from(signal.as_str()).is_known(), "{signal}");
    }
}

#[tokio::test]
async fn reads_every_page_fixture() {
    let fixtures = fixtures();
    let pages: Vec<_> = fixtures
        .responses
        .iter()
        .filter(|f| f.schema == "SDKEventsOut")
        .collect();
    assert!(!pages.is_empty(), "the snapshot records no page fixtures");

    for fixture in pages {
        let server = serving(fixture).await;
        let page = client(&server)
            .events()
            .list(EventListParams::new())
            .await
            .unwrap_or_else(|error| panic!("{}: {error}", fixture.name));

        assert_eq!(page.page, fixture.body["page"].as_i64().unwrap());
        assert_eq!(page.page_size, fixture.body["page_size"].as_i64().unwrap());

        let rows = fixture.body["rows"].as_array().unwrap();
        assert_eq!(page.rows.len(), rows.len(), "{}", fixture.name);
        for (decoded, expected) in page.rows.iter().zip(rows) {
            assert_eq!(decoded.request_id, expected["request_id"]);
            assert_eq!(
                decoded.project_id.as_deref(),
                expected.get("project_id").and_then(|p| p.as_str()),
                "{}",
                fixture.name
            );
        }
    }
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

#[tokio::test]
async fn v3_openapi_and_models_match_single_path_contract() {
    let raw = std::fs::read(contract_dir().join("openapi.json")).expect("read openapi.json");
    let openapi: serde_json::Value = serde_json::from_slice(&raw).expect("decode openapi.json");

    let paths = openapi["paths"].as_object().expect("openapi paths");
    assert!(paths.contains_key("/api/v1/ingest"));
    assert!(!paths.contains_key("/api/v1/events/{request_id}/supplement"));

    let schemas = openapi["components"]["schemas"]
        .as_object()
        .expect("openapi schemas");
    assert!(schemas.contains_key("AttestEnvelope"));
    assert!(!schemas.contains_key("SupplementOut"));

    let event_props = schemas["SDKEventOut"]["properties"]
        .as_object()
        .expect("SDKEventOut properties");
    assert!(!event_props.contains_key("supplements"));
    assert!(!event_props.contains_key("deferred_token"));

    let v3_signals = [
        Signal::AttestationFailed,
        Signal::DeviceInconsistent,
        Signal::ReportIncomplete,
        Signal::Tampering,
        Signal::CustomRootCa,
        Signal::SecondaryUserProfile,
    ];
    assert_eq!(
        Signal::AttestationDowngrade.as_str(),
        "attestation_downgrade"
    );
    assert_eq!(Signal::ProbeErrors.as_str(), "probe_errors");
    assert_eq!(
        Signal::FetchMetadataMissing.as_str(),
        "fetch_metadata_missing"
    );
    assert_eq!(Signal::WebTicketMissing.as_str(), "web_ticket_missing");
    assert_eq!(Signal::WebTicketInvalid.as_str(), "web_ticket_invalid");
    let payload = serde_json::json!({
        "request_id": "req_v3_unidentifiable",
        "visitor_id": "",
        "occurred_at": "2026-11-16T08:00:00Z",
        "state": "enriched",
        "environment": "production",
        "platform": "android",
        "sdk_platform": "react-native-android",
        "sdk_version": "0.3.0",
        "suspect_score": 88,
        "suspect_level": "high",
        "triggers": [
            {"signal": Signal::AttestationFailed.as_str(), "weight": 35, "confidence": "high"},
            {"signal": Signal::DeviceInconsistent.as_str(), "weight": 20, "confidence": "high"},
            {"signal": Signal::ReportIncomplete.as_str(), "weight": 15, "confidence": "medium"},
            {"signal": Signal::Tampering.as_str(), "weight": 10, "confidence": "high"},
            {"signal": Signal::CustomRootCa.as_str(), "weight": 4, "confidence": "medium"},
            {"signal": Signal::SecondaryUserProfile.as_str(), "weight": 4, "confidence": "low"}
        ],
        "has_document": true,
        "document": {
            "schema": 1,
            "request_id": "req_v3_unidentifiable",
            "occurred_at": "2026-11-16T08:00:00Z",
            "sdk": {"platform": "react-native-android", "version": "0.3.0"},
            "attestation": {
                "state": "failed",
                "platform": "android",
                "status": "invalid",
                "reason": "bootloader_unlocked",
                "mode": "android_key_register",
                "chain_length": 4,
                "attestation_security_level": "trusted_environment",
                "keymint_security_level": "trusted_environment",
                "device_locked": false,
                "verified_boot_state": "orange",
                "revocation_checked": true,
                "package_bound": true,
                "signer_bound": false
            },
            "risk": {
                "platform": "android",
                "score": 88,
                "level": "high",
                "threshold": 50,
                "source": "default",
                "triggers": [
                    {
                        "signal": Signal::AttestationFailed.as_str(),
                        "weight": 35,
                        "confidence": "high",
                        "reason": "bootloader_unlocked"
                    }
                ]
            }
        }
    });

    let server = TestServer::always(Canned::json(200, payload.to_string())).await;
    let event: Event = client(&server)
        .events()
        .get("req_v3_unidentifiable")
        .await
        .expect("decode v3 unidentifiable event");

    assert_eq!(event.visitor_id, "");
    assert!(!event.is_identifiable());
    assert_eq!(event.score(), Some(88));
    let seen_signals: Vec<Signal> = event.triggers.iter().map(|t| t.signal.clone()).collect();
    assert_eq!(seen_signals, v3_signals);

    let doc = event
        .parse_document()
        .expect("parse v3 document")
        .expect("document present");
    assert_eq!(doc.sdk.platform, "react-native-android");
    let attestation = doc.attestation.expect("attestation present");
    assert_eq!(attestation.state, AttestationState::Failed);
    assert_eq!(attestation.status, AttestationStatus::Invalid);
    assert_eq!(attestation.platform.as_deref(), Some("android"));
    assert_eq!(attestation.reason.as_deref(), Some("bootloader_unlocked"));
    assert_eq!(attestation.device_locked, Some(false));
    assert!(attestation.revocation_checked);
    assert!(attestation.package_bound);
    assert!(!attestation.signer_bound);
    assert_eq!(attestation.attest_skipped, None);
    assert!(!attestation.downgrade);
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
