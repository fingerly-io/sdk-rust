//! Event reads and the list filters.

mod common;

use std::time::Duration;

use common::{
    event_body, event_object, fixture_body, not_found_body, pending_body, Canned, TestServer,
    SECRET_KEY,
};
use fingerly::{
    AiAgentId, AiProvider, AiPurpose, Error, EventListParams, Fingerly, SuspectLevel, VisitorKind,
};

fn client(server: &TestServer) -> Fingerly {
    Fingerly::builder(SECRET_KEY)
        .endpoint(&server.base_url)
        .allow_insecure_loopback(true)
        .build()
        .unwrap()
}

#[tokio::test]
async fn reads_one_event() {
    let server = TestServer::always(Canned::json(200, event_body("req_1"))).await;
    let read = client(&server).events().get("req_1").await.unwrap();

    assert!(!read.has_document);
    assert_eq!(read.consumed_at, None);
    assert!(read.document.is_none());
    let event = read.event;
    assert_eq!(event.request_id, "req_1");
    assert_eq!(event.visitor.id.as_deref(), Some("X9pL2mRc7KvT4bQw8NdF"));
    assert!(event.is_identifiable());
    assert_eq!(event.score(), Some(12));
    assert!(event.is_scored());
    assert_eq!(event.risk.unwrap().level, SuspectLevel::Low);
    assert_eq!(event.project_id, "01a0a7f2-8b61-7d05-a3c9-1e4f7a2b6c80");
}

/// A request id is part of a URL path, so it is escaped rather than trusted to
/// contain no separator of its own.
#[tokio::test]
async fn escapes_the_request_id_in_the_path() {
    let server = TestServer::always(Canned::json(200, event_body("req/../secret"))).await;
    client(&server)
        .events()
        .get("req/../secret?x=1")
        .await
        .unwrap();

    let request = server.first();
    assert_eq!(request.path, "/api/v1/events/req%2F..%2Fsecret%3Fx%3D1");
    assert_eq!(request.query, "");
}

/// A dot segment is resolved even when percent-encoded, so escaping cannot
/// keep it in the path. Sent as it stands, `..` would carry the secret key to
/// a route that is not an event at all.
#[tokio::test]
async fn refuses_a_request_id_that_would_leave_the_event_path() {
    let server = TestServer::always(Canned::json(200, event_body("x"))).await;
    for id in ["", ".", ".."] {
        let error = client(&server).events().get(id).await.unwrap_err();
        assert!(matches!(error, Error::Config { .. }), "{id:?}");
    }
    assert_eq!(server.request_count(), 0);
}

/// `None` means unscored and must never be read as zero.
#[tokio::test]
async fn an_unscored_event_is_not_a_zero() {
    let body = serde_json::json!({
        "event": fixture_body("event_unscored"),
        "has_document": false,
        "consumed_at": null,
        "document": null,
    });
    let server = TestServer::always(Canned::json(200, body.to_string())).await;

    let event = client(&server).events().get("req_1").await.unwrap().event;
    assert_eq!(event.score(), None);
    assert!(!event.is_scored());
    assert!(event.risk.is_none() && event.signals.is_none());
}

/// Every key is always present; a body without one is not an event object,
/// and reads as a decode error rather than as "no value".
#[tokio::test]
async fn a_missing_key_is_a_decode_error() {
    for key in [
        "tag",
        "risk",
        "signals",
        "network",
        "velocity",
        "state_reason",
    ] {
        let mut body: serde_json::Value = serde_json::from_str(&event_body("req_1")).unwrap();
        body["event"].as_object_mut().unwrap().remove(key);
        let server = TestServer::always(Canned::json(200, body.to_string())).await;
        let error = client(&server).events().get("req_1").await.unwrap_err();
        assert!(matches!(error, Error::Decode { .. }), "{key}: {error:?}");
        assert!(error.to_string().contains(key), "{key}: {error}");
    }
    let mut body: serde_json::Value = serde_json::from_str(&event_body("req_1")).unwrap();
    body.as_object_mut().unwrap().remove("consumed_at");
    let server = TestServer::always(Canned::json(200, body.to_string())).await;
    let error = client(&server).events().get("req_1").await.unwrap_err();
    assert!(matches!(error, Error::Decode { .. }), "{error:?}");
}

/// A key the API adds after this build shipped is still reachable, on the
/// read and on the event object.
#[tokio::test]
async fn keeps_the_response_body_as_it_arrived() {
    let mut body: serde_json::Value = serde_json::from_str(&event_body("req_1")).unwrap();
    body["invented_later"] = "still here".into();
    body["event"]["also_later"] = "here too".into();
    let server = TestServer::always(Canned::json(200, body.to_string())).await;

    let read = client(&server).events().get("req_1").await.unwrap();
    assert_eq!(read.raw["invented_later"], "still here");
    assert_eq!(read.event.raw["also_later"], "here too");
    assert_eq!(read.event.raw, body["event"]);
}

/// A list decodes every row into an event object.
#[tokio::test]
async fn lists_event_objects() {
    let body = serde_json::json!({
        "rows": [event_object("req_1"), event_object("req_2")],
        "page": 1,
        "page_size": 50,
    });
    let server = TestServer::always(Canned::json(200, body.to_string())).await;
    let list = client(&server)
        .events()
        .list(EventListParams::new())
        .await
        .unwrap();

    let ids: Vec<&str> = list
        .rows
        .iter()
        .map(|row| row.request_id.as_str())
        .collect();
    assert_eq!(ids, ["req_1", "req_2"]);
    assert_eq!(list.rows[1].raw, body["rows"][1]);
    assert_eq!((list.page, list.page_size), (1, 50));
}

#[tokio::test]
async fn sends_no_query_when_nothing_is_filtered() {
    let server =
        TestServer::always(Canned::json(200, r#"{"rows":[],"page":1,"page_size":50}"#)).await;

    let page = client(&server)
        .events()
        .list(EventListParams::new())
        .await
        .unwrap();

    assert_eq!(server.first().path, "/api/v1/events");
    assert_eq!(server.first().query, "");
    assert_eq!(page.page, 1);
    assert_eq!(page.page_size, 50);
    assert!(page.rows.is_empty());
}

#[tokio::test]
async fn sends_only_the_filters_that_were_set() {
    let server = TestServer::always(Canned::json(
        200,
        serde_json::json!({"rows": [event_object("req_1")], "page": 2, "page_size": 25})
            .to_string(),
    ))
    .await;

    let page = client(&server)
        .events()
        .list(
            EventListParams::new()
                .from("2026-09-17T00:00:00Z")
                .to("2026-09-18T00:00:00Z")
                .page(2)
                .limit(25)
                .visitor("vis_1")
                .level(SuspectLevel::High)
                .kind(VisitorKind::AiBot)
                .ai_agent(AiAgentId::ChatgptAgent)
                .ai_provider(AiProvider::Openai)
                .ai_purpose(AiPurpose::UserFetch),
        )
        .await
        .unwrap();

    let query = server.first().query;
    for expected in [
        "from=2026-09-17T00%3A00%3A00Z",
        "to=2026-09-18T00%3A00%3A00Z",
        "page=2",
        "limit=25",
        "visitor=vis_1",
        "level=high",
        "kind=ai_bot",
        "ai_agent=chatgpt-agent",
        "ai_provider=openai",
        "ai_purpose=user_fetch",
    ] {
        assert!(query.contains(expected), "{query} is missing {expected}");
    }
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0].request_id, "req_1");
}

#[tokio::test]
async fn refuses_a_page_or_limit_of_zero() {
    let server =
        TestServer::always(Canned::json(200, r#"{"rows":[],"page":1,"page_size":1}"#)).await;
    let fingerly = client(&server);

    for params in [
        EventListParams::new().page(0),
        EventListParams::new().limit(0),
    ] {
        let error = fingerly.events().list(params).await.unwrap_err();
        assert!(matches!(error, Error::Config { .. }), "got {error:?}");
    }
    assert_eq!(server.request_count(), 0, "an invalid filter was sent");
}

/// A missing event is a request id that was never issued or is past
/// retention. There is nothing to wait for, and one call makes exactly one
/// request.
#[tokio::test]
async fn reports_a_missing_event_rather_than_waiting_for_one() {
    let server = TestServer::always(Canned::json(404, not_found_body())).await;

    let error = client(&server).events().get("req_1").await.unwrap_err();

    assert!(error.is_event_not_found(), "got {error:?}");
    assert!(!error.is_event_pending(), "got {error:?}");
    assert_eq!(error.retry_after(), None);
    assert_eq!(server.request_count(), 1, "the read was retried");
}

/// A pending event (accepted, not recorded yet) is told apart from a missing
/// one, carries its Retry-After, and is not waited through either.
#[tokio::test]
async fn reports_a_pending_event_apart_without_retrying() {
    let server =
        TestServer::always(Canned::json(404, pending_body()).header("retry-after", "2")).await;

    let error = client(&server).events().get("req_1").await.unwrap_err();

    assert!(error.is_event_pending(), "got {error:?}");
    assert!(!error.is_event_not_found(), "got {error:?}");
    assert_eq!(error.retry_after(), Some(2));
    let Error::Api(api) = &error else {
        panic!("expected an API error, got {error:?}");
    };
    assert!(api.is_pending());
    assert!(!api.is_not_found());
    assert_eq!(api.status, 404);
    assert_eq!(api.code.as_deref(), Some("event_pending"));
    assert_eq!(server.request_count(), 1, "the read was retried");
}

/// Only a 404 is pending.
#[tokio::test]
async fn pending_needs_a_404() {
    let server = TestServer::always(Canned::json(
        409,
        r#"{"error":{"code":"event_pending","message":"no","status":409}}"#,
    ))
    .await;

    let error = client(&server).events().get("req_1").await.unwrap_err();

    assert!(!error.is_event_pending(), "got {error:?}");
}

/// Every other failure is one request too, whatever it is.
#[tokio::test]
async fn never_retries_whatever_comes_back() {
    for status in [400, 401, 403, 429, 500] {
        let server = TestServer::always(Canned::json(
            status,
            r#"{"error":{"code":"other","message":"no","status":0}}"#,
        ))
        .await;

        let error = client(&server).events().get("req_1").await.unwrap_err();
        assert_eq!(error.status(), Some(status));
        assert_eq!(server.request_count(), 1, "HTTP {status} was retried");
    }
}

/// A caller cancels by dropping the future; nothing else is needed.
#[tokio::test]
async fn dropping_the_future_stops_the_read() {
    let server =
        TestServer::always(Canned::json(200, event_body("req_1")).delay(Duration::from_secs(30)))
            .await;
    let fingerly = client(&server);

    {
        let reading = fingerly.events().get("req_1");
        tokio::select! {
            _ = reading => panic!("the read should not have finished"),
            _ = tokio::time::sleep(Duration::from_millis(40)) => {}
        }
    }

    let seen = server.request_count();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        server.request_count(),
        seen,
        "work continued after the drop"
    );
}

#[cfg(feature = "time")]
#[tokio::test]
async fn renders_a_window_from_typed_timestamps() {
    use time::macros::datetime;

    let server =
        TestServer::always(Canned::json(200, r#"{"rows":[],"page":1,"page_size":1}"#)).await;
    client(&server)
        .events()
        .list(
            EventListParams::new()
                .from_time(datetime!(2026-09-17 00:00:00 UTC))
                .unwrap()
                .to_time(datetime!(2026-09-18 00:00:00 UTC))
                .unwrap(),
        )
        .await
        .unwrap();

    let query = server.first().query;
    assert!(query.contains("from=2026-09-17T00%3A00%3A00Z"), "{query}");
    assert!(query.contains("to=2026-09-18T00%3A00%3A00Z"), "{query}");
}

#[cfg(feature = "time")]
#[tokio::test]
async fn parses_the_event_timestamp_on_request() {
    use time::macros::datetime;

    let server = TestServer::always(Canned::json(200, event_body("req_1"))).await;
    let read = client(&server).events().get("req_1").await.unwrap();

    assert_eq!(
        read.event.occurred_at_time().unwrap(),
        datetime!(2026-09-16 09:41:12.482 UTC)
    );
    assert_eq!(
        read.event.visitor.last_seen_at_time().unwrap(),
        Some(datetime!(2026-09-16 09:39:58.731 UTC))
    );
    assert_eq!(read.consumed_at_time().unwrap(), None);
}
