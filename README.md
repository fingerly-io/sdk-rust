<p align="center">
  <a href="https://fingerly.io">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/fingerly-io/.github/main/assets/logo-dark.svg">
      <img src="https://raw.githubusercontent.com/fingerly-io/.github/main/assets/logo-light.svg" alt="Fingerly" height="44">
    </picture>
  </a>
</p>

<p align="center"><b>Fingerly for Rust</b><br>Read device intelligence events, verify webhooks and serve the browser SDK from your own domain.</p>

<p align="center">
  <a href="https://crates.io/crates/fingerly"><img src="https://img.shields.io/crates/v/fingerly?style=flat-square" alt="crates.io version"></a>
  <a href="https://github.com/fingerly-io/sdk-rust/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/fingerly-io/sdk-rust/ci.yml?style=flat-square&label=ci" alt="CI status"></a>
  <a href="https://github.com/fingerly-io/sdk-rust/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/rust-1.88%2B-orange?style=flat-square" alt="Rust 1.88 or newer">
  <a href="https://docs.fingerly.io/docs/sdks/rust"><img src="https://img.shields.io/badge/docs-docs.fingerly.io-111827?style=flat-square" alt="Documentation"></a>
</p>

<p align="center"><img src="https://raw.githubusercontent.com/fingerly-io/.github/main/assets/banner.webp" alt="Fingerly" width="100%"></p>

## What is this

The `fingerly` crate is the server-side SDK for Rust, async on Tokio. It reads
Fingerly events with a secret key, verifies webhook signatures and relays the
browser SDK's traffic through your own domain with a same-origin proxy. It is
for backends that protect signups, logins and payments from fraud and abuse.
[Fingerly](https://fingerly.io) identifies the device behind each session and
scores how suspicious it is.

## Getting started

1. **Prerequisites.** A Fingerly account and a secret key (`fly_sk_...`). See
   [API keys and environments](https://docs.fingerly.io/docs/api-keys). Rust
   1.88 or newer.
2. **Install.**

   ```sh
   cargo add fingerly
   ```

3. **Read an event.**

   ```rust
   use fingerly::{EventListParams, Fingerly, SuspectLevel};

   let fingerly = Fingerly::new(std::env::var("FINGERLY_SECRET_KEY")?)?;

   let read = fingerly.events().get(&request_id).await?;
   let event = read.event;
   let page = fingerly
       .events()
       .list(EventListParams::new().level(SuspectLevel::High).limit(50))
       .await?;
   ```

4. **Verify a webhook.**

   ```rust
   let ok = fingerly::verify_webhook(
       &std::env::var("FINGERLY_WEBHOOK_SECRET")?,
       &body,
       headers.get("x-fingerly-timestamp").and_then(|v| v.to_str().ok()),
       headers.get("x-fingerly-signature").and_then(|v| v.to_str().ok()),
   );
   ```

Full guide: [docs.fingerly.io/docs/sdks/rust](https://docs.fingerly.io/docs/sdks/rust).

## Choose what you need

| I want to | Use | Read |
| --- | --- | --- |
| Read an event after the browser identified a visitor | `Fingerly` and `events().get` / `list` | [Read events](#read-events) |
| Check a webhook delivery is genuine, then read it | `verify_webhook`, `WebhookVerifier` and `parse_webhook` | [Verify webhooks](#verify-webhooks) |
| Read or set an iOS device's two DeviceCheck bits | `device_check().query` / `write` | [DeviceCheck bits on iOS](#devicecheck-bits-on-ios) |
| Keep the browser SDK first-party, away from content blockers | `FingerlyProxy`, a `tower::Service` | [First-party proxy](#first-party-proxy-same-origin) |
| See AI crawlers that never run the page's JavaScript | `AgentSightings`, a `tower::Layer` | [AI crawlers on your server](#ai-crawlers-on-your-server) |

On this page: [Read events](#read-events) · [DeviceCheck bits on iOS](#devicecheck-bits-on-ios) · [Verify webhooks](#verify-webhooks) · [First-party proxy](#first-party-proxy-same-origin) · [AI crawlers on your server](#ai-crawlers-on-your-server) · [Features](#features) · [Requirements](#requirements) · [Development](#development-and-release-preparation) · [Documentation](#documentation) · [Help](#help) · [Licence](#licence)

## Read events

Event reads require `fly_sk_{production|staging|development}_…` keys. Requests
go to `https://api.fingerly.io`; `endpoint` on the builder overrides that for a
local API. Public, proxy, management, malformed and unsupported keys are
rejected before network access. Requests do not follow redirects. `get` and
`list` each perform one request and never retry.

`endpoint` is a bare origin only: `https://host` or `https://host:port`, with
no path, query, fragment, credentials, whitespace or control byte. Plain HTTP
is refused, except for `127.0.0.1`, `localhost` or `[::1]` with
`allow_insecure_loopback(true)`. Neither a construction error nor a connection
error repeats the endpoint or the key:

```rust
let fingerly = Fingerly::builder(std::env::var("FINGERLY_SECRET_KEY")?)
    .endpoint("http://127.0.0.1:8080")
    .allow_insecure_loopback(true)
    .build()?;
```

`Fingerly::new` returns a `Result`, so an invalid key or option fails at
construction and nothing is sent. The client holds a connection pool; build
one and clone it, and every clone shares the pool. Every client and proxy in
the process resolves names through one shared cache that performs a single
system lookup per host at a time and reuses it for 30 seconds, so a burst of
hundreds of requests reuses connections instead of opening one per request.
There is nothing to tune for a busy server. `Debug` output of every SDK value
shows keys and secrets as `[redacted]`.

### Deadlines and cancellation

Every request carries a deadline that covers reading the response body, so a
server that answers and then stalls times out like one that never answered. It
defaults to 5 seconds and is set with `.timeout(…)` on the builder.

Cancellation is ordinary Rust cancellation: drop the future and the request
stops. There is no separate cancellation token to thread through.

### Errors

Every call returns `fingerly::Result<T>`, whose error is one `Error` enum:

| Variant | When |
| --- | --- |
| `Config` | An option was rejected. Nothing was sent, and a retry will not help. |
| `Api` | The API answered with a status outside 2xx, redirects included. |
| `Timeout` | The request deadline elapsed. |
| `Connection` | The API could not be reached, or the connection failed mid-response. |
| `Decode` | The body was not the JSON this SDK expects, or was over 4 MiB. |

`Error::Api` carries `status`, and optional `code`, `details`, `request_id`
and `retry_after`. The secret key is stripped from all of them, and the
response body is never echoed into a message. `retry_after` is the number of
seconds from the `Retry-After` header, also reachable as
`error.retry_after()`; the SDK never retries a read itself. Only a
DeviceCheck spend is retried, as [DeviceCheck bits on iOS](#devicecheck-bits-on-ios)
describes.

```rust
match fingerly.events().get(&request_id).await {
    Ok(read) => { /* read.event is the event object */ }
    Err(error) if error.is_event_pending() => {
        let wait = error.retry_after().unwrap_or(2); // seconds
        /* not recorded yet: try again after `wait`, or verify asynchronously */
    }
    Err(error) if error.is_event_not_found() => { /* never issued, or past retention */ }
    Err(error) if error.status() == Some(429) => {
        let wait = error.retry_after().unwrap_or(1); // seconds
        /* back off for at least `wait` */
    }
    Err(error) => return Err(error),
}
```

A `404` from `get` carries one of two codes, each with a predicate, so
neither needs a status-and-code check:

| Predicate | Meaning |
| --- | --- |
| `error.is_event_pending()` (`ApiError::is_pending()`) | The request id was accepted but its event is not recorded yet. It is not a verdict. Try again after `error.retry_after()` seconds, or verify asynchronously, for example from a webhook. The SDK never retries on its own. |
| `error.is_event_not_found()` (`ApiError::is_not_found()`) | The request id was never issued for this key's environment, or the event is past the 30-day retention. |

### The event object

`get` returns an `EventRead`: `event`, the event object, with `has_document`,
`consumed_at` and `document` beside it. `list` returns an `EventList` of event
objects in `rows`, with `page` and `page_size`. The identification webhooks
carry the same `EventObject` (see [Verify webhooks](#verify-webhooks)).

| Field | Type | What it holds |
| --- | --- | --- |
| `request_id`, `project_id`, `occurred_at` | `String` | The identification, its project, and when it happened (RFC 3339 in UTC) |
| `environment` | `Environment` | The environment of the key that sent the report |
| `origin`, `tag` | `Option<String>` | The page origin a browser sent, and your own reference |
| `state`, `state_reason` | `EventState`, `Option<StateReason>` | `Enriched`, or `Unavailable` with the reason |
| `page` | `Option<EventPage>` | `host` and `path` of the page the report came from |
| `visitor` | `EventVisitor` | `id`, `kind`, `identifiable`, `is_new`, `confidence` (0 to 100), `first_seen_at`, `last_seen_at`, and `ai` for an AI agent |
| `risk` | `Option<EventRisk>` | `score`, `level` and the `threshold` it was banded against |
| `signals` | `Option<EventSignals>` | One field per signal group, each an `Option<EventSignalGroup>` |
| `device` | `EventDevice` | `platform`, `kind`, `os`, and `agent` (`name`, `version`) |
| `sdk` | `EventSdk` | The SDK's `platform` and `version`, and the `key_id` it used |
| `network` | `Option<EventNetwork>` | `ip_network`, `asn` (`number`, `name`), `location` (`country_code`, `country_name`) and `anonymity` |
| `velocity` | `Option<EventVelocity>` | Counts over `minutes_5`, `hours_1` and `hours_24` |

Every key is always in the response. A key with no value is `null`, which
reads as `None`, so `None` always means the server said there is no value; a
response missing a key, or with an `occurred_at` that is not RFC 3339, fails
with `Error::Decode`. Each `None` has one
meaning, written on its field: `risk` and `signals` are `None` on an unscored
event, `network` when the request had no usable address, `velocity` when
nothing was counted, `visitor.id` when `visitor.identifiable` is false, and
`visitor.ai` unless `visitor.kind` is `VisitorKind::AiBot`.

`EventObject::raw`, `EventRead::raw` and `EventList::raw` keep what arrived
exactly, so a key the API adds later is reachable without an SDK upgrade.

### Unscored events

`risk` is `None` when the event was not scored, which must never be read as a
score of zero: a visitor about whom nothing fired scores 0, while a
submission that was never enriched has no score at all. `score()` and
`is_scored()` state that distinction at the call site.

```rust
let Some(score) = event.score() else {
    // Unscored. Decide on something else; do not treat it as clean.
    return Ok(Decision::Review);
};
```

### Signal groups

`signals` says what each signal group found, so "not found" reads apart from
"not checked". Each group has a field of type `Option<EventSignalGroup>`:
`result` is a `CheckResult` (`Found`, `NotFound`, `NotChecked`), `confidence`
is set when found, `partial` when some of the group's signals could not run,
`reason` (a `CheckReason`) when not checked, and `fired` lists the signals
that counted, each with its `signal`, `weight` and `confidence`. A group is
`None` when the event did not record it, such as a group added after the
event. A group this build does not know yet lands in `EventSignals::other`
under its key; `signals.get(Signal::Vpn)` reads either, and
`signals.found()` walks the groups that were found.

```rust
use fingerly::{CheckReason, CheckResult, Signal};

if let Some(vpn) = event.signals.as_ref().and_then(|signals| signals.get(Signal::Vpn)) {
    match vpn.result {
        CheckResult::Found => {
            for fired in &vpn.fired {
                println!("{} added {}", fired.signal, fired.weight);
            }
        }
        CheckResult::NotChecked if vpn.reason == Some(CheckReason::NotSupported) => {
            /* this platform does not run the group */
        }
        // Not found does not prove absence, and new values may appear.
        _ => {}
    }
}
```

`network.anonymity` is what the address is: `Anonymity::Tor`, `Relay`,
`Vpn`, `Proxy`, `Hosting`, or `Anonymity::None` for an ordinary address.
`signals` is what counted against the visitor under the project's
weighting, so the two can differ: an address classified `Anonymity::Vpn` can
still have `signals.vpn` not found.

### Visitor times and counts

`visitor.first_seen_at` and `visitor.last_seen_at` are RFC 3339 strings; with
the `time` feature, `first_seen_at_time()` and `last_seen_at_time()` parse
them, as `EventObject::occurred_at_time()` and `EventRead::consumed_at_time()`
do theirs. `last_seen_at` is `None` on a first visit.

`velocity` holds three windows, `minutes_5`, `hours_1` and `hours_24`, each
with four counts: `events` for this visitor, `ip_events` for this address,
and `distinct_networks` and `distinct_countries`, the distinct networks (an
IPv4 /24 or an IPv6 /40) and countries this visitor came from, this request's
included. `distinct_networks` stops at 48, meaning 48 or more, and
`distinct_countries` at 16, meaning 16 or more. Each count is an
`Option<u32>`, `None` when it was not counted: `events` and the distinct
counts when the visitor was not identifiable, `ip_events` when there was no
address.

### Read an event you just identified

```rust
let read = fingerly.events().get(&request_id).await?;
```

If the event is not recorded yet, the error has `is_event_pending()` and a
`retry_after()`: try again after that many seconds, or verify asynchronously.
`is_event_not_found()` means the request id was never issued or the event is
past retention.

The archived `document` arrives moments after the event itself, so check
`has_document` rather than assuming it is there, and call
`read.parse_document()?` to decode it into `Option<EventDocument>` (including
`Attestation` and `EventRiskReport`). When a submission is unidentifiable
(`!event.is_identifiable()`), `event.visitor.id` is `None`.

Every closed set the API reports is an enum with a variant per value and an
`Other(String)` variant that keeps a value this build does not know, so one
the server adds later still deserializes. Match or compare on the variants,
not on strings; `From<&str>` builds one, `as_str()` gives the wire value back,
and every enum is `#[non_exhaustive]`:

| Enum | Fields | Variants |
| --- | --- | --- |
| `Signal` | the keys of `EventSignals` (groups), `EventFiredSignal::signal` and `EventRiskTrigger::signal` (signals) | `Vpn`, `Bot`, `FingerprintSuppressed`, `AttestationFailed`, `InstrumentationDetected`, `VpnPublic`, `Instrumentation`, ... (every group and signal) |
| `SuspectLevel` | `EventRisk::level`, `EventRiskReport::level`, `EventListParams::level` | `Low`, `Medium`, `High` |
| `Confidence` | `EventSignalGroup::confidence`, `EventFiredSignal::confidence`, `EventRiskTrigger::confidence` | `Low`, `Medium`, `High` |
| `CheckResult` | `EventSignalGroup::result` | `Found`, `NotFound`, `NotChecked` |
| `CheckReason` | `EventSignalGroup::reason` | `NoHistory`, `Learning`, `NotInReport`, `NotSupported` |
| `AttestationState` | `Attestation::state` | `Attested`, `NotAttested`, `Failed` |
| `AttestationStatus` | `Attestation::status` | `Verified`, `Indeterminate`, `Invalid`, `Absent`, `Unconfigured` |
| `AttestSkippedReason` | `Attestation::attest_skipped` | `NotOffered`, `Unsupported`, `ChallengeUnavailable`, `KeyError`, `Timeout`, `Backoff`, `InstallUnavailable` |
| `EventState` | `EventObject::state` | `Enriched`, `Unavailable` |
| `StateReason` | `EventObject::state_reason` | `NoIpDatabase`, `ClientAddressUnusable`, `IpDatabaseNotLoaded`, `IpDatabaseRecordUnreadable`, `NoEnricherConfigured`, `Unknown` |
| `Anonymity` | `EventNetwork::anonymity` | `Tor`, `Relay`, `Vpn`, `Proxy`, `Hosting`, `None` |
| `Browser` | `EventDeviceAgent::name`, a `String` that names apps, crawlers, AI agents and tools too, so keep a default branch. Compare with `Browser::Chrome.as_str()` | `Brave`, `Chrome`, `DuckDuckGo`, `Edge`, `Firefox`, `Opera`, `Safari`, `SamsungInternet`, `TorBrowser`, `Vivaldi`, `YandexBrowser` |
| `OperatingSystem` | `EventDevice::os` | `Android`, `ChromeOs`, `Ios`, `Linux`, `MacOs`, `Windows` |
| `DeviceKind` | `EventDevice::kind` | `Desktop`, `Mobile`, `Tablet`, `Server` |
| `RiskPlatform` | `EventDevice::platform`, `EventRiskReport::platform` | `Web`, `Ios`, `Android` |
| `SdkPlatform` | `EventSdk::platform`, `EventDocumentSdk::platform` | `Web`, `Ios`, `Android`, `ReactNativeIos`, `ReactNativeAndroid`, `FlutterIos`, `FlutterAndroid`, `LynxIos`, `LynxAndroid` |
| `VisitorKind` | `EventVisitor::kind`, `EventListParams::kind`, `AgentAnswer::visitor_kind` | `Human`, `AiBot`, `Automation`, `SearchCrawler`, and `Unknown` (only in an agent sightings answer: a request the server could not use) |
| `AiAgentId` | `EventAi::id`, `AiAgent::id`, `EventListParams::ai_agent` | `Gptbot`, `OaiSearchbot`, `ChatgptUser`, `ChatgptAgent`, `ClaudeAgent`, `ClaudeUser`, `ClaudeSearchbot`, `Claudebot`, `ClaudeWeb`, `AnthropicAi`, `GoogleAgent`, `GoogleNotebooklm`, `GeminiDeepResearch`, `GoogleCloudvertexbot`, `PerplexityUser`, `Perplexitybot`, `MetaExternalfetcher`, `MetaExternalagent`, `MetaWebindexer`, `AmznUser`, `AmznSearchbot`, `Amazonbot`, `MistralaiUser`, `Duckassistbot`, `Bytespider`, `Ccbot`, `Youbot`, `Diffbot`, `CohereAi`, `Timpibot`, `Omgili`, `Imagesiftbot`, `Ai2bot`, `Browserbase`, `AnchorBrowser` |
| `AiProvider` | `EventAi::provider`, `AiAgent::provider`, `EventListParams::ai_provider` | `Openai`, `Anthropic`, `Google`, `Perplexity`, `Meta`, `Amazon`, `MistralAi`, `Duckduckgo`, `Bytedance`, `CommonCrawl`, `YouCom`, `Diffbot`, `Cohere`, `Timpi`, `WebzIo`, `Imagesift`, `AllenInstituteForAi`, `Browserbase`, `AnchorBrowser` |
| `AiPurpose` | `EventAi::purpose`, `AiAgent::purpose`, `EventListParams::ai_purpose` | `Training`, `Search`, `UserFetch`, `Agent` |
| `AiRuntime` | `EventAi::runtime`, `AiAgent::runtime` | `ProviderCloud`, `HostedBrowser`, `UserDevice` |
| `AiVerificationMethod` | `EventAiVerification::method`, `AiVerification::method` | `Signature`, `IpList`, `ReverseDns`, `None` |
| `AiVerificationResult` | `EventAiVerification::result`, `AiVerification::result` | `Pass`, `Fail`, `NotAttempted` |
| `Environment` | `EventObject::environment` | `Production`, `Staging`, `Development` |
| `RiskSource` | `EventRiskReport::source` | `Key`, `Organization`, `Default` |
| `RefusalReason` | `Refusal::reason` | `ExpiredKey`, `RevokedKey`, `OriginNotAllowed`, `SecretKeyInApp`, `AppNotConfigured`, `AppNotAllowed`, `OrganizationSuspended`, `BillingBlocked`, `NoCredit`, `RateLimited` |
| `RateLimitScope` | `ApiError::rate_limit_scope()`, a string, and `Refusal::scope` | `Key`, `Organization`, `OrganizationNonproduction`, `OrganizationReserve`, `ProjectShare`, `Address`, `Daily` |
| `BillingStatus` | `previous_status` and `current_status` in the data of a `billing.status_changed` webhook | `Free`, `Active`, `PastDue`, `Blocked` |
| `VerifyReason` | `Verification::reason` | `Ok`, `NotFound`, `TooOld`, `TagMismatch`, `Unidentifiable`, `Unscored`, `AlreadyConsumed` |
| `WebhookEventType` | `WebhookEvent::event_type` | `IdentificationCompleted`, `IdentificationRefused`, `VisitorSuspect`, `BillingStatusChanged`, `UsageDailySettled`, `Test` |
| `WebhookEnvironment` | `WebhookEvent::environment` | `Live`, `Test` |

A native `Attestation` also carries `attest_skipped` (the app's reason for
sending no proof) and `downgrade` (the report named an install an attested
device owns).

`visitor.kind` says what sort of client made the request. When it is
`VisitorKind::AiBot`, `visitor.ai` is an `EventAi` naming the agent: `id` and
`provider` (fixed identifiers, such as `AiAgentId::ChatgptAgent` and
`AiProvider::Openai`, `None` when `declared` is false), `name` and
`provider_name` (display text, such as `ChatGPT agent` and `OpenAI`),
`purpose`, `runtime`, `declared`, and `verification` with its `method` and
`result`. On every other event `ai` is `None`. Code compares `id` and
`provider`, never `name`, `provider_name` or `device.agent`, which can change.
`id` names a claim, so a decision to let an agent in also checks that
`verification.result` is `AiVerificationResult::Pass`.
The result is `AiVerificationResult::Pass` (confirmed to come from
the operator it names), `AiVerificationResult::Fail` (the name is borrowed:
the request did not come from that operator) or
`AiVerificationResult::NotAttempted` with method `AiVerificationMethod::None`
(it could not be confirmed; the name is only the client's claim).
`verification.method` names which check confirmed it, such as
`AiVerificationMethod::Signature` or `AiVerificationMethod::IpList`. Only clients that run the browser
SDK produce events, so a crawler that does not run JavaScript never appears.
`EventListParams` narrows a listing by `kind`, `ai_agent` (an `AiAgentId`),
`ai_provider` (an `AiProvider`) and `ai_purpose`, next to `visitor` and
`level`:

```rust
use fingerly::{AiAgentId, AiVerificationResult, EventListParams, VisitorKind};

let list = fingerly
    .events()
    .list(
        EventListParams::new()
            .kind(VisitorKind::AiBot)
            .ai_agent(AiAgentId::ChatgptAgent),
    )
    .await?;
for event in &list.rows {
    if let Some(ai) = &event.visitor.ai {
        if ai.id == Some(AiAgentId::ChatgptAgent)
            && ai.verification.result == AiVerificationResult::Pass
        {
            // OpenAI's agent, verified.
            println!("{} by {}", ai.name, ai.provider_name);
        }
    }
}
```

### Verify a backend action

Verify the event with a server-only key, then apply your own policy to the
server's verdict. Do not authorize an action using scores or visitor
identifiers supplied by the browser. Tags correlate events; they do not
replace your application's authentication. Never put a personal identifier
(user ID, email, install ID, advertising ID) in a tag: the server keeps tags
in long-lived rollups.

`fingerly.events().verify(request_id, options)` reads the event and runs these
checks in order, stopping at the first that fails. It returns a
`Verification` whose `ok` is `false` and whose `reason` names that check, as a
`VerifyReason` with the wire value from `as_str()`:

1. `not_found`: there is no such event (never issued, or past retention).
2. `too_old`: it happened more than `max_age_seconds` ago (300 by default).
   A time in the future passes.
3. `tag_mismatch`: a `tag` was given and the event's tag is not exactly that.
   Without a `tag` this check is skipped; an empty `tag` is refused with
   `Error::Config`.
4. `unidentifiable`: the event's `visitor.identifiable` is false.
5. `unscored`: the event's `risk` is `None`.
6. `already_consumed`: the event was consumed before.

Consuming comes last and happens only when every other check passes, so one
event backs one decision: the first `verify` consumes it, and any later one
answers `already_consumed`. Pass `.consume(false)` to check without consuming.
When everything passes, `ok` is `true`, `reason` is `VerifyReason::Ok` and
`reason_str()` is `""`. `event` holds the event object read, and is `None`
only for `not_found`.

`verify` never judges the score, the level or the signals: that policy stays
with you, on the event it returns. Any other failure is returned as an error,
including `event_pending`, which is not a verdict. A read missing a key or
with an unreadable `occurred_at` fails with `Error::Decode`, as from `get`,
and nothing is consumed.

```rust
use fingerly::{Error, Fingerly, Signal, SuspectLevel, VerifyOptions};

enum Verdict {
    Allow,
    Refuse,
    /// Not decided yet: ask the caller to come back after this many seconds.
    Pending(u64),
}

async fn verify(fingerly: &Fingerly, request_id: &str, tag: &str) -> Result<Verdict, Error> {
    let verification = match fingerly
        .events()
        .verify(request_id, VerifyOptions::new().tag(tag))
        .await
    {
        Ok(verification) => verification,
        // Not decided yet, not fraud.
        Err(error) if error.is_event_pending() => {
            return Ok(Verdict::Pending(error.retry_after().unwrap_or(2)));
        }
        Err(error) => return Err(error),
    };
    if !verification.ok {
        // verification.reason_str() says which check failed.
        return Ok(Verdict::Refuse);
    }
    let Some(event) = verification.event else {
        return Ok(Verdict::Refuse);
    };
    // Your score policy. `verify` already refused an unscored event.
    if event.risk.as_ref().is_some_and(|risk| risk.level == SuspectLevel::High) {
        return Ok(Verdict::Refuse);
    }
    let signals = event.signals.as_ref();
    let attestation_failed = signals.and_then(|signals| signals.get(Signal::AttestationFailed));
    if attestation_failed.is_some_and(|group| group.is_found()) {
        return Ok(Verdict::Refuse);
    }
    Ok(Verdict::Allow)
}
```

`fingerly.events().consume(request_id)` consumes an event on its own. The
first call returns a `ConsumedEvent` (`request_id`, `consumed_at` as RFC 3339,
`first`); every later one fails with an error for which
`error.is_event_already_consumed()` is true and `error.consumed_at()` says
when the first call landed. Like a read, it is never retried.

## DeviceCheck bits on iOS

When DeviceCheck is turned on for your project's Apple key, Fingerly holds two
DeviceCheck tokens of an iOS identification for one hour, a read token and a
write token. Your backend spends each once, with this client: the read token
to read the device's two bits, the write token to set them. Apple keeps the
bits per device for your developer team, and they survive a reinstall. They
mean what you decide; Fingerly never reads or keeps them.

Apple treats a DeviceCheck token as single-use, so each held token pays for
one call, and one identification supports one read and one write. To check a
device and then mark it, such as for a once-per-device free trial, do both on
the identification that asks for the trial:

1. Query the bits. If the bit says the device already had one, refuse it.
2. Otherwise record the grant in your own data, then write the bit with the
   same request ID. Until the write lands, your own record of the grant is
   what stops a second trial.

```rust
use fingerly::{DeviceCheckWrite, Error, Fingerly};

/// bit0 means "this device has had a free trial". The meaning is yours.
async fn trial_used_on_device(fingerly: &Fingerly, request_id: &str) -> Result<bool, Error> {
    match fingerly.device_check().query(request_id).await {
        Ok(bits) => Ok(bits.found && bits.bit0),
        // No token for this event: decide without the bits, not a verdict.
        Err(error) if error.is_device_check_not_held() || error.is_device_check_spent() => Ok(false),
        Err(error) => Err(error),
    }
}

/// Called with the same request ID, once the grant is in your own data.
async fn mark_trial_used(fingerly: &Fingerly, request_id: &str) -> Result<bool, Error> {
    match fingerly
        .device_check()
        .write(request_id, DeviceCheckWrite::new().bit0(true))
        .await
    {
        Ok(_) => Ok(true),
        // Keep your record unmarked and write at a later identification.
        Err(error) if error.is_device_check_not_held() || error.is_device_check_spent() => Ok(false),
        Err(error) => Err(error),
    }
}
```

`query` returns `DeviceCheckBits` (`found`, `bit0`, `bit1`, and
`last_update` as `YYYY-MM` when Apple holds bits). `write` takes the bits to
set and returns `DeviceCheckWriteResult` with each bit it set; a bit left out
keeps its value, and a write that names neither bit is refused with
`Error::Config` before anything is sent.

A `503 device_check_unavailable`, a timeout or a connection failure leaves the
token held. The client retries those twice, with the identical request,
because the API accepts a retry of a held token only when it repeats the first
request: a second read, or a write with other bits, answers
`409 device_check_spent`. If it still fails, retry the same call yourself
within the hour. Nothing else is retried. Each answer has a predicate on
`Error`:

| Status | Code | Predicate |
| --- | --- | --- |
| 404 | `device_check_not_held` | `is_device_check_not_held()` |
| 409 | `device_check_spent` | `is_device_check_spent()` |
| 409 | `device_check_busy` | `is_device_check_busy()` |
| 409 | `credential_unavailable` | `is_credential_unavailable()` |
| 422 | `bits_required` | `is_bits_required()` |
| 422 | `apple_rejected` | `is_apple_rejected()`, with Apple's status in `apple_status()` |
| 503 | `device_check_unavailable` | `is_device_check_unavailable()` |

Never rely on the bits as the only fraud check, and give customers a way to
have them reset, which is a write of `false` at their next identification.

## Verify webhooks

The call is in [Getting started](#getting-started). Verify the exact raw bytes
before decoding them: re-serialising them changes the digest.

| Behaviour | Detail |
| --- | --- |
| What a signature covers | the timestamp and the body |
| Replay tolerance | five minutes by default, changed with `WebhookVerifier::new(secret).tolerance(…)` |
| Secret rotation | any matching signature among the first 32 in the comma-separated header is accepted |
| Malformed or missing input | a `false` result, never a panic |
| Deduplication | verification proves authenticity and freshness only; persist processed `WebhookEvent::id` values as well |

Once the body verifies, `parse_webhook(&body)?` decodes it into a
`WebhookEvent`: the envelope every delivery shares (`id`, `event_type`,
`version`, `organization_id`, `environment`, `created_at`) and `data`, a
`WebhookData` decoded by type:

| `event_type` | `data` |
| --- | --- |
| `WebhookEventType::IdentificationCompleted`, `WebhookEventType::VisitorSuspect` | `WebhookData::Event`, the same `EventObject` the event read answers |
| `WebhookEventType::IdentificationRefused` | `WebhookData::Refusal`, a `Refusal`: `request_id`, `sdk_key_id`, `project_id` (`None` when the request named no key that exists), `reason`, `status`, `retry_after_seconds`, `scope` and `suppressed` |
| any other type | `WebhookData::Other`, the raw JSON, so a new event type needs no SDK upgrade |

For an event at `SuspectLevel::High`, Fingerly sends both
`identification.completed` and `visitor.suspect` with the same `data`, so
subscribe an endpoint to only one of the two.

```rust
use fingerly::{parse_webhook, verify_webhook, SuspectLevel, WebhookData};

if !verify_webhook(&secret, &body, timestamp, signature) {
    return refuse();
}
let delivery = parse_webhook(&body)?;
match &delivery.data {
    WebhookData::Event(event) => {
        if event.risk.as_ref().is_some_and(|risk| risk.level == SuspectLevel::High) {
            /* review event.visitor.id */
        }
    }
    WebhookData::Refusal(refusal) => println!("refused: {}", refusal.reason),
    _ => {}
}
```

Webhook verification and parsing need neither an HTTP stack nor an async
runtime, so
`default-features = false` leaves a build that pulls in neither:

```toml
fingerly = { version = "1", default-features = false }
```

## First-party proxy (same-origin)

Content blockers refuse browser requests to third-party APIs, and a refused
identification is a visitor never identified. Mount the proxy on a path of your
own site and those requests become first-party. The proxy key is what lets that
hop declare the visitor's real address, origin and user agent; a public key
alone never can, so nobody can spoof them.

Create a proxy in the dashboard (**Integration > Proxy keys**), then mount the
service at the path it issued, here `/k7x2qm4a`. `FingerlyProxy` implements
`tower::Service` over `http::Request`, which axum mounts directly and hyper
serves through `hyper_util`:

```toml
[dependencies]
fingerly = "1"
axum = "0.8"
tokio = { version = "1", features = ["full"] }
```

```rust
use std::net::SocketAddr;

use axum::extract::ConnectInfo;
use fingerly::FingerlyProxy;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = FingerlyProxy::builder()
        .proxy_key(std::env::var("FINGERLY_PROXY_KEY")?)
        .client_ip(|parts| {
            // The header your load balancer or CDN sets, else the TCP peer.
            if let Some(address) = parts.headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
                return address.to_owned();
            }
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(peer)| peer.ip().to_string())
                .unwrap_or_default()
        })
        .path("/k7x2qm4a")
        .build()?;

    // The proxy is the fallback too, so near misses such as `/k7x2qm4a/` get
    // the proxy's own uncacheable 404 instead of the router's.
    let app = axum::Router::new()
        .route_service("/k7x2qm4a", proxy.clone())
        .fallback_service(proxy);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    // ConnectInfo is only there when the app is served with it.
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
```

Trust that header only when traffic can reach the server through that load
balancer or CDN alone; otherwise a visitor can set it.

> **`client_ip` is the one thing you must get right.** Resolve it from a header
> your own infrastructure sets, such as your load balancer's or CDN's, and fall
> back to the TCP peer. Never read the left-most `X-Forwarded-For` value: the
> visitor writes it. The callback receives the request's `Parts`, so a
> framework extension such as axum's `ConnectInfo` is reachable from inside
> it. It must return exactly one IPv4 or IPv6 address. Anything else (empty, a
> list, a port) is a configuration error: the proxy answers `500` with "The
> client IP callback returned no valid address", calls nothing upstream, and
> reports it once.

Then point the browser SDK at the same path:

```ts
const fingerly = await load({ apiKey: 'fly_pk_…', endpoints: '/k7x2qm4a' })
```

For a framework that does not speak `tower`, such as actix-web, warp or Rocket,
`proxy.handle(request).await` takes an `http::Request` and returns an
`http::Response` directly. Those frameworks hand you the body already read, so
rebuild the request around it, keep the raw request target as its URI, and set
`.path(…)`: those routers can also match percent-encoded, trailing-slash or
doubled-slash forms of the path, and the proxy compares the raw target exactly.
Give the framework's own body limit room for
`max_body_bytes` (actix-web's `PayloadConfig` defaults to 256 KiB), and bound
its body read yourself, because `timeout` only starts once `handle` is called.

### What the proxy does

| Rule | Behaviour |
| --- | --- |
| Upstream | Browser and proxied native client SDKs post a single `v: 3` identification envelope to the one path, and the proxy forwards its raw request body bytes verbatim, as a `POST`, to Fingerly's one ingest URL, `https://api.fingerly.io/api/v1/ingest` (`api_version` changes the `v1`). |
| Other methods | `405` for anything other than `POST` (plus `OPTIONS` when `allowed_origins` is configured). |
| Subpaths | `404` |
| Event reads | Need a secret key and stay unreachable from a browser by construction. |
| Proxy key | Only a proxy key, `fly_px_{production\|staging\|development}_…`; `build()` returns a configuration error when it is missing or malformed. |
| Public key | The caller's `x-api-key` must be a public key, `fly_pk_…`, from the same environment as the proxy key. A missing header, a public key of another environment, a secret `fly_sk_` key or any other value gets `401` (`text/plain; charset=utf-8`, `Cache-Control: no-store`) with nothing forwarded. |
| Keys sent upstream | Every request carries the proxy key as `x-fingerly-proxy-key` and the browser's public key as `x-api-key`; a secret key is never sent. |
| Sanitize and restore | All incoming `x-fingerly-*`, `cookie` and `authorization` headers are stripped, restoring `x-fingerly-sdk-platform` only when it matches an exact lowercase native or bridge platform (`ios`, `android`, `react-native`, `react-native-ios`, `react-native-android`, `flutter`, `flutter-ios`, `flutter-android`, `lynx-ios`, `lynx-android`, `capacitor`, `kotlin-multiplatform`). |
| One channel | When `Origin` is present it is sent as `x-fingerly-origin` and the platform header is not sent, as on a direct call to the API. |
| No origin and no platform | `400` (`missing_origin`), rejected locally. `x-fingerly-origin` is never synthesized from `Host`, `Referer` or the request URL. |
| Body size | Bodies over 1 MiB get `413`. |
| Forwarded upstream | Alongside verified proxy metadata (`x-fingerly-host` included), only `content-type`, `x-api-key`, `user-agent`, `idempotency-key`, `sec-fetch-*`, `sec-ch-ua-*` and `signature`, `signature-input` and `signature-agent` (each dropped when over 4096 bytes). Customer cookies and authorization headers never are. |
| Proxy identity | The proxy reports itself upstream as `rust/1.0.0`, which the dashboard shows per proxy. |
| Relayed back | Only `Content-Type`, `X-Request-Id`, `RateLimit-Limit`, `RateLimit-Remaining` and `Retry-After`, plus `Cache-Control: no-store`, so nothing on the response names Fingerly. |
| Deadline | One deadline, `timeout` (5 seconds by default), covers reading the browser's body and the whole upstream exchange, so a trickling answer cannot stretch it. |
| Deadline passes during the upstream call | `504` |
| Any other upstream failure | `502`: refused, reset, DNS, a truncated or malformed answer, an answer over 4 MiB, a redirect, a status outside 200 to 599. |
| Redirects | Never followed, also with a caller-supplied `http_client_builder`. |
| Browser too slow to send its body | `408` |
| Error responses | Each carries a short `text/plain` body and `Cache-Control: no-store`. |
| Broken upstream | The answer is read in full before anything is relayed, so a broken upstream never reaches the browser as a `200`. |
| Visitor disconnects | Dropping the service future cancels the upstream call. |

Each upstream failure is reported once: to `on_error` if you set one,
otherwise as one `tracing` warning under the `fingerly::proxy` target. The line
names the kind of failure only, never the key or the upstream address.

```rust
let proxy = FingerlyProxy::builder()
    .proxy_key(std::env::var("FINGERLY_PROXY_KEY")?)
    .client_ip(|_parts| "203.0.113.7".to_owned())
    .on_error(|failure| eprintln!("identification proxy: {failure}"))
    .build()?;
```

Set `path` wherever the service sees the original path. The proxy then answers
only that path, exactly: a trailing or doubled slash, a dot segment, an encoded
character, a different case or a path under it all get `404` with
`Cache-Control: no-store`, and only an exact uppercase `POST` is forwarded.
Mounted as the fallback as well, as above, the proxy gives that answer for
every near miss. An application with a fallback of its own keeps it, mounts
only the route, and the router answers paths next to it. Without `path`, the
proxy answers whatever the router sends it.

Do not set it under `nest_service` or any other router that strips the mount
before the service sees it: the path would never match.

`upstream` is for a test harness and is a bare origin only: `https://host` or
`https://host:port`, with no path, query, fragment, credentials, whitespace or
control byte. Plain HTTP is refused, except for `127.0.0.1`, `localhost` or
`[::1]` with `allow_insecure_loopback(true)`:

```rust
let proxy = FingerlyProxy::builder()
    .proxy_key(std::env::var("FINGERLY_PROXY_KEY")?)
    .upstream("http://127.0.0.1:8080")
    .allow_insecure_loopback(true)
    // ...
    .build()?;
```

## AI crawlers on your server

Most AI crawler and fetcher requests (GPTBot, ClaudeBot and the like) load a
page without running its JavaScript, so they never reach the browser SDK and
leave no event. `AgentSightings` reports the pages your server served to
Fingerly, in the background, and remembers what Fingerly answered about each
one. The console's AI traffic view then counts them, and your handlers can ask
what sent a request.

It runs under your secret key, on the `Fingerly` client's connection pool, and
mounts as a `tower::Layer`, which axum takes directly:

```rust
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension};
use axum::response::Html;
use axum::routing::get;
use fingerly::{AgentLookup, AgentSightings, AiVerificationResult, Fingerly, VisitorKind};
use tokio::signal::unix::{signal, SignalKind};

async fn home(Extension(lookup): Extension<AgentLookup>) -> Html<&'static str> {
    if let Some(ai) = lookup.ai() {
        if ai.verification.result == AiVerificationResult::Fail {
            // An AI agent's name, sent from an address its operator does not
            // publish. Decide what that means for your site.
        }
    }
    if lookup.visitor_kind() == Some(&VisitorKind::SearchCrawler) {
        // A search engine's crawler, as the server classified it.
    }
    // AgentLookup::Unknown: serve as usual.
    Html("<h1>Welcome</h1>")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fingerly = Fingerly::new(std::env::var("FINGERLY_SECRET_KEY")?)?;
    let sightings = AgentSightings::builder(&fingerly)
        .client_ip(|parts| {
            // The header your load balancer or CDN sets, else the TCP peer.
            if let Some(address) = parts.headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
                return address.to_owned();
            }
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(peer)| peer.ip().to_string())
                .unwrap_or_default()
        })
        .build()?;

    let app = axum::Router::new()
        .route("/", get(home))
        .layer(sightings.layer());
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    // Docker, Kubernetes and systemd stop a service with SIGTERM; Ctrl-C sends
    // SIGINT. Without graceful shutdown `serve` never returns and the
    // sightings still buffered are lost.
    let mut terminate = signal(SignalKind::terminate())?;
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
        })
        .await?;

    // Send what is still buffered before the process exits.
    sightings.close().await;
    Ok(())
}
```

`client_ip` is the same callback, with the same rules, as the proxy's: one
IPv4 or IPv6 address from a header your own infrastructure sets, else the TCP
peer, and never the left-most `X-Forwarded-For` value. A request it returns no
address for is not reported, and that is reported once a minute.

### Asking what sent a request

The layer puts an `AgentLookup` in every request's extensions. Elsewhere,
`sightings.lookup(&request)` or `sightings.lookup_parts(&parts)` answers the
same. A lookup reads memory only: it never waits on the network and never
fails. It returns `AgentLookup::Known` with the server's answer
(`visitor_kind`, `agent`, and for an AI agent the `ai` object with whether
its claim was confirmed) when the server has answered for this exact user agent,
address and `Signature-Agent` and the answer has not expired, and
`AgentLookup::Unknown` otherwise. Treat `Unknown` as "serve as usual".

The first request from a client is always `Unknown`: it is reported after its
response, and the answer arrives with the next flush. A request carrying
`Signature` and `Signature-Input` is never remembered, so its lookup is always
`Unknown`; its answer still reaches the console. A request the
server could not use is answered `VisitorKind::Unknown` with a `ttl` of 0, so
it is never remembered either and its lookup stays `Unknown`; the rest of its
batch is answered as usual.

### Which responses are reported

| Rule | Behaviour |
| --- | --- |
| By default | Responses with a `Content-Type` of `text/html` or `application/xhtml+xml`, and every request for `/robots.txt`, `/llms.txt` and `/llms-full.txt`, whatever the status. |
| `content_types([...])` | Replaces the default content types. Compared with the media type, without parameters and ignoring case. |
| `include_paths([...])` | Path prefixes reported whatever their content type. |
| `exclude_paths([...])` | Path prefixes never reported. They win over everything else. |
| Never | Static assets, API routes and health checks unless you include them. Nothing is ever chosen by user agent, address or any request header. |

The report is made once your service has produced the response, and never
delays it.

### What is sent

| Sent | Never sent |
| --- | --- |
| The `User-Agent` and the method as received (a request with either over 4096 bytes is not reported), the client address from `client_ip`, the `Host`, the `Signature`, `Signature-Input` and `Signature-Agent` headers (each left out over 4096 bytes), and how many times the same request was served since the last report. | The path, the query string, cookies, `Authorization`, any other header, the request body and the response. None of the reported fields is logged. |

### Memory, batching and failures

- Answers are kept in a least-recently-used cache, per process: 4096 entries by
  default (about 1.5 MB), up to 65536 with `cache_capacity` (about 25 MB). Each
  answer is kept for the `ttl` the server gave it, and all of them are dropped
  when the server's `rules_version` changes.
- Repeats of the same request are folded into one pending report with a count,
  so a crawler fetching a thousand pages is a handful of items. At most 1000
  requests are pending; past that a new request is not buffered (it stays
  `Unknown`) and `sightings.dropped()` counts it.
- A Tokio task sends up to 200 requests at a time, two seconds after the oldest
  pending one or as soon as 200 requests or 64 KiB are pending, one call at a
  time, each under a 5 second deadline. It never runs on a request you are
  serving.
- It fails open. A rate-limited call (`429`) keeps the batch and waits for
  `Retry-After`, at least a second and at most a day; an unavailable API (`503`) or a failed connection keeps it and
  retries after 1 second, doubling up to a minute; a refused key (`401`/`403`)
  drops it and pauses for a minute; an invalid batch (`422`, no item in the
  batch was usable) or a deadline
  passed after the request went out drops it. Requests keep being served
  throughout, and lookups keep answering from the cache or `Unknown`.
- Failures the component handled go to `on_error` if you set one, otherwise
  to one `tracing` warning under the `fingerly::agents` target, each kind at
  most once a minute.

On a serverless or edge runtime, where nothing runs between invocations, call
`sightings.flush().await` before the invocation ends. On shutdown,
`sightings.close().await` sends what is left and stops the task, as in the
example above (on Windows, wait for `ctrl_c` alone). Neither ever returns an
error. Each waits at most 6 seconds for a flush in flight, then sends the
remaining batches one at a time, each under the 5 second deadline, and stops
at the first that fails, so a hung API holds `close()` for 11 seconds at
most. A `flush()` or `close()` you cancel, for example under a
`tokio::time::timeout` of your own, drops the batch it was sending, as a
passed deadline does. Build the Tokio runtime with timers (`#[tokio::main]`
or `enable_all()`): on a runtime without them the background task cannot run,
which is reported once a minute.

For a framework that does not speak `tower`, call
`sightings.report(&parts, response.headers())` once the response is produced;
it applies the same rules and never waits on the network. The single call
underneath is `fingerly.agents().sightings(&items)`, for a server that batches
on its own.

## Features

| Feature | Default | What it adds |
| --- | --- | --- |
| `client` | yes | `Fingerly`, event reads and DeviceCheck bits, over reqwest and Tokio. |
| `proxy` | yes | `FingerlyProxy`, a `tower::Service`, and `AgentSightings`, a `tower::Layer`. Implies `client`. |
| `rustls` | yes | TLS through rustls. |
| `native-tls` | no | TLS through the platform's own stack instead. |
| `time` | no | `OffsetDateTime` accessors for event timestamps and list windows. |

Turn `rustls` off and `native-tls` on together; picking neither leaves the
client unable to reach an HTTPS endpoint.

## Requirements

Rust 1.88 or newer (`rust-version` in `Cargo.toml`), async on Tokio. CI builds
on 1.88 and on stable.

## Development and release preparation

<details>
<summary>Checks, contract snapshot, MSRV, source structure</summary>

```sh
cargo fmt --all --check
cargo clippy --all-features --all-targets -- -D warnings
cargo test --all-features
cargo +1.88 test --locked --all-features   # the supported floor
cargo run --example sync_contract     # refresh the vendored contract snapshot
```

The vendored synthetic contract snapshot in `contract/` makes tests independent
of sibling repositories. To update it from the integration workspace, set
`FINGERLY_CONTRACT_DIR` to its `contract` directory. The snapshot's hashes are
checked by `cargo test`, so there is no separate check step. Never put
production secrets in fixtures.

`Cargo.lock` is committed and CI builds `--locked`, so the 1.88 floor is a
verified fact rather than a claim. `.cargo/config.toml` turns on the
MSRV-aware resolver for this repository, which is what keeps a dependency
bump from silently raising it.

### Source structure

`client.rs` holds `Fingerly` and its builder. `transport.rs` performs
authenticated requests and maps failures to `Error::Api`. `events.rs` owns the
event reads, the list filters, consuming and verifying. `event_object.rs` owns
the event object, the event read and list, and the refusal; `models.rs` owns the
archived document's typed view and the agent sightings types. `webhooks.rs`
verifies signatures and parses deliveries, and needs no HTTP stack. `proxy.rs` is the same-origin service. `agents.rs` is the agent sightings
call and `sightings.rs` the component and layer built on it: the cache key,
the answer cache, the buffer and the background flusher. `config.rs` validates every
caller-supplied option: keys, origins, API versions, proxy paths and durations,
all before any network access. `errors.rs` holds the error type.

</details>

## Documentation

- [Rust SDK guide](https://docs.fingerly.io/docs/sdks/rust)
- [Webhooks](https://docs.fingerly.io/docs/webhooks)
- [Proxy integrations](https://docs.fingerly.io/docs/proxy-integrations)
- [API reference](https://docs.fingerly.io/reference/overview)
- [API documentation on docs.rs](https://docs.rs/fingerly)

## Help

Open an issue on [this repository](https://github.com/fingerly-io/sdk-rust/issues), or write to
[support@fingerly.io](mailto:support@fingerly.io). Report security issues to
[security@fingerly.io](mailto:security@fingerly.io).

## Licence

Apache-2.0. See [LICENSE](https://github.com/fingerly-io/sdk-rust/blob/main/LICENSE).
