//! The archived document's typed view and the agent sightings types.
//!
//! The event object itself lives in `event_object`.

use serde::{Deserialize, Serialize};

use crate::enums::{
    AiAgentId, AiProvider, AiPurpose, AiRuntime, AiVerificationMethod, AiVerificationResult,
    AttestSkippedReason, AttestationState, AttestationStatus, Confidence, RiskPlatform, RiskSource,
    SdkPlatform, Signal, SuspectLevel, VisitorKind,
};

/// Whether an AI agent's claimed identity was confirmed, and by which check,
/// in an agent sightings answer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct AiVerification {
    /// Which check confirmed the claim, such as [`AiVerificationMethod::None`].
    #[serde(default)]
    pub method: AiVerificationMethod,
    /// Whether the claim was confirmed, such as
    /// [`AiVerificationResult::NotAttempted`].
    #[serde(default)]
    pub result: AiVerificationResult,
}

/// The AI agent behind an [`VisitorKind::AiBot`] answer in agent sightings:
/// who operates it, what its traffic is for and whether its claim was
/// confirmed. On an event, the same facts are [`EventAi`](crate::EventAi).
///
/// The [`verification`](Self::verification) result is
/// [`AiVerificationResult::Pass`] (confirmed to come from the operator it
/// names), [`AiVerificationResult::Fail`] (the name is borrowed: the request
/// did not come from that operator) or [`AiVerificationResult::NotAttempted`]
/// with method [`AiVerificationMethod::None`] (it could not be confirmed; the
/// name is only the client's claim). Its method names which check confirmed
/// it.
///
/// Code compares [`id`](Self::id) and [`provider`](Self::provider) with the
/// [`AiAgentId`] and [`AiProvider`] constants; [`name`](Self::name) and
/// [`provider_name`](Self::provider_name) are display text that can change.
/// `id` names a claim, so a decision to let an agent in also checks that
/// [`verification`](Self::verification) has result
/// [`AiVerificationResult::Pass`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct AiAgent {
    /// The agent's fixed identifier, such as [`AiAgentId::ChatgptAgent`]: the
    /// value to compare. Present when [`declared`](Self::declared) is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<AiAgentId>,
    /// The agent's name as its operator writes it, such as `ChatGPT agent`.
    /// Display text: compare [`id`](Self::id) instead.
    #[serde(default)]
    pub name: String,
    /// The fixed identifier of the company that operates it, such as
    /// [`AiProvider::Openai`]: the value to compare. Present when
    /// [`declared`](Self::declared) is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<AiProvider>,
    /// The company's name as it writes it, such as `OpenAI`. Display text:
    /// compare [`provider`](Self::provider) instead.
    #[serde(default)]
    pub provider_name: String,
    /// What the operator says the traffic is for.
    #[serde(default)]
    pub purpose: AiPurpose,
    /// Where the agent runs.
    #[serde(default)]
    pub runtime: AiRuntime,
    /// True when the agent named itself.
    #[serde(default)]
    pub declared: bool,
    /// Whether the claimed identity was confirmed, and by which check.
    #[serde(default)]
    pub verification: AiVerification,
}

/// Platform-neutral hardware attestation verdict inside an archived document.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[non_exhaustive]
pub struct Attestation {
    /// The verdict on the hardware evidence.
    pub state: AttestationState,
    /// Native platform (`ios` or `android`) when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// The detail behind [`Attestation::state`].
    pub status: AttestationStatus,
    /// Short stable reason token when attestation failed or was skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Verified X.509 certificate chain length on Android registrations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_length: Option<i64>,
    /// Android attestation security level (`software`, `trusted_environment`, `strongbox`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_security_level: Option<String>,
    /// Android KeyMint security level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keymint_security_level: Option<String>,
    /// Whether the bootloader reported locked in RootOfTrust.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_locked: Option<bool>,
    /// Verified boot state (`green`, `yellow`, `orange`, `red`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_boot_state: Option<String>,
    /// Challenge nonce status when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Whether hardware revocation status was checked.
    #[serde(default)]
    pub revocation_checked: bool,
    /// Whether the app package or bundle identifier matched the key scope.
    #[serde(default)]
    pub package_bound: bool,
    /// Whether the signing certificate or Team ID matched the key scope.
    #[serde(default)]
    pub signer_bound: bool,
    /// The app's own reason for sending no attestation (such as `not_offered`,
    /// `unsupported` or `timeout`). Diagnostic only; it never lowers the score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attest_skipped: Option<AttestSkippedReason>,
    /// Whether an unproven or rejected report named an install an attested
    /// device owns, so it was answered unidentifiable.
    #[serde(default)]
    pub downgrade: bool,
    /// Attestation mode (`app_attest_register`, `app_attest_assert`, `android_key_register`, `android_key_assert`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Verified Apple Team ID and bundle identifier (`<team>.<bundle>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Attestation environment (`production` or `development`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// iOS App Attest receipt state (`stored`, `invalid` or `absent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
    /// Apple App Attest 30-day key count metric when refreshed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_metric: Option<i64>,
    /// Age in hours of `risk_metric`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_metric_age_h: Option<i64>,
    /// Apple DeviceCheck token state (`held`, `unbound` or `unavailable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_check: Option<String>,
    /// Decoded Google Play Integrity summary when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub play_integrity: Option<serde_json::Value>,
}

/// Client SDK metadata recorded in an archived event document.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventDocumentSdk {
    /// Client SDK platform identifier.
    #[serde(default)]
    pub platform: SdkPlatform,
    /// Client SDK version string.
    #[serde(default)]
    pub version: String,
}

/// One raw detector recorded inside an archived [`EventRiskReport`].
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventRiskTrigger {
    /// The raw detector, such as [`Signal::VpnPublic`] or
    /// [`Signal::DeviceInconsistent`].
    pub signal: Signal,
    /// Weight applied under the active risk profile.
    pub weight: i32,
    /// Detector confidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    /// Short stable explanation token for this detector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Risk scoring assessment recorded inside an archived [`EventDocument`].
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventRiskReport {
    /// Risk scoring platform.
    pub platform: RiskPlatform,
    /// Weighted sum of triggered signals.
    pub score: i32,
    /// Banded risk level.
    pub level: SuspectLevel,
    /// Suspect threshold active when scored.
    pub threshold: i32,
    /// Which risk profile scored the submission.
    pub source: RiskSource,
    /// Stored profile revision when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Raw detectors that fired on this submission.
    #[serde(default)]
    pub triggers: Vec<EventRiskTrigger>,
}

/// Allow-listed view of an archived identification submission, read from
/// [`EventRead::document`](crate::EventRead::document) with
/// [`EventRead::parse_document`](crate::EventRead::parse_document).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventDocument {
    /// Document schema version.
    pub schema: i32,
    /// Identification request identifier.
    pub request_id: String,
    /// RFC 3339 timestamp of the submission.
    pub occurred_at: String,
    /// Client SDK platform and version.
    #[serde(default)]
    pub sdk: EventDocumentSdk,
    /// Coarsened client IP network (`/24` IPv4 or `/40` IPv6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_network: Option<String>,
    /// City-level IP classification and detections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<serde_json::Value>,
    /// Reason token when IP lookup did not complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_error: Option<String>,
    /// Risk scoring breakdown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<EventRiskReport>,
    /// Platform-neutral hardware attestation verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<Attestation>,
    /// Cross-request velocity decisions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub velocity: Option<serde_json::Value>,
}

/// One request your server served, as raw input for
/// [`AgentsClient::sightings`](crate::AgentsClient::sightings).
///
/// Nothing in it is decided by the SDK: the server classifies the request.
/// It never carries the path, the query string, cookies, `Authorization` or a
/// body.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct AgentSighting {
    /// The `User-Agent` header as received, or `""` when there was none. At
    /// most 4096 bytes.
    pub user_agent: String,
    /// The client's address from your trusted client-IP source: one IPv4 or
    /// IPv6 literal, never a forwarded list.
    pub client_ip: String,
    /// The `Host` the request was sent to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The request method; the server reads a missing one as `GET`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// The `Signature` header. At most 4096 bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// The `Signature-Input` header. At most 4096 bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_input: Option<String>,
    /// The `Signature-Agent` header. At most 4096 bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_agent: Option<String>,
    /// How many times this exact request was served since it was last
    /// reported, this one included; the server reads a missing one as 1. At
    /// most 1,000,000.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
}

impl AgentSighting {
    /// A request with its user agent and client address.
    pub fn new(user_agent: impl Into<String>, client_ip: impl Into<String>) -> Self {
        AgentSighting {
            user_agent: user_agent.into(),
            client_ip: client_ip.into(),
            ..AgentSighting::default()
        }
    }

    /// Sets the `Host` the request was sent to.
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    /// Sets the request method.
    pub fn method(mut self, method: impl Into<String>) -> Self {
        self.method = Some(method.into());
        self
    }

    /// Sets the `Signature` header.
    pub fn signature(mut self, value: impl Into<String>) -> Self {
        self.signature = Some(value.into());
        self
    }

    /// Sets the `Signature-Input` header.
    pub fn signature_input(mut self, value: impl Into<String>) -> Self {
        self.signature_input = Some(value.into());
        self
    }

    /// Sets the `Signature-Agent` header.
    pub fn signature_agent(mut self, value: impl Into<String>) -> Self {
        self.signature_agent = Some(value.into());
        self
    }

    /// Sets how many times the request was served since it was last reported.
    pub fn count(mut self, count: u64) -> Self {
        self.count = Some(count);
        self
    }
}

/// The server's answer for one reported request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct AgentAnswer {
    /// Seconds this answer may be reused for the exact same user agent,
    /// address and `Signature-Agent`; 0 for a request carrying `Signature`
    /// and `Signature-Input`.
    #[serde(default)]
    pub ttl: i64,
    /// What sort of client sent the request, such as [`VisitorKind::AiBot`].
    /// [`VisitorKind::Unknown`], with a `ttl` of 0, marks a request the
    /// server could not use; it is never remembered.
    #[serde(default)]
    pub visitor_kind: VisitorKind,
    /// The agent's name where the server knows it, such as `GPTBot`. `None`
    /// for a person's browser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The AI agent, present when [`visitor_kind`](Self::visitor_kind) is
    /// [`VisitorKind::AiBot`]: who operates it, what its traffic is for, and
    /// whether its claim was confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai: Option<AiAgent>,
}

/// The answer to [`AgentsClient::sightings`](crate::AgentsClient::sightings):
/// one [`AgentAnswer`] per reported request, in the same order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct AgentAnswers {
    /// Names the server's classification rules. When it changes, every
    /// remembered answer is stale.
    #[serde(default)]
    pub rules_version: String,
    /// One answer per reported request, in the same order. An item this
    /// build cannot read keeps its place as [`AgentAnswer::default`]: a `ttl`
    /// of 0, so it is never remembered, and no visitor kind, agent or AI
    /// agent. Its request stays unknown; the others are kept.
    #[serde(default, deserialize_with = "answer_items")]
    pub items: Vec<AgentAnswer>,
}

/// Reads each answer on its own, so one malformed item costs only its own
/// request rather than the whole batch.
fn answer_items<'de, D>(deserializer: D) -> std::result::Result<Vec<AgentAnswer>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = Vec::<serde_json::Value>::deserialize(deserializer)?;
    Ok(items
        .into_iter()
        .map(|item| AgentAnswer::deserialize(item).unwrap_or_default())
        .collect())
}
