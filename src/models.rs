//! The types event reads decode into.
//!
//! They mirror the server schema with two deliberate differences:
//! [`Event::suspect_score`] is `Option<i32>` where `None` means unscored and
//! must never be read as zero, and the archived `document` stays opaque
//! rather than becoming a second public contract.

use serde::{Deserialize, Serialize};

use crate::enums::{
    AiAgentId, AiProvider, AiPurpose, AiRuntime, AiVerificationMethod, AiVerificationResult,
    AnonymityNetwork, AttestSkippedReason, AttestationState, AttestationStatus, CheckReason,
    CheckResult, Confidence, DeviceKind, Environment, EventState, OperatingSystem, RiskPlatform,
    RiskSource, SdkPlatform, Signal, SuspectLevel, VisitorKind,
};

/// Whether an AI agent's claimed identity was confirmed, and by which check.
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

/// The AI agent behind an [`VisitorKind::AiBot`] event: who operates it, what
/// its traffic is for and whether its claim was confirmed.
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

/// One signal that contributed to an event's suspect score.
///
/// There is one trigger per raw signal, so a group can appear more than once.
/// To ask whether a group fired, compare [`group`](Self::group), or read the
/// group in [`Event::checks`].
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventTrigger {
    /// The raw signal, such as [`Signal::VpnPublic`];
    /// [`group`](Self::group) is the group it was scored under. Some names,
    /// such as [`Signal::DeviceFarm`], are both a signal and a group.
    pub signal: Signal,
    /// The signal group it was scored under, such as [`Signal::Vpn`],
    /// [`Signal::Bot`] or [`Signal::AttestationFailed`]. `None` from a server
    /// that predates it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Signal>,
    /// The signal's weight in this score.
    pub weight: i32,
    /// How sure the detection is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
}

/// What one signal group's check answered on an event.
///
/// [`reason`](Self::reason) is set only with [`CheckResult::NotChecked`],
/// [`confidence`](Self::confidence) only with [`CheckResult::Found`], and
/// [`partial`](Self::partial) only with [`CheckResult::NotFound`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct Check {
    /// Found, not found or not checked. [`CheckResult::NotFound`] means
    /// checked and not found; it does not prove the group is absent.
    #[serde(default)]
    pub result: CheckResult,
    /// Why the group was not checked, such as [`CheckReason::NotSupported`].
    /// The server may add reasons, so keep a wildcard arm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<CheckReason>,
    /// How sure a found group is: the strongest among the group's triggers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    /// True when the group was not found but some of its checks could not run
    /// on this event.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

/// Declares [`Checks`] with one field per signal group, in catalogue order,
/// so the fields, [`Checks::GROUPS`] and the wire keys cannot drift apart.
macro_rules! checks {
    ( $( $field:ident = $key:literal => $doc:literal, )+ ) => {
        /// Every signal group's check on an event, keyed by group.
        ///
        /// Each group the server reported has its own field; a group it left
        /// out is `None`. A group this build does not know yet is kept in
        /// [`other`](Self::other) under its wire key, so nothing the server
        /// adds is lost before an upgrade. [`get`](Self::get) reads either by
        /// key, such as `checks.get(Signal::Vpn)`.
        ///
        /// ```
        /// use fingerly::{CheckResult, Checks};
        ///
        /// let checks: Checks =
        ///     serde_json::from_str(r#"{"vpn":{"result":"found","confidence":"high"}}"#).unwrap();
        /// let vpn = checks.vpn.as_ref().map(|check| &check.result);
        /// assert_eq!(vpn, Some(&CheckResult::Found));
        /// ```
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        #[non_exhaustive]
        pub struct Checks {
            $(
                #[doc = concat!("The `", $key, "` group: ", $doc, ".")]
                pub $field: Option<Check>,
            )+
            /// Groups this build has no field for, by wire key.
            pub other: std::collections::BTreeMap<String, Check>,
        }

        impl Checks {
            /// The wire key of every group this build has a field for, in
            /// catalogue order.
            pub const GROUPS: &'static [&'static str] = &[$($key),+];

            /// The check of one group, by its wire key or a [`Signal`]: a
            /// typed field for a known group, else [`other`](Self::other).
            pub fn get(&self, group: impl AsRef<str>) -> Option<&Check> {
                match group.as_ref() {
                    $( $key => self.$field.as_ref(), )+
                    other => self.other.get(other),
                }
            }

            /// Every reported group and its check: the typed fields in
            /// catalogue order, then [`other`](Self::other) by key.
            pub fn iter(&self) -> impl Iterator<Item = (&str, &Check)> {
                [$( ($key, self.$field.as_ref()), )+]
                    .into_iter()
                    .filter_map(|(key, check)| check.map(|check| (key, check)))
                    .chain(self.other.iter().map(|(key, check)| (key.as_str(), check)))
            }

            fn insert(&mut self, group: String, check: Check) {
                match group.as_str() {
                    $( $key => self.$field = Some(check), )+
                    _ => {
                        self.other.insert(group, check);
                    }
                }
            }
        }
    };
}

checks! {
    tor = "tor" => "a Tor exit node",
    ios_simulator = "ios_simulator" => "the iOS simulator",
    mitm_attack = "mitm_attack" => "a proxy intercepting the app's own TLS",
    frida_detected = "frida_detected" => "an instrumentation framework attached to the process",
    virtual_machine = "virtual_machine" => "a browser inside a virtual machine",
    remote_control = "remote_control" => "a session driven over remote desktop software",
    datacenter_proxy = "datacenter_proxy" => "a datacenter proxy",
    ip_blocklist = "ip_blocklist" => "an address on a spam or attack blocklist",
    rooted_device = "rooted_device" => "a rooted Android device",
    bootloader_unlocked = "bootloader_unlocked" => "an Android device with an unlocked bootloader",
    jailbroken_device = "jailbroken_device" => "a jailbroken iOS device",
    android_emulator = "android_emulator" => "an Android emulator",
    cloned_app = "cloned_app" => "an app running under a cloning framework",
    browser_tampering = "browser_tampering" => "an edited browser runtime",
    fingerprint_suppressed = "fingerprint_suppressed" => "a report too thin to identify anyone",
    identity_obfuscated = "identity_obfuscated" => "a browser in an opt-in anti-fingerprinting mode",
    developer_tools = "developer_tools" => "an open inspector or attached debugger",
    device_farm = "device_farm" => "a mass-provisioned or reset-fresh device",
    bot = "bot" => "an automated or self-declared bot client",
    ip_reputation = "ip_reputation" => "an address with a history of abuse",
    residential_proxy = "residential_proxy" => "a proxy on a consumer connection",
    privacy_settings = "privacy_settings" => "hardened privacy settings",
    embedded_web_view = "embedded_web_view" => "a page inside an embedded in-app WebView",
    high_activity = "high_activity" => "a device seen far more often than an ordinary one",
    location_spoofing = "location_spoofing" => "a device location that disagrees with the address",
    vpn = "vpn" => "a VPN",
    incognito_mode = "incognito_mode" => "a private browsing window",
    active_call = "active_call" => "a voice call during the submission",
    attestation_missing = "attestation_missing" => "a native report offering no provable hardware attestation",
    attestation_failed = "attestation_failed" => "hardware attestation that failed verification",
    device_inconsistent = "device_inconsistent" => "a hardware, OS, capability or runtime contradiction",
    report_incomplete = "report_incomplete" => "a report missing evidence it always carries",
    custom_root_ca = "custom_root_ca" => "a non-system or user-added root CA",
    secondary_user_profile = "secondary_user_profile" => "an Android work profile or secondary user",
    private_profile = "private_profile" => "an app inside a hidden, separately locked Android profile",
    network_anomaly = "network_anomaly" => "a bogon or anycast address",
}

impl<'de> Deserialize<'de> for Checks {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Checks;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object of checks keyed by signal group")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Checks, A::Error> {
                let mut checks = Checks::default();
                while let Some((group, check)) = map.next_entry::<String, Option<Check>>()? {
                    // A null group reads as one the server left out.
                    if let Some(check) = check {
                        checks.insert(group, check);
                    }
                }
                Ok(checks)
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

impl Serialize for Checks {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(None)?;
        for (group, check) in self.iter() {
            map.serialize_entry(group, check)?;
        }
        map.end()
    }
}

/// When the event's visitor was first and last seen.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct VisitorTimes {
    /// When this visitor ID was created in this project, as RFC 3339 UTC
    /// with milliseconds, exactly as the API sent it.
    #[serde(default)]
    pub first_seen_at: String,
    /// The last time this visitor was identified before this request, in the
    /// same form. Exact within the last 25 hours, otherwise to within a day.
    /// `None` for a new visitor. Visitors are per project, so a visit in
    /// another environment counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
}

#[cfg(feature = "time")]
#[cfg_attr(docsrs, doc(cfg(feature = "time")))]
impl VisitorTimes {
    /// [`first_seen_at`](Self::first_seen_at) parsed as an RFC 3339 timestamp.
    pub fn first_seen_at_time(&self) -> crate::Result<time::OffsetDateTime> {
        parse_time(&self.first_seen_at, "first_seen_at")
    }

    /// [`last_seen_at`](Self::last_seen_at) parsed as an RFC 3339 timestamp,
    /// or `None` for a new visitor.
    pub fn last_seen_at_time(&self) -> crate::Result<Option<time::OffsetDateTime>> {
        self.last_seen_at
            .as_deref()
            .map(|value| parse_time(value, "last_seen_at"))
            .transpose()
    }
}

#[cfg(feature = "time")]
fn parse_time(value: &str, name: &str) -> crate::Result<time::OffsetDateTime> {
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .map_err(|error| crate::Error::decode(format!("{name} is not RFC 3339: {error}")))
}

/// Recent identification, network and country counts around an event.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct Velocity {
    /// Identifications of this visitor (an install, in an app) in this
    /// project, environment and platform. `minutes_5` is the exact last five
    /// minutes; `hours_1` and `hours_24` cover at least their window and at
    /// most five minutes or an hour more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<VelocityWindow>,
    /// Identifications from this request's address, by any visitor, in this
    /// project, environment and platform. `minutes_5` covers the last five to
    /// ten minutes; `hours_1` and `hours_24` cover at least their window and
    /// at most five minutes or an hour more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_events: Option<VelocityWindow>,
    /// Distinct networks (an IPv4 /24 or an IPv6 /40) this visitor (an
    /// install, in an app) came from in this project, environment and
    /// platform, this request's included. Exact to the minute. At most 48,
    /// meaning 48 or more; can rarely be one low.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct_networks: Option<VelocityWindow>,
    /// Distinct countries this visitor (an install, in an app) came from in
    /// this project, environment and platform, this request's included.
    /// Exact to the minute. At most 16, meaning 16 or more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct_countries: Option<VelocityWindow>,
}

/// Counts over three windows: identifications for [`Velocity::events`] and
/// [`Velocity::ip_events`], distinct networks or countries for
/// [`Velocity::distinct_networks`] and [`Velocity::distinct_countries`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct VelocityWindow {
    /// In the last five minutes.
    #[serde(default)]
    pub minutes_5: u32,
    /// In the last hour.
    #[serde(default)]
    pub hours_1: u32,
    /// In the last 24 hours.
    #[serde(default)]
    pub hours_24: u32,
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

/// Allow-listed view of an archived identification submission.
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

/// A stored identification event.
///
/// `suspect_score` is `None` when the request was not scored. Never read that
/// as zero: an ordinary visitor about whom nothing fired scores 0, while a
/// submission that was never enriched has no score at all. [`Event::score`]
/// states the distinction at the call site.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[non_exhaustive]
pub struct Event {
    /// The id identification returned, and the key event reads use.
    pub request_id: String,
    /// The visitor this identification resolved to, or `""` when the submission
    /// was unidentifiable (`identifiable == false`). A body without one reads
    /// as `""`.
    #[serde(default)]
    pub visitor_id: String,
    /// When the identification happened, as RFC 3339. A body without one
    /// reads as `""`, which `EventsClient::verify` refuses as too old.
    #[serde(default)]
    pub occurred_at: String,
    /// [`EventState::Enriched`], or [`EventState::Unavailable`] when the
    /// network lookup could not run.
    pub state: EventState,
    /// Why enrichment did not happen, on an `unavailable` event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,

    /// The deployment the event was recorded in.
    pub environment: Environment,
    /// The Fingerly project the event belongs to, as a UUID string. `None`
    /// when the server predates projects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// The scoring profile applied. It differs from [`Event::sdk_platform`]:
    /// `react-native-ios` reports itself as such and is scored as
    /// [`RiskPlatform::Ios`].
    pub platform: RiskPlatform,
    /// The SDK that sent the report.
    pub sdk_platform: SdkPlatform,
    /// The SDK build that submitted the identification.
    pub sdk_version: String,

    /// The page's origin, when the browser sent one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// The host of the page the identification was made from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_host: Option<String>,
    /// The path of that page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_path: Option<String>,
    /// Your own reference, as the client sent it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,

    /// The network the request came from: an IPv4 /24 or an IPv6 /40, such
    /// as `203.0.113.0/24`. The API never returns the address itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_network: Option<String>,
    /// ISO 3166-1 alpha-2 country the address resolved to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    /// The country's name, as the geolocation database spells it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_name: Option<String>,
    /// The autonomous system announcing the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    /// That network's name, such as a carrier or a hosting provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn_name: Option<String>,
    /// The kind of network that hid the address. `None` on an ordinary
    /// consumer connection, which is most of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anonymity_network: Option<AnonymityNetwork>,

    /// The browser, by the name [`Browser`](crate::Browser) lists, such as
    /// `Chrome`. It also names apps, crawlers, AI agents and tools, so it is
    /// an open string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The browser's major version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    /// The operating system without a release, such as
    /// [`OperatingSystem::Windows`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<OperatingSystem>,
    /// What the fingerprint was taken on, such as [`DeviceKind::Mobile`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_kind: Option<DeviceKind>,
    /// What sort of client made the request, such as [`VisitorKind::Human`]
    /// or [`VisitorKind::AiBot`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visitor_kind: Option<VisitorKind>,
    /// The AI agent, present only when [`Event::visitor_kind`] is
    /// [`VisitorKind::AiBot`]; see [`AiAgent::verification`] for whether its
    /// claim was confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai: Option<AiAgent>,

    /// `None` when the request was not scored. Never read `None` as 0.
    #[serde(default)]
    pub suspect_score: Option<i32>,
    /// The band the score falls into. `None` when not scored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspect_level: Option<SuspectLevel>,

    /// Never `None` from the API: an event about which nothing fired carries
    /// an empty list. One per raw signal; see [`EventTrigger::group`].
    #[serde(default)]
    pub triggers: Vec<EventTrigger>,

    /// What each signal group's check answered, telling "not found" from
    /// "not checked". `None` on an unscored event, or from a server that
    /// predates it.
    ///
    /// ```no_run
    /// # let event = fingerly::Event::default();
    /// use fingerly::CheckResult;
    ///
    /// let vpn = event.checks.as_ref().and_then(|checks| checks.vpn.as_ref());
    /// if vpn.is_some_and(|check| check.result == CheckResult::Found) {
    ///     /* a VPN was found */
    /// }
    /// ```
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checks: Option<Checks>,
    /// When the visitor was first and last seen. `None` when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visitor: Option<VisitorTimes>,
    /// Recent identification counts for the visitor and for the address.
    /// `None` when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub velocity: Option<Velocity>,

    /// Whether the full submission was archived.
    #[serde(default)]
    pub has_document: bool,

    /// An allow-listed view of the archived submission: schema, request id,
    /// time, SDK platform and version, the IP network, the classified IP
    /// (network, city-level location, detections) or its error, the risk,
    /// attestation and velocity results. It carries no raw signals, user
    /// agent or address. Present when [`Event::has_document`] is true and the
    /// archive could be read. Its contents are deliberately opaque, not a
    /// public contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<serde_json::Value>,

    /// The response body exactly as it arrived, so a field the API adds after
    /// this SDK was released is still reachable without an upgrade.
    ///
    /// It is not serialised back out; read the typed fields for that.
    #[serde(skip)]
    pub raw: serde_json::Value,
}

impl Event {
    /// Whether this event resolved to a non-empty visitor identifier.
    pub fn is_identifiable(&self) -> bool {
        !self.visitor_id.is_empty()
    }

    /// Parses [`Event::document`] into a typed [`EventDocument`] when present.
    pub fn parse_document(&self) -> crate::Result<Option<EventDocument>> {
        match &self.document {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(value) => serde_json::from_value(value.clone())
                .map(Some)
                .map_err(|error| crate::Error::decode(format!("document is invalid: {error}"))),
        }
    }

    /// Whether the API assigned this event a suspect score.
    ///
    /// Prefer it to a `None` check: it states the question being asked.
    pub fn is_scored(&self) -> bool {
        self.suspect_score.is_some()
    }

    /// The suspect score, or `None` when the event was never scored.
    ///
    /// ```no_run
    /// # let event = fingerly::Event::default();
    /// match event.score() {
    ///     Some(score) => println!("scored {score}"),
    ///     // Unscored. Decide on something else; do not treat it as clean.
    ///     None => println!("unscored"),
    /// }
    /// ```
    pub fn score(&self) -> Option<i32> {
        self.suspect_score
    }

    /// [`Event::occurred_at`] parsed as an RFC 3339 timestamp.
    ///
    /// Requires the `time` feature. The string is kept as the source of truth,
    /// so an unparsable timestamp is an error here rather than a decode
    /// failure for the whole event.
    #[cfg(feature = "time")]
    #[cfg_attr(docsrs, doc(cfg(feature = "time")))]
    pub fn occurred_at_time(&self) -> crate::Result<time::OffsetDateTime> {
        time::OffsetDateTime::parse(
            &self.occurred_at,
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|error| crate::Error::decode(format!("occurred_at is not RFC 3339: {error}")))
    }
}

/// One page of events, newest first.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventPage {
    /// The events in this page.
    #[serde(default)]
    pub rows: Vec<Event>,
    /// The 1-based page number this is.
    #[serde(default)]
    pub page: i64,
    /// How many rows a full page holds.
    #[serde(default)]
    pub page_size: i64,

    /// The response body exactly as it arrived.
    #[serde(skip)]
    pub raw: serde_json::Value,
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
