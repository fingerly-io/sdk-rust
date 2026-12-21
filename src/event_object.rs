//! The event object: one identification, as the event read, the event list,
//! the identification webhooks and a backend's identify answer all carry it.
//!
//! Every key is always present on the wire. A key with no value is `null`,
//! which these types read as `None`; a key that is missing altogether is a
//! decode error, so a `None` here always means the server said "no value".
//! Keys this build does not know are ignored by the typed fields and kept in
//! [`EventObject::raw`]; enum values it does not know decode to the enum's
//! `Other` variant; groups it does not know are kept in
//! [`EventSignals::other`].

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::enums::{
    AiAgentId, AiProvider, AiPurpose, AiRuntime, AiVerificationMethod, AiVerificationResult,
    Anonymity, CheckReason, CheckResult, Confidence, DeviceKind, Environment, EventState,
    OperatingSystem, RateLimitScope, RefusalReason, RiskPlatform, SdkPlatform, Signal, StateReason,
    SuspectLevel, VisitorKind,
};

/// Reads a key that must be present but may be `null`.
///
/// serde reads a missing `Option` field as `None` on its own; going through
/// a `deserialize_with` function turns that leniency off, so a body without
/// the key fails to decode instead of passing as "no value".
fn nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Decodes `occurred_at`, refusing a string that is not an RFC 3339 time, so
/// an unreadable time fails the event like any other malformed key.
fn rfc3339<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    if parse_rfc3339_nanos(&value).is_none() {
        return Err(serde::de::Error::custom(
            "occurred_at is not an RFC 3339 time",
        ));
    }
    Ok(value)
}

/// Parses an RFC 3339 date-time into nanoseconds since the Unix epoch.
pub(crate) fn parse_rfc3339_nanos(value: &str) -> Option<i128> {
    let b = value.as_bytes();
    if b.len() < 20 || !b.is_ascii() {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = &value[range];
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    if b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') || b[13] != b':' {
        return None;
    }
    if b[16] != b':' {
        return None;
    }
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hour, minute, second) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day < 1 || day > month_days || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let mut rest = &value[19..];
    let mut nanos: i128 = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let len = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if len == 0 {
            return None;
        }
        for (i, c) in fraction[..len].bytes().take(9).enumerate() {
            nanos += i128::from(c - b'0') * 10i128.pow(8 - i as u32);
        }
        rest = &fraction[len..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ => {
            let o = rest.as_bytes();
            if o.len() != 6 || !matches!(o[0], b'+' | b'-') || o[3] != b':' {
                return None;
            }
            let parse = |part: &str| -> Option<i64> {
                if part.bytes().all(|c| c.is_ascii_digit()) {
                    part.parse().ok()
                } else {
                    None
                }
            };
            let (hours, minutes) = (parse(&rest[1..3])?, parse(&rest[4..6])?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            let sign = if o[0] == b'-' { -1 } else { 1 };
            sign * (hours * 3600 + minutes * 60)
        }
    };

    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second - offset;
    Some(i128::from(seconds) * 1_000_000_000 + nanos)
}

/// Days since the Unix epoch of a proleptic Gregorian date, after Howard
/// Hinnant's algorithm. `month` is 1 to 12.
pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// One identification.
///
/// ```no_run
/// use fingerly::{EventObject, SuspectLevel};
///
/// # let body = String::new();
/// // A webhook's data, a list row or an event read's `event`.
/// let event: EventObject = serde_json::from_str(&body)?;
/// match &event.risk {
///     Some(risk) if risk.level == SuspectLevel::High => { /* step up */ }
///     Some(_) => { /* scored, not high */ }
///     None => { /* unscored: decide on something else */ }
/// }
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, Default, Serialize)]
#[non_exhaustive]
pub struct EventObject {
    /// Identifies this identification; the key event reads use.
    pub request_id: String,
    /// The project of the key that sent the report, as a UUID string.
    pub project_id: String,
    /// When the identification happened, RFC 3339 in UTC with milliseconds,
    /// exactly as the API sent it. An event whose time is not RFC 3339 fails
    /// to decode.
    pub occurred_at: String,
    /// The environment of the key that sent the report.
    pub environment: Environment,
    /// The page origin a browser sent, such as `https://shop.example.com`.
    /// `None` when there was none, as from an app.
    pub origin: Option<String>,
    /// Your own reference, as the SDK was given it. `None` when none was set.
    pub tag: Option<String>,
    /// [`EventState::Enriched`], or [`EventState::Unavailable`] when the
    /// address could not be looked up.
    pub state: EventState,
    /// Why the event is unavailable, such as [`StateReason::NoIpDatabase`].
    /// `None` when [`state`](Self::state) is [`EventState::Enriched`].
    pub state_reason: Option<StateReason>,
    /// The page the report came from. `None` when the report named none.
    pub page: Option<EventPage>,
    /// Who the visitor is.
    pub visitor: EventVisitor,
    /// The score, its level and the threshold that banded it. `None` when
    /// the event was not scored: never read that as a score of zero.
    pub risk: Option<EventRisk>,
    /// Every signal group and what it found. `None` when the event was not
    /// scored.
    pub signals: Option<EventSignals>,
    /// What the report came from.
    pub device: EventDevice,
    /// The SDK that sent the report and the key it used.
    pub sdk: EventSdk,
    /// What is known about the address. `None` when the address was unusable.
    pub network: Option<EventNetwork>,
    /// How often this visitor and this address were identified, over three
    /// windows. `None` when nothing was counted.
    pub velocity: Option<EventVelocity>,

    /// The object exactly as it arrived, so a key the API adds after this SDK
    /// was released is still reachable without an upgrade.
    ///
    /// It is not serialised back out; the typed fields are.
    #[serde(skip)]
    pub raw: serde_json::Value,
}

/// The decoding half of [`EventObject`], which [`EventObject`]'s own
/// `Deserialize` runs on the buffered object before keeping it in `raw`.
/// The compiler holds the two field lists together: a field missing here is
/// a build error.
#[derive(Deserialize)]
#[serde(remote = "EventObject")]
struct EventObjectWire {
    request_id: String,
    project_id: String,
    #[serde(deserialize_with = "rfc3339")]
    occurred_at: String,
    environment: Environment,
    #[serde(deserialize_with = "nullable")]
    origin: Option<String>,
    #[serde(deserialize_with = "nullable")]
    tag: Option<String>,
    state: EventState,
    #[serde(deserialize_with = "nullable")]
    state_reason: Option<StateReason>,
    #[serde(deserialize_with = "nullable")]
    page: Option<EventPage>,
    visitor: EventVisitor,
    #[serde(deserialize_with = "nullable")]
    risk: Option<EventRisk>,
    #[serde(deserialize_with = "nullable")]
    signals: Option<EventSignals>,
    device: EventDevice,
    sdk: EventSdk,
    #[serde(deserialize_with = "nullable")]
    network: Option<EventNetwork>,
    #[serde(deserialize_with = "nullable")]
    velocity: Option<EventVelocity>,
    #[serde(skip)]
    raw: serde_json::Value,
}

impl<'de> Deserialize<'de> for EventObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = serde_json::Value::deserialize(deserializer)?;
        let mut event = EventObjectWire::deserialize(&raw).map_err(serde::de::Error::custom)?;
        event.raw = raw;
        Ok(event)
    }
}

impl EventObject {
    /// Whether the report carried enough to identify a visitor:
    /// [`EventVisitor::identifiable`].
    pub fn is_identifiable(&self) -> bool {
        self.visitor.identifiable
    }

    /// Whether the event was scored, that is, [`risk`](Self::risk) is set.
    ///
    /// Prefer it to a `None` check: it states the question being asked.
    pub fn is_scored(&self) -> bool {
        self.risk.is_some()
    }

    /// The score, or `None` when the event was never scored.
    ///
    /// ```
    /// # let event = fingerly::EventObject::default();
    /// match event.score() {
    ///     Some(score) => println!("scored {score}"),
    ///     // Unscored. Decide on something else; do not treat it as clean.
    ///     None => println!("unscored"),
    /// }
    /// ```
    pub fn score(&self) -> Option<u32> {
        self.risk.as_ref().map(|risk| risk.score)
    }

    /// [`occurred_at`](Self::occurred_at) parsed as an RFC 3339 timestamp.
    ///
    /// The string is kept as the source of truth; a decoded event's time
    /// always parses, so an error here means the field was changed after
    /// decoding.
    #[cfg(feature = "time")]
    #[cfg_attr(docsrs, doc(cfg(feature = "time")))]
    pub fn occurred_at_time(&self) -> crate::Result<time::OffsetDateTime> {
        parse_time(&self.occurred_at, "occurred_at")
    }
}

/// The page the report came from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventPage {
    /// The page's host.
    pub host: String,
    /// The page's path; `/` when the report named only a host.
    pub path: String,
}

/// Who the request came from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventVisitor {
    /// Who this visitor is, stable across their visits. `None` when
    /// [`identifiable`](Self::identifiable) is false.
    #[serde(deserialize_with = "nullable")]
    pub id: Option<String>,
    /// What sort of client made the request, such as [`VisitorKind::Human`]
    /// or [`VisitorKind::AiBot`].
    pub kind: VisitorKind,
    /// False when the report carried too little to identify anyone.
    pub identifiable: bool,
    /// Whether this is the first time this visitor has been seen; false when
    /// [`identifiable`](Self::identifiable) is false.
    pub is_new: bool,
    /// How sure the identification is, 0 to 100; 0 when
    /// [`identifiable`](Self::identifiable) is false.
    pub confidence: u32,
    /// When this visitor was first seen, RFC 3339 in UTC. `None` when
    /// [`identifiable`](Self::identifiable) is false or the time was not
    /// recorded.
    #[serde(deserialize_with = "nullable")]
    pub first_seen_at: Option<String>,
    /// When this visitor was seen before this event, RFC 3339 in UTC. `None`
    /// on a first visit ([`is_new`](Self::is_new)), when
    /// [`identifiable`](Self::identifiable) is false, or when the time was
    /// not recorded.
    #[serde(deserialize_with = "nullable")]
    pub last_seen_at: Option<String>,
    /// The AI agent, when [`kind`](Self::kind) is [`VisitorKind::AiBot`].
    /// `None` otherwise.
    #[serde(deserialize_with = "nullable")]
    pub ai: Option<EventAi>,
}

#[cfg(feature = "time")]
#[cfg_attr(docsrs, doc(cfg(feature = "time")))]
impl EventVisitor {
    /// [`first_seen_at`](Self::first_seen_at) parsed as an RFC 3339
    /// timestamp, or `None` when there is none.
    pub fn first_seen_at_time(&self) -> crate::Result<Option<time::OffsetDateTime>> {
        self.first_seen_at
            .as_deref()
            .map(|value| parse_time(value, "first_seen_at"))
            .transpose()
    }

    /// [`last_seen_at`](Self::last_seen_at) parsed as an RFC 3339 timestamp,
    /// or `None` when there is none.
    pub fn last_seen_at_time(&self) -> crate::Result<Option<time::OffsetDateTime>> {
        self.last_seen_at
            .as_deref()
            .map(|value| parse_time(value, "last_seen_at"))
            .transpose()
    }
}

#[cfg(feature = "time")]
pub(crate) fn parse_time(value: &str, name: &str) -> crate::Result<time::OffsetDateTime> {
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .map_err(|error| crate::Error::decode(format!("{name} is not RFC 3339: {error}")))
}

/// The AI agent behind a visitor of kind [`VisitorKind::AiBot`].
///
/// Code compares [`id`](Self::id) and [`provider`](Self::provider) with the
/// [`AiAgentId`] and [`AiProvider`] constants; [`name`](Self::name) and
/// [`provider_name`](Self::provider_name) are display text that can change.
/// `id` names a claim, so a decision to let an agent in also checks that
/// [`verification`](Self::verification) has result
/// [`AiVerificationResult::Pass`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventAi {
    /// The agent's fixed identifier, such as [`AiAgentId::ChatgptAgent`]: the
    /// value to compare. `None` when [`declared`](Self::declared) is false.
    #[serde(deserialize_with = "nullable")]
    pub id: Option<AiAgentId>,
    /// The agent's name as its operator writes it. Display text: compare
    /// [`id`](Self::id) instead.
    pub name: String,
    /// The fixed identifier of the company behind the agent, such as
    /// [`AiProvider::Openai`]. `None` when [`declared`](Self::declared) is
    /// false.
    #[serde(deserialize_with = "nullable")]
    pub provider: Option<AiProvider>,
    /// The company's name as it writes it. Display text: compare
    /// [`provider`](Self::provider) instead.
    pub provider_name: String,
    /// What the operator says the traffic is for.
    pub purpose: AiPurpose,
    /// Where the agent runs.
    pub runtime: AiRuntime,
    /// True when the agent named itself.
    pub declared: bool,
    /// How the agent's claimed identity was checked, and what that found.
    pub verification: EventAiVerification,
}

/// How an AI agent's claimed identity was checked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventAiVerification {
    /// Which check confirmed the claim, such as [`AiVerificationMethod::None`].
    pub method: AiVerificationMethod,
    /// Whether the claim was confirmed: [`AiVerificationResult::Pass`],
    /// [`AiVerificationResult::Fail`] (the name is borrowed) or
    /// [`AiVerificationResult::NotAttempted`].
    pub result: AiVerificationResult,
}

/// The score, its level and the threshold that banded it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventRisk {
    /// The weighted sum of the signals that counted, 0 to 65,535.
    pub score: u32,
    /// [`SuspectLevel::Low`], [`SuspectLevel::Medium`] or
    /// [`SuspectLevel::High`], against the project's threshold.
    pub level: SuspectLevel,
    /// The project's threshold the level was set against, 1 to 65,535.
    /// `None` on an event recorded before it was kept.
    #[serde(deserialize_with = "nullable")]
    pub threshold: Option<u32>,
}

/// One signal group's answer on an event.
///
/// [`result`](Self::result) is [`CheckResult::Found`] exactly when
/// [`fired`](Self::fired) is not empty. [`reason`](Self::reason) is set only
/// with [`CheckResult::NotChecked`], [`confidence`](Self::confidence) only
/// with [`CheckResult::Found`], and [`partial`](Self::partial) is true only
/// with [`CheckResult::NotFound`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventSignalGroup {
    /// Found, not found or not checked. [`CheckResult::NotFound`] means
    /// checked and not found; it does not prove the group is absent.
    pub result: CheckResult,
    /// How sure the group's strongest signal is. `None` unless
    /// [`result`](Self::result) is [`CheckResult::Found`].
    #[serde(deserialize_with = "nullable")]
    pub confidence: Option<Confidence>,
    /// True when the group was answered with part of what it reads.
    pub partial: bool,
    /// Why the group was not checked, such as [`CheckReason::NotSupported`].
    /// `None` unless [`result`](Self::result) is [`CheckResult::NotChecked`].
    #[serde(deserialize_with = "nullable")]
    pub reason: Option<CheckReason>,
    /// The signals that counted in this group, each with its weight. Empty
    /// unless [`result`](Self::result) is [`CheckResult::Found`].
    pub fired: Vec<EventFiredSignal>,
}

impl EventSignalGroup {
    /// Whether the group was found: [`CheckResult::Found`].
    pub fn is_found(&self) -> bool {
        self.result == CheckResult::Found
    }
}

/// One signal that counts in a group.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventFiredSignal {
    /// The signal, such as [`Signal::VpnPublic`].
    pub signal: Signal,
    /// What this signal added to the score, as weighted when the event was
    /// scored.
    pub weight: i32,
    /// How sure the signal is. `None` when it carries none.
    #[serde(deserialize_with = "nullable")]
    pub confidence: Option<Confidence>,
}

/// Declares [`EventSignals`] with one field per signal group, in catalogue
/// order, so the fields, [`EventSignals::GROUPS`] and the wire keys cannot
/// drift apart.
macro_rules! signals {
    ( $( $field:ident = $key:literal => $doc:literal, )+ ) => {
        /// Every signal group and what it found, keyed by group.
        ///
        /// Each group has its own field. A group is `None` when the event did
        /// not record it: a group added after the event, or an event recorded
        /// before groups were kept. A group this build does not know yet is
        /// kept in [`other`](Self::other) under its wire key, so nothing the
        /// server adds is lost before an upgrade. [`get`](Self::get) reads
        /// either by key, such as `signals.get(Signal::Vpn)`.
        ///
        /// ```
        /// use fingerly::{CheckResult, EventSignals, Signal};
        ///
        /// # let mut groups = serde_json::Map::new();
        /// # for key in EventSignals::GROUPS {
        /// #     groups.insert((*key).into(), serde_json::Value::Null);
        /// # }
        /// # groups.insert("vpn".into(), serde_json::json!({"result": "found", "confidence": "high", "partial": false, "reason": null, "fired": [{"signal": "vpn_public", "weight": 10, "confidence": "high"}]}));
        /// # let body = serde_json::Value::Object(groups).to_string();
        /// let signals: EventSignals = serde_json::from_str(&body).unwrap();
        /// let vpn = signals.get(Signal::Vpn).map(|group| &group.result);
        /// assert_eq!(vpn, Some(&CheckResult::Found));
        /// ```
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        #[non_exhaustive]
        pub struct EventSignals {
            $(
                #[doc = concat!("The `", $key, "` group: ", $doc, ".")]
                pub $field: Option<EventSignalGroup>,
            )+
            /// Groups this build has no field for, by wire key.
            pub other: BTreeMap<String, Option<EventSignalGroup>>,
        }

        impl EventSignals {
            /// The wire key of every group this build has a field for, in
            /// catalogue order.
            pub const GROUPS: &'static [&'static str] = &[$($key),+];

            /// One group's entry, by its wire key or a [`Signal`]: a typed
            /// field for a known group, else [`other`](Self::other). `None`
            /// when the group was not recorded or is not in the object.
            pub fn get(&self, group: impl AsRef<str>) -> Option<&EventSignalGroup> {
                match group.as_ref() {
                    $( $key => self.$field.as_ref(), )+
                    other => self.other.get(other).and_then(Option::as_ref),
                }
            }

            /// Every group key and its entry: the typed fields in catalogue
            /// order, then [`other`](Self::other) by key. A group the event
            /// did not record comes with `None`.
            pub fn iter(&self) -> impl Iterator<Item = (&str, Option<&EventSignalGroup>)> {
                [$( ($key, self.$field.as_ref()), )+]
                    .into_iter()
                    .chain(self.other.iter().map(|(key, group)| (key.as_str(), group.as_ref())))
            }

            /// The groups found on this event, in the order of
            /// [`iter`](Self::iter).
            pub fn found(&self) -> impl Iterator<Item = (&str, &EventSignalGroup)> {
                self.iter().filter_map(|(key, group)| {
                    group.filter(|group| group.is_found()).map(|group| (key, group))
                })
            }

            /// The field a known group is kept in, or `None` for a group this
            /// build does not know.
            fn slot(&mut self, group: &str) -> Option<&mut Option<EventSignalGroup>> {
                match group {
                    $( $key => Some(&mut self.$field), )+
                    _ => None,
                }
            }
        }
    };
}

signals! {
    tor = "tor" => "a Tor exit node",
    ios_simulator = "ios_simulator" => "the iOS simulator",
    mitm_attack = "mitm_attack" => "a proxy intercepting the app's own TLS",
    instrumentation_detected = "instrumentation_detected" => "an instrumentation toolkit attached to the app's process",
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

impl<'de> Deserialize<'de> for EventSignals {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = EventSignals;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object of signal groups keyed by group")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<EventSignals, A::Error> {
                let mut signals = EventSignals::default();
                let mut seen = [false; EventSignals::GROUPS.len()];
                while let Some(group) = map.next_key::<String>()? {
                    let entry = map.next_value::<Option<EventSignalGroup>>()?;
                    match EventSignals::GROUPS.iter().position(|key| *key == group) {
                        Some(index) => {
                            if seen[index] {
                                return Err(serde::de::Error::duplicate_field(
                                    EventSignals::GROUPS[index],
                                ));
                            }
                            seen[index] = true;
                            if let Some(slot) = signals.slot(&group) {
                                *slot = entry;
                            }
                        }
                        None => {
                            signals.other.insert(group, entry);
                        }
                    }
                }
                // Every group is always a key; a null one was not recorded.
                if let Some(index) = seen.iter().position(|seen| !seen) {
                    return Err(serde::de::Error::missing_field(EventSignals::GROUPS[index]));
                }
                Ok(signals)
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

impl Serialize for EventSignals {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(None)?;
        for (group, entry) in self.iter() {
            map.serialize_entry(group, &entry)?;
        }
        map.end()
    }
}

/// What the report came from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventDevice {
    /// What the report was scored as: [`RiskPlatform::Web`],
    /// [`RiskPlatform::Android`] or [`RiskPlatform::Ios`]. It is coarser than
    /// [`EventSdk::platform`]: a React Native app on iOS is scored as iOS.
    pub platform: RiskPlatform,
    /// What the report was taken on, such as [`DeviceKind::Mobile`]. `None`
    /// when unknown.
    #[serde(deserialize_with = "nullable")]
    pub kind: Option<DeviceKind>,
    /// The operating system without a release, such as
    /// [`OperatingSystem::Windows`]. `None` when unknown.
    #[serde(deserialize_with = "nullable")]
    pub os: Option<OperatingSystem>,
    /// The browser or app that sent the report. `None` when unknown.
    #[serde(deserialize_with = "nullable")]
    pub agent: Option<EventDeviceAgent>,
}

/// The browser or app that sent the report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventDeviceAgent {
    /// The browser or app by name, such as [`Browser::Chrome`]. It also
    /// names apps, crawlers, AI agents and tools, so it is an open string:
    /// compare with the [`Browser`] constants and let any other value through.
    ///
    /// [`Browser`]: crate::Browser
    /// [`Browser::Chrome`]: crate::Browser::Chrome
    pub name: String,
    /// The browser's major version. `None` on an app, and when unknown.
    #[serde(deserialize_with = "nullable")]
    pub version: Option<String>,
}

/// The SDK that sent the report and the key it used.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventSdk {
    /// The SDK that sent the report, such as [`SdkPlatform::Web`] or a bridge
    /// such as [`SdkPlatform::ReactNativeIos`].
    pub platform: SdkPlatform,
    /// The SDK's version.
    pub version: String,
    /// The SDK key the report was sent with, as a UUID string.
    pub key_id: String,
}

/// What is known about the request's address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventNetwork {
    /// The network the request came from: an IPv4 /24 or an IPv6 /40, such
    /// as `203.0.113.0/24`. The API never returns the address itself.
    pub ip_network: String,
    /// The autonomous system announcing the address. `None` when unknown.
    #[serde(deserialize_with = "nullable")]
    pub asn: Option<EventAsn>,
    /// The country the address is in. `None` when unknown.
    #[serde(deserialize_with = "nullable")]
    pub location: Option<EventLocation>,
    /// The kind of anonymizing network the address belongs to, such as
    /// [`Anonymity::Vpn`], or [`Anonymity::None`] for an
    /// ordinary one. `None` when the address could not be classified.
    ///
    /// This is what the address is. Whether it counted against the visitor
    /// is in [`EventObject::signals`], which follows the project's weighting.
    #[serde(deserialize_with = "nullable")]
    pub anonymity: Option<Anonymity>,
}

/// The autonomous system the address belongs to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventAsn {
    /// The AS number, such as `64502`.
    pub number: u32,
    /// The network's name. `None` when unknown.
    #[serde(deserialize_with = "nullable")]
    pub name: Option<String>,
}

/// The country the address is in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventLocation {
    /// ISO 3166-1 alpha-2 country code.
    pub country_code: String,
    /// The country's English name.
    pub country_name: String,
}

/// The counts over three windows, window first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventVelocity {
    /// The 5 minutes up to and including this event.
    pub minutes_5: EventVelocityWindow,
    /// The hour up to and including this event.
    pub hours_1: EventVelocityWindow,
    /// The 24 hours up to and including this event.
    pub hours_24: EventVelocityWindow,
}

/// The four counts of one window. Each is `None` when it was not counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventVelocityWindow {
    /// Identifications of this visitor (an install, in an app) in this
    /// project, environment and platform. `None` when the visitor was not
    /// identifiable or nothing was counted.
    #[serde(deserialize_with = "nullable")]
    pub events: Option<u32>,
    /// Identifications from this address, by anyone, in this project,
    /// environment and platform. `None` when there was no address or nothing
    /// was counted.
    #[serde(deserialize_with = "nullable")]
    pub ip_events: Option<u32>,
    /// Distinct networks (an IPv4 /24 or an IPv6 /40) this visitor came from,
    /// this request's included. At most 48, meaning 48 or more.
    #[serde(deserialize_with = "nullable")]
    pub distinct_networks: Option<u32>,
    /// Distinct countries this visitor came from, this request's included.
    /// At most 16, meaning 16 or more.
    #[serde(deserialize_with = "nullable")]
    pub distinct_countries: Option<u32>,
}

/// The data of an `identification.refused` webhook: which request was
/// refused, and why.
#[derive(Clone, Debug, Default, Serialize)]
#[non_exhaustive]
pub struct Refusal {
    /// Identifies the refused request.
    pub request_id: String,
    /// The SDK key the request was sent with.
    pub sdk_key_id: String,
    /// The key's project. `None` when the request named no key that exists.
    pub project_id: Option<String>,
    /// Why the request was refused, such as [`RefusalReason::RateLimited`].
    pub reason: RefusalReason,
    /// The HTTP status the request was answered with.
    pub status: u16,
    /// When a rate refusal can be retried, in seconds. `None` for any other
    /// reason.
    pub retry_after_seconds: Option<u64>,
    /// Which limit refused the request, such as [`RateLimitScope::Key`].
    /// `None` when none applies.
    pub scope: Option<RateLimitScope>,
    /// How many refusals of the same reason were folded into this one since
    /// the last one sent.
    pub suppressed: u64,

    /// The object exactly as it arrived. It is not serialised back out.
    #[serde(skip)]
    pub raw: serde_json::Value,
}

/// The decoding half of [`Refusal`]; see [`EventObjectWire`].
#[derive(Deserialize)]
#[serde(remote = "Refusal")]
struct RefusalWire {
    request_id: String,
    sdk_key_id: String,
    #[serde(deserialize_with = "nullable")]
    project_id: Option<String>,
    reason: RefusalReason,
    status: u16,
    #[serde(deserialize_with = "nullable")]
    retry_after_seconds: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    scope: Option<RateLimitScope>,
    suppressed: u64,
    #[serde(skip)]
    raw: serde_json::Value,
}

impl<'de> Deserialize<'de> for Refusal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = serde_json::Value::deserialize(deserializer)?;
        let mut refusal = RefusalWire::deserialize(&raw).map_err(serde::de::Error::custom)?;
        refusal.raw = raw;
        Ok(refusal)
    }
}

/// `GET /events/{request_id}`: the event object, and what the archive and
/// the consume route add beside it.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventRead {
    /// The identification.
    pub event: EventObject,
    /// Whether the archived submission can be read now: false until it has
    /// been archived, which happens in the seconds after identification.
    pub has_document: bool,
    /// When the event was first consumed, RFC 3339 in UTC. `None` while it
    /// has not been.
    #[serde(deserialize_with = "nullable")]
    pub consumed_at: Option<String>,
    /// What Fingerly keeps of the submission: the schema, request id, time,
    /// SDK, IP network, the city-level IP answer, the risk score and
    /// triggers, attestation and the velocity decisions. Never the raw
    /// signals, the user agent or the address. `None` while
    /// [`has_document`](Self::has_document) is false, or when the archive
    /// could not answer in time. Its contents are not a public contract;
    /// [`parse_document`](Self::parse_document) reads the parts this build
    /// knows.
    #[serde(deserialize_with = "nullable")]
    pub document: Option<serde_json::Value>,

    /// The response body exactly as it arrived. It is not serialised back
    /// out.
    #[serde(skip)]
    pub raw: serde_json::Value,
}

impl EventRead {
    /// Parses [`document`](Self::document) into a typed
    /// [`EventDocument`](crate::EventDocument) when present.
    pub fn parse_document(&self) -> crate::Result<Option<crate::EventDocument>> {
        match &self.document {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(value) => serde_json::from_value(value.clone())
                .map(Some)
                .map_err(|error| crate::Error::decode(format!("document is invalid: {error}"))),
        }
    }

    /// [`consumed_at`](Self::consumed_at) parsed as an RFC 3339 timestamp, or
    /// `None` while the event has not been consumed.
    #[cfg(feature = "time")]
    #[cfg_attr(docsrs, doc(cfg(feature = "time")))]
    pub fn consumed_at_time(&self) -> crate::Result<Option<time::OffsetDateTime>> {
        self.consumed_at
            .as_deref()
            .map(|value| parse_time(value, "consumed_at"))
            .transpose()
    }
}

/// `GET /events`: one page of event objects, newest first.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[non_exhaustive]
pub struct EventList {
    /// The events in this page. Empty, never missing, when nothing matches.
    pub rows: Vec<EventObject>,
    /// The 1-based page number this is.
    pub page: i64,
    /// How many rows a full page holds.
    pub page_size: i64,

    /// The response body exactly as it arrived. It is not serialised back
    /// out.
    #[serde(skip)]
    pub raw: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: i128 = 1_000_000_000;

    #[test]
    fn parses_rfc3339() {
        assert_eq!(parse_rfc3339_nanos("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_nanos("2016-02-29T12:00:00Z"),
            Some(1_456_747_200 * SECOND)
        );
        assert_eq!(
            parse_rfc3339_nanos("2016-02-29T14:30:00+02:30"),
            Some(1_456_747_200 * SECOND)
        );
        assert_eq!(
            parse_rfc3339_nanos("2016-02-29t09:00:00.5-03:00"),
            Some(1_456_747_200 * SECOND + SECOND / 2)
        );
        assert_eq!(
            parse_rfc3339_nanos("1970-01-01T00:00:00.1234567891Z"),
            Some(123_456_789)
        );
        for invalid in [
            "",
            "soon",
            "2026-11-17",
            "2026-11-17 10:00:00Z",
            "2026-11-17T10:00:00",
            "2026-02-29T10:00:00Z",
            "2026-13-01T10:00:00Z",
            "2026-11-17T24:00:00Z",
            "2026-11-17T10:00:00.Z",
            "2026-11-17T10:00:00+0200",
            "2026-11-17T10:00:00+24:00",
            "+026-11-17T10:00:00Z",
            "2026-11-17T10:00:00Zjunk",
        ] {
            assert_eq!(parse_rfc3339_nanos(invalid), None, "{invalid:?}");
        }
    }
}
