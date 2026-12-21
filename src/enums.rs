//! The closed string sets the API reports, as enums.
//!
//! Each enum has a variant per value this build knows and an `Other` variant
//! that keeps any other value exactly as it arrived, so a value the server adds
//! later still deserializes. Match on the variants, with a wildcard arm for the
//! rest:
//!
//! ```
//! use fingerly::{Signal, SuspectLevel};
//!
//! let level = SuspectLevel::from("high");
//! assert_eq!(level, SuspectLevel::High);
//!
//! let signal = Signal::from("signal_from_the_future");
//! assert_eq!(signal, Signal::Other("signal_from_the_future".into()));
//! assert_eq!(signal.as_str(), "signal_from_the_future");
//! ```
//!
//! Build a value from a string with `From`, which maps a known value to its
//! variant. `Other` holding a known value, such as `Signal::Other("vpn".into())`,
//! is not equal to `Signal::Vpn`; only a hand-built value can be like that.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $wire:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )+
            /// A value this build has no variant for, kept exactly as it
            /// arrived.
            Other(String),
        }

        impl $name {
            /// Every value this build has a variant for, in declaration order.
            pub const KNOWN: &'static [$name] = &[$($name::$variant),+];

            /// The wire value, such as the string the API sent.
            pub fn as_str(&self) -> &str {
                match self {
                    $( $name::$variant => $wire, )+
                    $name::Other(value) => value,
                }
            }

            /// Whether this build has a variant for the value, that is, it is
            /// not [`Other`](Self::Other).
            pub fn is_known(&self) -> bool {
                !matches!(self, $name::Other(_))
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                match value {
                    $( $wire => $name::$variant, )+
                    other => $name::Other(other.to_owned()),
                }
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                match value.as_str() {
                    $( $wire => $name::$variant, )+
                    _ => $name::Other(value),
                }
            }
        }

        /// An empty [`Other`](Self::Other), which is what a missing value
        /// reads as.
        impl Default for $name {
            fn default() -> Self {
                $name::Other(String::new())
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl PartialEq<str> for $name {
            fn eq(&self, other: &str) -> bool {
                self.as_str() == other
            }
        }

        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool {
                self.as_str() == *other
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                String::deserialize(deserializer).map($name::from)
            }
        }
    };
}

wire_enum! {
    /// A signal group or raw detector identifier.
    ///
    /// The keys of [`EventSignals`](crate::EventSignals) are signal groups,
    /// the names a console shows, such as [`Signal::Vpn`].
    /// [`EventFiredSignal::signal`](crate::EventFiredSignal::signal) and
    /// [`EventRiskTrigger::signal`](crate::EventRiskTrigger::signal) carry the
    /// signals behind them, such as [`Signal::VpnPublic`]. Some names, such as
    /// [`Signal::DeviceFarm`], are both.
    pub enum Signal {
        /// Group and detector: a Tor exit node.
        Tor = "tor",
        /// Group: a datacenter proxy.
        DatacenterProxy = "datacenter_proxy",
        /// Group and detector: a proxy on a consumer connection.
        ResidentialProxy = "residential_proxy",
        /// Group: a VPN, by any detection method.
        Vpn = "vpn",
        /// Group: an address on a spam or attack blocklist.
        IpBlocklist = "ip_blocklist",
        /// Group: an address with a history of abuse.
        IpReputation = "ip_reputation",
        /// Group: a bogon or anycast address.
        NetworkAnomaly = "network_anomaly",
        /// Group: a device timezone or locale that disagrees with the address.
        LocationSpoofing = "location_spoofing",
        /// Group: the iOS simulator.
        IosSimulator = "ios_simulator",
        /// Group: an Android emulator.
        AndroidEmulator = "android_emulator",
        /// Group and detector: a browser inside a virtual machine.
        VirtualMachine = "virtual_machine",
        /// Group: a jailbroken iOS device.
        JailbrokenDevice = "jailbroken_device",
        /// Group: a rooted Android device.
        RootedDevice = "rooted_device",
        /// Group and detector: an Android device with an unlocked bootloader
        /// or an operating system its manufacturer did not sign.
        BootloaderUnlocked = "bootloader_unlocked",
        /// Group: an app running under a cloning framework.
        ClonedApp = "cloned_app",
        /// Group and detector: a mass-provisioned or reset-fresh device.
        DeviceFarm = "device_farm",
        /// Group and detector: a proxy intercepting the app's own TLS.
        MitmAttack = "mitm_attack",
        /// Group: an instrumentation toolkit attached to the app's process.
        InstrumentationDetected = "instrumentation_detected",
        /// Group: an edited browser runtime or engine contradiction.
        BrowserTampering = "browser_tampering",
        /// Group and detector: a report too thin to identify anyone.
        FingerprintSuppressed = "fingerprint_suppressed",
        /// Group and detector: a browser in a non-default, opt-in
        /// anti-fingerprinting mode that replaces audio, graphics, text metrics
        /// and locale readings with synthetic noise or empty answers.
        IdentityObfuscated = "identity_obfuscated",
        /// Group and detector: an open inspector or attached debugger.
        DeveloperTools = "developer_tools",
        /// Group and detector: a session driven over remote desktop software.
        RemoteControl = "remote_control",
        /// Group: an automated or self-declared bot client.
        Bot = "bot",
        /// Group and detector: a device seen far more often than an ordinary one.
        HighActivity = "high_activity",
        /// Group: a private browsing window.
        IncognitoMode = "incognito_mode",
        /// Group and detector: hardened privacy settings.
        PrivacySettings = "privacy_settings",
        /// Group and detector: a page inside an embedded in-app WebView.
        EmbeddedWebView = "embedded_web_view",
        /// Group and detector: a voice call during the submission.
        ActiveCall = "active_call",
        /// Group and detector: a native report offering no provable hardware
        /// attestation.
        AttestationMissing = "attestation_missing",
        /// Group and detector: hardware attestation that failed verification.
        AttestationFailed = "attestation_failed",
        /// Group and detector: a hardware, OS, capability or runtime
        /// contradiction.
        DeviceInconsistent = "device_inconsistent",
        /// Group and detector: a report missing evidence it always carries.
        ReportIncomplete = "report_incomplete",
        /// Group and detector: a non-system or user-added root CA without
        /// interceptor markers.
        CustomRootCa = "custom_root_ca",
        /// Group and detector: an Android work profile or secondary user.
        SecondaryUserProfile = "secondary_user_profile",
        /// Group and detector: an app inside a hidden, separately locked
        /// Android profile.
        PrivateProfile = "private_profile",

        /// Detector: a datacenter proxy.
        Proxy = "proxy",
        /// Detector: an address where servers live, with no proxy or VPN claim.
        DatacenterIp = "datacenter_ip",
        /// Detector: a residential proxy, low confidence.
        ResidentialProxyLowConfidence = "residential_proxy_low_confidence",
        /// Detector: a residential proxy, medium confidence.
        ResidentialProxyMediumConfidence = "residential_proxy_medium_confidence",
        /// Detector: a residential proxy, high confidence.
        ResidentialProxyHighConfidence = "residential_proxy_high_confidence",
        /// Detector: a commercial VPN endpoint.
        VpnPublic = "vpn_public",
        /// Detector: a privacy relay.
        VpnRelay = "vpn_relay",
        /// Detector: a VPN on a mobile carrier network.
        VpnMobile = "vpn_mobile",
        /// Detector: a claimed OS that disagrees with the connection's own.
        VpnOsMismatch = "vpn_os_mismatch",
        /// Detector: a VPN, low confidence.
        VpnLowConfidence = "vpn_low_confidence",
        /// Detector: a VPN, medium confidence.
        VpnMediumConfidence = "vpn_medium_confidence",
        /// Detector: a VPN, high confidence.
        VpnHighConfidence = "vpn_high_confidence",
        /// Detector: an address on a mail-abuse blocklist.
        IpBlocklistEmailSpam = "ip_blocklist_email_spam",
        /// Detector: an address on an attack-source blocklist.
        IpBlocklistAttackSource = "ip_blocklist_attack_source",
        /// Detector: an address with a history of abuse.
        IpAbuser = "ip_abuser",
        /// Detector: an address that cannot appear on the public internet.
        BogonIp = "bogon_ip",
        /// Detector: an address announced from many places at once.
        AnycastIp = "anycast_ip",
        /// Detector: a device timezone or locale that disagrees with the address.
        GeoMismatch = "geo_mismatch",
        /// Detector: the iOS simulator.
        Simulator = "simulator",
        /// Detector: an Android emulator.
        Emulator = "emulator",
        /// Detector: a jailbroken iOS device.
        Jailbreak = "jailbreak",
        /// Detector: a rooted Android device.
        RootApps = "root_apps",
        /// Detector: a device meeting no Play Integrity device verdict.
        PlayDeviceIntegrityFailed = "play_device_integrity_failed",
        /// Detector: an app running under a cloning framework.
        AppCloner = "app_cloner",
        /// Detector: an app Play does not recognise.
        PlayAppUnrecognized = "play_app_unrecognized",
        /// Detector: an iOS app reinstalled or a device reset over and over.
        RepeatedReinstall = "repeated_reinstall",
        /// Detector: high recent Play Integrity device activity.
        DeviceActivityHigh = "device_activity_high",
        /// Detector: the highest recent Play Integrity device activity.
        DeviceActivityVeryHigh = "device_activity_very_high",
        /// Detector: an instrumentation toolkit attached to the app's process.
        Instrumentation = "instrumentation",
        /// Detector: an edited client runtime or patched natives.
        Tampering = "tampering",
        /// Detector: a browser built to defeat fingerprinting.
        AntidetectBrowser = "antidetect_browser",
        /// Detector: a browser driven by something other than a person.
        Automation = "automation",
        /// Detector: a client that says it is not a browser, or a known bad
        /// crawler.
        BadBot = "bad_bot",
        /// Detector: a client that names a known AI agent but did not come
        /// from that agent's operator.
        AiSpoofed = "ai_spoofed",
        /// Detector: a browser report with no `Sec-Fetch-*` headers.
        FetchMetadataMissing = "fetch_metadata_missing",
        /// Detector: a browser report with no freshness ticket.
        WebTicketMissing = "web_ticket_missing",
        /// Detector: a browser report whose freshness ticket did not verify.
        WebTicketInvalid = "web_ticket_invalid",
        /// Detector: a private browsing window.
        Incognito = "incognito",
        /// Detector: one of many private visits that look alike.
        PrivateRecurrence = "private_recurrence",
        /// Detector: an unproven native report naming an install an attested
        /// key owns.
        AttestationDowngrade = "attestation_downgrade",
        /// Detector: a native security source whose probes threw, were denied
        /// or timed out.
        ProbeErrors = "probe_errors",
    }
}

wire_enum! {
    /// The band a suspect score falls into.
    pub enum SuspectLevel {
        /// Nothing worth acting on fired.
        Low = "low",
        /// Enough fired to be worth a second factor.
        Medium = "medium",
        /// Treat the visitor as suspect.
        High = "high",
    }
}

wire_enum! {
    /// How sure one detection is.
    pub enum Confidence {
        /// Low confidence.
        Low = "low",
        /// Medium confidence.
        Medium = "medium",
        /// High confidence.
        High = "high",
    }
}

wire_enum! {
    /// The answer one signal group gave on an event, in
    /// [`EventSignalGroup::result`](crate::EventSignalGroup::result).
    pub enum CheckResult {
        /// The group was found.
        /// [`EventSignalGroup::confidence`](crate::EventSignalGroup::confidence)
        /// says how sure, and
        /// [`EventSignalGroup::fired`](crate::EventSignalGroup::fired) lists
        /// the signals that counted.
        Found = "found",
        /// Checked and not found. It does not prove the group is absent;
        /// [`EventSignalGroup::partial`](crate::EventSignalGroup::partial)
        /// marks an answer where some of the group's checks could not run.
        NotFound = "not_found",
        /// The group was not checked on this event;
        /// [`EventSignalGroup::reason`](crate::EventSignalGroup::reason) says
        /// why.
        NotChecked = "not_checked",
    }
}

wire_enum! {
    /// Why a signal group was not checked, in
    /// [`EventSignalGroup::reason`](crate::EventSignalGroup::reason). The
    /// server may add reasons, so keep a wildcard arm.
    pub enum CheckReason {
        /// The check needs request history, and none could be read for this
        /// event.
        NoHistory = "no_history",
        /// The check needs a learned baseline, and the project's baseline is
        /// not active yet.
        Learning = "learning",
        /// The evidence the check needs is not in this event, such as on an
        /// embedded report.
        NotInReport = "not_in_report",
        /// Fingerly does not run the group on this platform.
        NotSupported = "not_supported",
    }
}

wire_enum! {
    /// The server's single verdict on a native event's hardware evidence.
    pub enum AttestationState {
        /// The evidence was proven.
        Attested = "attested",
        /// No evidence could be proven.
        NotAttested = "not_attested",
        /// The evidence was rejected.
        Failed = "failed",
    }
}

wire_enum! {
    /// The detail behind an [`AttestationState`].
    pub enum AttestationStatus {
        /// The evidence verified.
        Verified = "verified",
        /// The evidence could not be checked either way.
        Indeterminate = "indeterminate",
        /// The evidence did not verify.
        Invalid = "invalid",
        /// There was no evidence.
        Absent = "absent",
        /// The key has nothing to verify the app against.
        Unconfigured = "unconfigured",
    }
}

wire_enum! {
    /// The app's own reason for sending no hardware attestation. Diagnostic
    /// only: it never lowers the score.
    pub enum AttestSkippedReason {
        /// `not_offered`: the challenge offered no attestation: on iOS the SDK
        /// key has no Apple app ID for App Attest, on Android the app's
        /// transport returned no challenge offer.
        NotOffered = "not_offered",
        /// `unsupported`: the device cannot make an attested key: App Attest
        /// is not supported on the iOS device, or Android is older than 7.0
        /// (API 24).
        Unsupported = "unsupported",
        /// `challenge_unavailable`: no usable challenge ticket: the challenge
        /// request failed, or on Android the ticket it returned was malformed.
        ChallengeUnavailable = "challenge_unavailable",
        /// `key_error`: the platform key store failed to create, attest or
        /// sign with the key, or on Android the stored key record could not
        /// be read.
        KeyError = "key_error",
        /// `timeout`: attestation did not finish in time: a key store call
        /// ran past its budget, or another identification held the
        /// attestation step too long.
        Timeout = "timeout",
        /// `backoff`: the server rejected a new key from this install (on
        /// iOS, also when it asked for a replacement), and the SDK is waiting
        /// out a backoff before it registers another.
        Backoff = "backoff",
        /// `install_unavailable`: the report has no usable install ID, or on
        /// iOS the stored key record could not be read or saved.
        InstallUnavailable = "install_unavailable",
    }
}

wire_enum! {
    /// Whether an event was enriched:
    /// [`EventObject::state`](crate::EventObject::state).
    pub enum EventState {
        /// The address was looked up.
        Enriched = "enriched",
        /// The address could not be looked up;
        /// [`EventObject::state_reason`](crate::EventObject::state_reason)
        /// says why.
        Unavailable = "unavailable",
    }
}

wire_enum! {
    /// Why an event is [`EventState::Unavailable`]:
    /// [`EventObject::state_reason`](crate::EventObject::state_reason). The
    /// server may add reasons, so keep a wildcard arm.
    pub enum StateReason {
        /// No address database is configured.
        NoIpDatabase = "no-ip-database",
        /// The client address could not be used.
        ClientAddressUnusable = "client-address-unusable",
        /// The address database is configured but was not loaded yet.
        IpDatabaseNotLoaded = "ip-database-not-loaded",
        /// The address's record could not be read.
        IpDatabaseRecordUnreadable = "ip-database-record-unreadable",
        /// No address lookup was available to the request.
        NoEnricherConfigured = "no-enricher-configured",
        /// Any other reason.
        Unknown = "unknown",
    }
}

wire_enum! {
    /// The kind of anonymizing network the address belongs to:
    /// [`EventNetwork::anonymity`](crate::EventNetwork::anonymity).
    pub enum AnonymityNetwork {
        /// A Tor exit node.
        Tor = "tor",
        /// A privacy relay.
        Relay = "relay",
        /// A VPN.
        Vpn = "vpn",
        /// A proxy.
        Proxy = "proxy",
        /// A hosting provider.
        Hosting = "hosting",
        /// An ordinary address, on no anonymizing network.
        None = "none",
    }
}

wire_enum! {
    /// What sort of client made the request.
    pub enum VisitorKind {
        /// A person in an ordinary browser or app.
        Human = "human",
        /// An AI agent; [`EventVisitor::ai`](crate::EventVisitor::ai) names it.
        AiBot = "ai_bot",
        /// A browser driven by automation software.
        Automation = "automation",
        /// A search engine crawler.
        SearchCrawler = "search_crawler",
        /// Only in an agent sightings answer: a request the server could not
        /// use; ttl 0, never remembered.
        Unknown = "unknown",
    }
}

wire_enum! {
    /// What an AI agent's operator says its traffic is for.
    pub enum AiPurpose {
        /// Collecting content to train models.
        Training = "training",
        /// Indexing for an AI answer or search product.
        Search = "search",
        /// Reading a page a person asked an assistant to read.
        UserFetch = "user_fetch",
        /// Driving a browser on a person's behalf.
        Agent = "agent",
    }
}

wire_enum! {
    /// An AI agent's fixed identifier, the value of
    /// [`AiAgent::id`](crate::AiAgent::id) and of the events list's
    /// [`ai_agent`](crate::EventListParams::ai_agent) filter.
    ///
    /// Compare this, never the agent's name, which is display text and can
    /// change. It names a claim: before letting an agent in, also check that
    /// [`AiVerification::result`](crate::AiVerification::result) is
    /// [`AiVerificationResult::Pass`].
    pub enum AiAgentId {
        /// OpenAI's GPTBot, collecting content to train models.
        Gptbot = "gptbot",
        /// OpenAI's OAI-SearchBot, indexing for its search product.
        OaiSearchbot = "oai-searchbot",
        /// OpenAI's ChatGPT-User, reading a page a person asked for.
        ChatgptUser = "chatgpt-user",
        /// OpenAI's ChatGPT agent, driving a browser on a person's behalf.
        ChatgptAgent = "chatgpt-agent",
        /// Anthropic's Claude-Agent, driving a browser on a person's behalf.
        ClaudeAgent = "claude-agent",
        /// Anthropic's Claude-User, reading a page a person asked for.
        ClaudeUser = "claude-user",
        /// Anthropic's Claude-SearchBot, indexing for search.
        ClaudeSearchbot = "claude-searchbot",
        /// Anthropic's ClaudeBot, collecting content to train models.
        Claudebot = "claudebot",
        /// Anthropic's retired Claude-Web token.
        ClaudeWeb = "claude-web",
        /// Anthropic's retired Anthropic-AI token.
        AnthropicAi = "anthropic-ai",
        /// Google's Google-Agent, driving a browser on a person's behalf.
        GoogleAgent = "google-agent",
        /// Google's Google-NotebookLM, reading a page a person asked for.
        GoogleNotebooklm = "google-notebooklm",
        /// Google's Gemini-Deep-Research, reading a page a person asked for.
        GeminiDeepResearch = "gemini-deep-research",
        /// Google's Google-CloudVertexBot, indexing for an AI product.
        GoogleCloudvertexbot = "google-cloudvertexbot",
        /// Perplexity's Perplexity-User, reading a page a person asked for.
        PerplexityUser = "perplexity-user",
        /// Perplexity's PerplexityBot, indexing for search.
        Perplexitybot = "perplexitybot",
        /// Meta's Meta-ExternalFetcher, reading a page a person asked for.
        MetaExternalfetcher = "meta-externalfetcher",
        /// Meta's Meta-ExternalAgent, collecting content to train models.
        MetaExternalagent = "meta-externalagent",
        /// Meta's Meta-WebIndexer, indexing for search.
        MetaWebindexer = "meta-webindexer",
        /// Amazon's Amzn-User, reading a page a person asked for.
        AmznUser = "amzn-user",
        /// Amazon's Amzn-SearchBot, indexing for search.
        AmznSearchbot = "amzn-searchbot",
        /// Amazon's Amazonbot, collecting content to train models.
        Amazonbot = "amazonbot",
        /// Mistral AI's MistralAI-User, reading a page a person asked for.
        MistralaiUser = "mistralai-user",
        /// DuckDuckGo's DuckAssistBot, indexing for its AI answers.
        Duckassistbot = "duckassistbot",
        /// ByteDance's Bytespider, collecting content to train models.
        Bytespider = "bytespider",
        /// Common Crawl's CCBot, collecting content to train models.
        Ccbot = "ccbot",
        /// You.com's YouBot, indexing for search.
        Youbot = "youbot",
        /// Diffbot, collecting content to train models.
        Diffbot = "diffbot",
        /// Cohere's Cohere-AI, collecting content to train models.
        CohereAi = "cohere-ai",
        /// Timpi's Timpibot, collecting content to train models.
        Timpibot = "timpibot",
        /// Webz.io's Omgili, collecting content to train models.
        Omgili = "omgili",
        /// ImageSift's ImagesiftBot, collecting content to train models.
        Imagesiftbot = "imagesiftbot",
        /// The Allen Institute for AI's AI2Bot, collecting content to train
        /// models.
        Ai2bot = "ai2bot",
        /// Browserbase, a cloud browser platform driving a browser on a
        /// person's behalf.
        Browserbase = "browserbase",
        /// Anchor Browser, a cloud browser platform driving a browser on a
        /// person's behalf.
        AnchorBrowser = "anchor-browser",
    }
}

wire_enum! {
    /// The fixed identifier of the company that operates an AI agent, the
    /// value of [`AiAgent::provider`](crate::AiAgent::provider) and of the
    /// events list's [`ai_provider`](crate::EventListParams::ai_provider)
    /// filter.
    ///
    /// Compare this, never
    /// [`AiAgent::provider_name`](crate::AiAgent::provider_name), which is
    /// display text.
    pub enum AiProvider {
        /// OpenAI.
        Openai = "openai",
        /// Anthropic.
        Anthropic = "anthropic",
        /// Google.
        Google = "google",
        /// Perplexity.
        Perplexity = "perplexity",
        /// Meta.
        Meta = "meta",
        /// Amazon.
        Amazon = "amazon",
        /// Mistral AI.
        MistralAi = "mistral-ai",
        /// DuckDuckGo.
        Duckduckgo = "duckduckgo",
        /// ByteDance.
        Bytedance = "bytedance",
        /// Common Crawl.
        CommonCrawl = "common-crawl",
        /// You.com.
        YouCom = "you-com",
        /// Diffbot.
        Diffbot = "diffbot",
        /// Cohere.
        Cohere = "cohere",
        /// Timpi.
        Timpi = "timpi",
        /// Webz.io.
        WebzIo = "webz-io",
        /// ImageSift.
        Imagesift = "imagesift",
        /// The Allen Institute for AI.
        AllenInstituteForAi = "allen-institute-for-ai",
        /// Browserbase.
        Browserbase = "browserbase",
        /// Anchor Browser.
        AnchorBrowser = "anchor-browser",
    }
}

wire_enum! {
    /// Where an AI agent runs.
    pub enum AiRuntime {
        /// The operator's own infrastructure.
        ProviderCloud = "provider_cloud",
        /// A third party's cloud browser.
        HostedBrowser = "hosted_browser",
        /// A person's own browser.
        UserDevice = "user_device",
    }
}

wire_enum! {
    /// Which check confirmed an AI agent's claimed identity.
    pub enum AiVerificationMethod {
        /// The `signature` check.
        Signature = "signature",
        /// The `ip_list` check.
        IpList = "ip_list",
        /// The `reverse_dns` check.
        ReverseDns = "reverse_dns",
        /// None: the claim could not be confirmed.
        None = "none",
    }
}

wire_enum! {
    /// Whether an AI agent's claimed identity was confirmed.
    pub enum AiVerificationResult {
        /// Confirmed to come from the operator it names.
        Pass = "pass",
        /// The name is borrowed: the request did not come from that operator.
        Fail = "fail",
        /// It could not be confirmed; the name is only the client's claim.
        NotAttempted = "not_attempted",
    }
}

wire_enum! {
    /// The deployment an event was recorded in, set by the key that submitted
    /// it.
    pub enum Environment {
        /// Real traffic.
        Production = "production",
        /// A pre-production deployment.
        Staging = "staging",
        /// A laptop, a CI run or an integration test.
        Development = "development",
    }
}

wire_enum! {
    /// The platform an event was scored as:
    /// [`EventDevice::platform`](crate::EventDevice::platform). It is coarser
    /// than the SDK platform: a React Native app on iOS is scored as
    /// [`RiskPlatform::Ios`].
    pub enum RiskPlatform {
        /// A browser.
        Web = "web",
        /// An iOS app.
        Ios = "ios",
        /// An Android app.
        Android = "android",
    }
}

wire_enum! {
    /// Which risk profile scored an event.
    pub enum RiskSource {
        /// The SDK key's own profile.
        Key = "key",
        /// The organization's profile.
        Organization = "organization",
        /// The weights the platform ships with.
        Default = "default",
    }
}

wire_enum! {
    /// The browsers [`EventDeviceAgent::name`](crate::EventDeviceAgent::name)
    /// can name. That field also names apps, crawlers, AI agents and tools, so
    /// it is not a closed set: compare with these and let any other value
    /// through.
    pub enum Browser {
        /// Brave.
        Brave = "Brave",
        /// Chrome, and a browser that names itself nowhere, such as Vivaldi
        /// by default.
        Chrome = "Chrome",
        /// DuckDuckGo.
        DuckDuckGo = "DuckDuckGo",
        /// Edge.
        Edge = "Edge",
        /// Firefox, and Tor Browser on Android, which presents itself as Firefox.
        Firefox = "Firefox",
        /// Opera.
        Opera = "Opera",
        /// Safari.
        Safari = "Safari",
        /// Samsung Internet.
        SamsungInternet = "Samsung Internet",
        /// Tor Browser. Its version is that of the Firefox it is built on.
        TorBrowser = "Tor Browser",
        /// Vivaldi, when its user lets it name itself.
        Vivaldi = "Vivaldi",
        /// Yandex Browser.
        YandexBrowser = "Yandex Browser",
    }
}

wire_enum! {
    /// The operating systems [`EventDevice::os`](crate::EventDevice::os) can
    /// name, without a release.
    pub enum OperatingSystem {
        /// Android.
        Android = "Android",
        /// ChromeOS.
        ChromeOs = "ChromeOS",
        /// iOS and iPadOS.
        Ios = "iOS",
        /// Linux.
        Linux = "Linux",
        /// macOS. An iPad asking for desktop sites also says macOS.
        MacOs = "macOS",
        /// Windows.
        Windows = "Windows",
    }
}

wire_enum! {
    /// The SDKs [`EventSdk::platform`](crate::EventSdk::platform) can name.
    /// It is finer than [`EventDevice::platform`](crate::EventDevice::platform):
    /// a Flutter app on iOS is scored as iOS.
    pub enum SdkPlatform {
        /// The browser SDK, and the framework packages built on it.
        Web = "web",
        /// The iOS SDK.
        Ios = "ios",
        /// The Android SDK.
        Android = "android",
        /// React Native on iOS.
        ReactNativeIos = "react-native-ios",
        /// React Native on Android.
        ReactNativeAndroid = "react-native-android",
        /// Flutter on iOS.
        FlutterIos = "flutter-ios",
        /// Flutter on Android.
        FlutterAndroid = "flutter-android",
        /// Lynx on iOS.
        LynxIos = "lynx-ios",
        /// Lynx on Android.
        LynxAndroid = "lynx-android",
    }
}

wire_enum! {
    /// What the report was taken on:
    /// [`EventDevice::kind`](crate::EventDevice::kind).
    pub enum DeviceKind {
        /// A desktop or laptop.
        Desktop = "desktop",
        /// A phone.
        Mobile = "mobile",
        /// A tablet.
        Tablet = "tablet",
        /// A client with no device at all.
        Server = "server",
    }
}

wire_enum! {
    /// Why identify requests were refused:
    /// [`Refusal::reason`](crate::Refusal::reason).
    pub enum RefusalReason {
        /// The key has expired.
        ExpiredKey = "expired_key",
        /// The key was revoked.
        RevokedKey = "revoked_key",
        /// The site is not among the key's allowed origins.
        OriginNotAllowed = "origin_not_allowed",
        /// A secret key was sent from a mobile app.
        SecretKeyInApp = "secret_key_in_app",
        /// The production key names no app for the platform.
        AppNotConfigured = "app_not_configured",
        /// The app is not among the key's allowed apps.
        AppNotAllowed = "app_not_allowed",
        /// The organization is suspended or closed.
        OrganizationSuspended = "organization_suspended",
        /// Billing is blocked.
        BillingBlocked = "billing_blocked",
        /// The organization is out of credit.
        NoCredit = "no_credit",
        /// A rate limit was exceeded; `scope` says which.
        RateLimited = "rate_limited",
    }
}

wire_enum! {
    /// Which limit refused a request:
    /// [`ApiError::rate_limit_scope`](crate::ApiError::rate_limit_scope), and
    /// [`Refusal::scope`](crate::Refusal::scope) for `rate_limited`.
    pub enum RateLimitScope {
        /// The key's own limit.
        Key = "key",
        /// The organization's limit.
        Organization = "organization",
        /// The organization's limit on staging and development traffic
        /// together.
        OrganizationNonproduction = "organization_nonproduction",
        /// The share of the organization's limit that is kept for production.
        OrganizationReserve = "organization_reserve",
        /// The project's share of the organization's limit.
        ProjectShare = "project_share",
        /// One visitor address sending too fast with a public key.
        Address = "address",
        /// The organization's daily allowance, renewed at the next UTC day.
        /// Only agent sightings have one.
        Daily = "daily",
    }
}

wire_enum! {
    /// An organization's billing status: `previous_status` and
    /// `current_status` of a `billing.status_changed` webhook.
    pub enum BillingStatus {
        /// No payment method on file. Traffic is paid from credit.
        Free = "free",
        /// A payment method is on file.
        Active = "active",
        /// A payment failed. Traffic is still accepted.
        PastDue = "past_due",
        /// Identify requests are refused.
        Blocked = "blocked",
    }
}

wire_enum! {
    /// The type of a webhook delivery.
    pub enum WebhookEventType {
        /// `identification.completed`.
        IdentificationCompleted = "identification.completed",
        /// `identification.refused`.
        IdentificationRefused = "identification.refused",
        /// `visitor.suspect`.
        VisitorSuspect = "visitor.suspect",
        /// `billing.status_changed`.
        BillingStatusChanged = "billing.status_changed",
        /// `usage.daily_settled`.
        UsageDailySettled = "usage.daily_settled",
        /// `webhook.test`, sent when a test delivery is requested for one
        /// endpoint. Nobody subscribes to it.
        Test = "webhook.test",
    }
}

wire_enum! {
    /// The environment of a webhook delivery: live for production keys, test
    /// for every other environment.
    pub enum WebhookEnvironment {
        /// Production traffic.
        Live = "live",
        /// Every other environment.
        Test = "test",
    }
}
