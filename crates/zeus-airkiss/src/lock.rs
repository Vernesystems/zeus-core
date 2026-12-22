//! `AIRKISS-LOCK`: Outbound fixed-schema CBOR/JCS `FetchIntent` framing with covert-channel
//! controls, host/topic allowlists, Shannon-entropy screening, daily byte-budget enforcement,
//! and Ed25519 signature verification.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use zeus_types::{Hex256, RedactMode, ResourceUri, Timestamp, redact_url};
use zeus_verify::canonical::to_jcs_bytes;
use zeus_verify::dsse::{TrustedEd25519Key, key_id_for};

use crate::{AirKissError, AirKissResult};

const LOCK_SIGN_DOMAIN: &[u8] = b"airkiss-lock-v1\0";
/// Hard upper bound on active replay-window entries tracked in memory.
const MAX_REPLAY_ENTRIES: usize = 16_384;
/// Retention window for daily budget ledger buckets (in milliseconds: 2 UTC days).
const LEDGER_RETENTION_MS: i64 = 2 * 86_400_000;

/// Serialization format used for an outbound [`SignedFetchIntent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentEncoding {
    /// Deterministic compact CBOR (`ciborium`).
    Cbor,
    /// Canonical JSON (RFC 8785 JCS).
    Jcs,
}

impl IntentEncoding {
    const fn tag_byte(self) -> u8 {
        match self {
            Self::Cbor => 0x01,
            Self::Jcs => 0x02,
        }
    }
}

/// Fixed-schema outbound fetch intent permitted across a dual-diode airlock.
///
/// Carries no free-text prompts, no browser cookies, no session headers, and no internal hostnames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchIntent {
    /// Schema version (always `1`).
    pub version: u8,
    /// Unique intent identifier (ULID string, at most 64 chars).
    pub intent_id: String,
    /// Creation timestamp (UTC).
    pub created_at: Timestamp,
    /// Target resource URI to fetch in the DMZ.
    pub resource: ResourceUri,
    /// Pre-approved narrow topic tag (for example `"cve/nvd"` or `"sec/edgar"`).
    pub topic: String,
    /// Maximum acceptable response size in bytes.
    pub max_bytes: u64,
    /// Optional pinned SHA-256 digest expected for the fetched artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<Hex256>,
}

impl FetchIntent {
    /// Serializes this intent into canonical bytes under `encoding`.
    pub fn encode(&self, encoding: IntentEncoding) -> AirKissResult<Vec<u8>> {
        match encoding {
            IntentEncoding::Cbor => {
                let mut out = Vec::new();
                ciborium::into_writer(self, &mut out)
                    .map_err(|_| AirKissError::Malformed("could not encode CBOR intent"))?;
                Ok(out)
            }
            IntentEncoding::Jcs => Ok(to_jcs_bytes(self)?),
        }
    }

    /// Decodes an intent from canonical `encoding` bytes, rejecting any trailing bytes,
    /// non-canonical CBOR/JCS encoding, whitespace padding, or escape smuggling.
    pub fn decode(encoding: IntentEncoding, bytes: &[u8]) -> AirKissResult<Self> {
        let intent: Self = match encoding {
            IntentEncoding::Cbor => ciborium::from_reader(bytes)
                .map_err(|_| AirKissError::Malformed("could not decode CBOR intent"))?,
            IntentEncoding::Jcs => serde_json::from_slice(bytes)
                .map_err(|_| AirKissError::Malformed("could not decode JCS intent"))?,
        };
        let canonical = intent.encode(encoding)?;
        if canonical != bytes {
            return Err(AirKissError::Malformed(
                "intent payload is not strictly canonical",
            ));
        }
        Ok(intent)
    }
}

/// Ed25519-signed wire frame carrying a fixed-schema [`FetchIntent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedFetchIntent {
    /// Encoding of `payload`.
    pub encoding: IntentEncoding,
    /// Canonical CBOR or JCS bytes of the [`FetchIntent`].
    pub payload: Vec<u8>,
    /// BLAKE3 hex key id of the enclave signing key.
    pub key_id: String,
    /// 64-byte Ed25519 signature over `LOCK_SIGN_DOMAIN || encoding_tag || payload`.
    pub signature: Vec<u8>,
}

impl SignedFetchIntent {
    /// Encodes and signs `intent` under `encoding` using the enclave's Ed25519 `signing_key`.
    pub fn sign(
        intent: &FetchIntent,
        encoding: IntentEncoding,
        signing_key: &SigningKey,
    ) -> AirKissResult<Self> {
        let payload = intent.encode(encoding)?;
        let msg = signing_message(encoding, &payload);
        let sig = signing_key.sign(&msg);
        Ok(Self {
            encoding,
            payload,
            key_id: key_id_for(&signing_key.verifying_key()),
            signature: sig.to_bytes().to_vec(),
        })
    }

    /// Total wire byte size counted against the daily covert-channel budget.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.payload.len() + self.signature.len() + self.key_id.len() + 16
    }

    /// Verifies the Ed25519 signature against `trusted_keys` and decodes the [`FetchIntent`].
    pub fn verify_and_decode(
        &self,
        trusted_keys: &[TrustedEd25519Key],
    ) -> AirKissResult<(FetchIntent, String)> {
        if trusted_keys.is_empty() {
            return Err(AirKissError::PolicyDenied(
                "no trusted signing keys are configured",
            ));
        }
        let sig_arr: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| AirKissError::Malformed("invalid signature length"))?;
        let sig = Signature::from_bytes(&sig_arr);
        let msg = signing_message(self.encoding, &self.payload);
        let mut matched_key = None;
        for key in trusted_keys {
            if !self.key_id.is_empty() && !key.key_id.is_empty() && self.key_id != key.key_id {
                continue;
            }
            if key.verifying_key.verify_strict(&msg, &sig).is_ok() {
                matched_key = Some(key.key_id.clone());
                break;
            }
        }
        let Some(key_id) = matched_key else {
            return Err(AirKissError::PolicyDenied(
                "request signature could not be verified",
            ));
        };
        let intent = FetchIntent::decode(self.encoding, &self.payload)?;
        Ok((intent, key_id))
    }
}

fn signing_message(encoding: IntentEncoding, payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(LOCK_SIGN_DOMAIN.len() + 1 + payload.len());
    msg.extend_from_slice(LOCK_SIGN_DOMAIN);
    msg.push(encoding.tag_byte());
    msg.extend_from_slice(payload);
    msg
}

/// Computes Shannon entropy in bits per byte (`0.0..=8.0`).
#[must_use]
pub fn shannon_entropy_bits(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Policy enforced on every outbound `AIRKISS-LOCK` intent before crossing the outbound diode.
#[derive(Debug, Clone)]
pub struct AirKissLockPolicy {
    /// Allowed destination hosts (exact match `"api.nvd.nist.gov"` or domain suffix `".nist.gov"`).
    pub allowed_hosts: Vec<String>,
    /// Allowed topic tags (exact match).
    pub allowed_topics: Vec<String>,
    /// Reject private, loopback, link-local, or `.local`/`.internal` destinations (default false).
    pub allow_private_hosts: bool,
    /// Maximum allowed URI length in bytes (default 256).
    pub max_uri_bytes: usize,
    /// Maximum allowed total signed frame length in bytes (default 1024).
    pub max_frame_bytes: usize,
    /// Maximum Shannon entropy (bits/byte) permitted on path/query/topic strings of at least
    /// `entropy_min_len` bytes (default 4.6 bits/byte, rejecting encoded covert payloads).
    pub max_entropy_bits: f64,
    /// Minimum string length before Shannon-entropy rejection applies (default 24 bytes).
    pub entropy_min_len: usize,
    /// Maximum total outbound bytes permitted per UTC day across the airlock (default 64 KiB).
    pub daily_byte_budget: u64,
    /// Maximum permitted age of a signed intent relative to current time (default 300 s).
    pub max_intent_age_secs: u64,
    /// Pinned Ed25519 public keys authorized to sign outbound intents.
    pub trusted_keys: Vec<TrustedEd25519Key>,
}

impl Default for AirKissLockPolicy {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            allowed_topics: Vec::new(),
            allow_private_hosts: false,
            max_uri_bytes: 256,
            max_frame_bytes: 1024,
            max_entropy_bits: 4.6,
            entropy_min_len: 24,
            daily_byte_budget: 64 * 1024,
            max_intent_age_secs: 300,
            trusted_keys: Vec::new(),
        }
    }
}

/// Tracks cumulative outbound bytes per UTC calendar day (`YYYY-MM-DD`) to cap covert channels.
#[derive(Debug, Clone, Default)]
pub struct CovertBudgetLedger {
    daily_bytes: BTreeMap<String, u64>,
}

impl CovertBudgetLedger {
    /// Creates an empty daily ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// UTC calendar day key (`YYYY-MM-DD`) extracted from `now`.
    #[must_use]
    pub fn day_key(now: Timestamp) -> String {
        now.to_rfc3339().chars().take(10).collect()
    }

    /// Bytes already consumed on `now`'s UTC calendar day.
    #[must_use]
    pub fn used_today(&self, now: Timestamp) -> u64 {
        self.daily_bytes
            .get(&Self::day_key(now))
            .copied()
            .unwrap_or(0)
    }

    /// Number of UTC day buckets currently retained in memory.
    #[must_use]
    pub fn tracked_days(&self) -> usize {
        self.daily_bytes.len()
    }

    /// Attempts to charge `bytes` against `daily_limit` on `now`'s UTC day, pruning buckets older
    /// than 2 days so the ledger stays bounded indefinitely.
    pub fn try_charge(
        &mut self,
        now: Timestamp,
        bytes: u64,
        daily_limit: u64,
    ) -> AirKissResult<u64> {
        if let Ok(cutoff) =
            Timestamp::from_unix_millis(now.unix_millis().saturating_sub(LEDGER_RETENTION_MS))
        {
            let cutoff_day = Self::day_key(cutoff);
            self.daily_bytes
                .retain(|day, _| day.as_str() >= cutoff_day.as_str());
        }
        let day = Self::day_key(now);
        let used = self.daily_bytes.get(&day).copied().unwrap_or(0);
        let next = used
            .checked_add(bytes)
            .ok_or(AirKissError::BudgetExceeded)?;
        if next > daily_limit {
            return Err(AirKissError::BudgetExceeded);
        }
        self.daily_bytes.insert(day, next);
        Ok(daily_limit - next)
    }
}

/// Verified outbound intent admitted by [`AirKissLockGate`].
#[derive(Debug, Clone)]
pub struct AdmittedIntent {
    /// Decoded and verified intent.
    pub intent: FetchIntent,
    /// Key id of the signing enclave key.
    pub signer_key_id: String,
    /// Remaining outbound bytes allowed for the current UTC day.
    pub remaining_daily_bytes: u64,
}

/// Enforces all `AIRKISS-LOCK` signature, allowlist, entropy, and daily covert-channel rules.
#[derive(Debug, Clone)]
pub struct AirKissLockGate {
    policy: AirKissLockPolicy,
    ledger: CovertBudgetLedger,
    /// Active replay window mapping `intent_id -> expires_at_unix_ms`.
    seen_intents: BTreeMap<String, i64>,
    /// Expiry-ordered index `(expires_at_unix_ms, intent_id)` for fast pruning.
    seen_expiry: BTreeSet<(i64, String)>,
}

impl AirKissLockGate {
    /// Creates a new gate enforcing `policy`.
    #[must_use]
    pub fn new(policy: AirKissLockPolicy) -> Self {
        Self {
            policy,
            ledger: CovertBudgetLedger::new(),
            seen_intents: BTreeMap::new(),
            seen_expiry: BTreeSet::new(),
        }
    }

    /// Returns bytes consumed so far today.
    #[must_use]
    pub fn used_today(&self, now: Timestamp) -> u64 {
        self.ledger.used_today(now)
    }

    /// Number of unexpired `intent_id` replay entries currently retained.
    #[must_use]
    pub fn tracked_replay_ids(&self) -> usize {
        self.seen_intents.len()
    }

    fn prune_expired_replays(&mut self, now_ms: i64) {
        while let Some((exp, id)) = self.seen_expiry.first().cloned() {
            if exp >= now_ms {
                break;
            }
            self.seen_expiry.remove(&(exp, id.clone()));
            if self.seen_intents.get(&id).copied() == Some(exp) {
                self.seen_intents.remove(&id);
            }
        }
    }

    /// Verifies and admits a [`SignedFetchIntent`], charging the daily covert-channel budget only
    /// when all cryptographic and policy checks pass.
    pub fn admit(
        &mut self,
        frame: &SignedFetchIntent,
        now: Timestamp,
    ) -> AirKissResult<AdmittedIntent> {
        let wire_len = frame.wire_len();
        if wire_len > self.policy.max_frame_bytes {
            return Err(AirKissError::PolicyDenied(
                "outbound request exceeds maximum allowed size",
            ));
        }
        let (intent, signer_key_id) = frame.verify_and_decode(&self.policy.trusted_keys)?;
        if intent.version != 1 {
            return Err(AirKissError::Malformed("unsupported intent schema version"));
        }
        if intent.intent_id.is_empty()
            || intent.intent_id.len() > 64
            || !intent
                .intent_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(AirKissError::PolicyDenied("invalid intent identifier"));
        }
        // Freshness check (reject stale replays and far-future timestamps > 60s skew).
        let now_ms = now.unix_millis();
        let max_age_ms =
            i64::try_from(self.policy.max_intent_age_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        if now_ms > intent.created_at.unix_millis().saturating_add(max_age_ms)
            || intent.created_at.unix_millis() > now_ms.saturating_add(60_000)
        {
            return Err(AirKissError::PolicyDenied(
                "request timestamp is expired or out of window",
            ));
        }

        // Bounded replay protection: reject duplicate intent_ids before charging budget.
        self.prune_expired_replays(now_ms);
        if self.seen_intents.contains_key(&intent.intent_id) {
            return Err(AirKissError::PolicyDenied(
                "replayed request identifier rejected",
            ));
        }
        if self.seen_intents.len() >= MAX_REPLAY_ENTRIES {
            return Err(AirKissError::PolicyDenied(
                "replay protection window is at capacity",
            ));
        }

        // Topic allowlist check.
        if !self
            .policy
            .allowed_topics
            .iter()
            .any(|t| t == &intent.topic)
        {
            return Err(AirKissError::PolicyDenied("topic is not on the allowlist"));
        }

        // URI length and host allowlist checks.
        let raw_uri = intent.resource.expose();
        if raw_uri.len() > self.policy.max_uri_bytes {
            return Err(AirKissError::PolicyDenied(
                "target address exceeds maximum allowed length",
            ));
        }
        let host = intent
            .resource
            .host()
            .ok_or(AirKissError::PolicyDenied("target address has no host"))?
            .to_ascii_lowercase();
        if !self.policy.allow_private_hosts && is_private_or_internal_host(&host) {
            return Err(AirKissError::PolicyDenied(
                "private or internal hosts are blocked on outbound requests",
            ));
        }
        if !host_matches_allowlist(&host, &self.policy.allowed_hosts) {
            return Err(AirKissError::PolicyDenied(
                "destination domain is not on the allowlist",
            ));
        }

        // Reject secret-bearing URLs (JWTs, cloud signatures, auth tokens) across HTTP, AIRKISS, and PIR.
        if has_sensitive_uri_params(&intent.resource) {
            return Err(AirKissError::PolicyDenied(
                "outbound address appears to contain sensitive parameters",
            ));
        }

        // Shannon-entropy covert-channel check across path, query, and topic.
        self.check_entropy_component(intent.topic.as_bytes())?;
        if let Some((_, after_scheme)) = raw_uri.split_once("://")
            && let Some((_, path_and_query)) = after_scheme.split_once('/')
        {
            self.check_entropy_component(path_and_query.as_bytes())?;
            for segment in path_and_query.split(['/', '?', '&', '=']) {
                self.check_entropy_component(segment.as_bytes())?;
            }
        }

        // Charge daily covert-channel byte budget last so rejected intents do not waste quota.
        let remaining_daily_bytes =
            self.ledger
                .try_charge(now, wire_len as u64, self.policy.daily_byte_budget)?;

        // Record admitted intent_id for `max_intent_age_secs + 60s` so replays cannot pass freshness.
        let replay_window_ms = i64::try_from(
            self.policy
                .max_intent_age_secs
                .saturating_add(60)
                .saturating_mul(1000),
        )
        .unwrap_or(i64::MAX);
        let replay_expires_at = now_ms.saturating_add(replay_window_ms);
        self.seen_intents
            .insert(intent.intent_id.clone(), replay_expires_at);
        self.seen_expiry
            .insert((replay_expires_at, intent.intent_id.clone()));

        Ok(AdmittedIntent {
            intent,
            signer_key_id,
            remaining_daily_bytes,
        })
    }

    fn check_entropy_component(&self, bytes: &[u8]) -> AirKissResult<()> {
        if bytes.len() >= self.policy.entropy_min_len
            && shannon_entropy_bits(bytes) > self.policy.max_entropy_bits
        {
            return Err(AirKissError::PolicyDenied(
                "outbound request contains suspicious high-entropy data",
            ));
        }
        Ok(())
    }
}

fn has_sensitive_uri_params(resource: &ResourceUri) -> bool {
    match resource {
        ResourceUri::Http(u) => redact_url(u.expose(), RedactMode::Record).redacted,
        ResourceUri::AirKiss(u) => {
            let Some((_, rest)) = u.expose().split_once("://") else {
                return true;
            };
            redact_url(&format!("https://{rest}"), RedactMode::Record).redacted
        }
        ResourceUri::Pir(u) => {
            let Some((_, rest)) = u.expose().split_once("://") else {
                return true;
            };
            redact_url(&format!("https://{rest}"), RedactMode::Record).redacted
        }
        // `OciRef::parse` already forbids userinfo, queries, and fragments.
        ResourceUri::Oci(_) => false,
    }
}

fn host_matches_allowlist(host: &str, allowlist: &[String]) -> bool {
    let host_trimmed = host.trim_matches(['[', ']']);
    allowlist.iter().any(|entry| {
        let pat = entry.to_ascii_lowercase();
        if let Some(suffix) = pat.strip_prefix('.') {
            host_trimmed == suffix || host_trimmed.ends_with(&pat)
        } else {
            host_trimmed == pat
        }
    })
}

fn is_private_or_internal_v4(v4: Ipv4Addr) -> bool {
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.octets()[0] == 0
        || v4.is_broadcast()
        || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64) // CGNAT 100.64/10
}

fn is_private_or_internal_host(host: &str) -> bool {
    let bare = host.trim_matches(['[', ']']).trim_end_matches('.');
    if bare.is_empty()
        || bare == "localhost"
        || bare.ends_with(".localhost")
        || bare.ends_with(".local")
        || bare.ends_with(".internal")
        || bare.ends_with(".invalid")
    {
        return true;
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_private_or_internal_v4(v4),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                    return is_private_or_internal_v4(v4);
                }
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
            }
        };
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy(sk: &SigningKey) -> AirKissLockPolicy {
        AirKissLockPolicy {
            allowed_hosts: vec!["nvd.nist.gov".into(), ".sec.gov".into()],
            allowed_topics: vec!["cve/nvd".into(), "filings/sec".into()],
            daily_byte_budget: 750,
            trusted_keys: vec![TrustedEd25519Key::from_verifying_key(sk.verifying_key())],
            ..AirKissLockPolicy::default()
        }
    }

    fn intent_with_id(id: &str, uri: &str, topic: &str, ts: Timestamp) -> FetchIntent {
        FetchIntent {
            version: 1,
            intent_id: id.into(),
            created_at: ts,
            resource: ResourceUri::parse(uri).unwrap(),
            topic: topic.into(),
            max_bytes: 10 * 1024 * 1024,
            expected_sha256: None,
        }
    }

    fn intent(uri: &str, topic: &str, ts: Timestamp) -> FetchIntent {
        intent_with_id("01J00000000000000000000001", uri, topic, ts)
    }

    #[test]
    fn admits_valid_cbor_and_jcs_intents_and_enforces_daily_budget() {
        let sk = SigningKey::from_bytes(&[12u8; 32]);
        let mut gate = AirKissLockGate::new(sample_policy(&sk));
        let day1 = Timestamp::from_unix_millis(1_760_000_000_000).unwrap();

        let cbor_frame = SignedFetchIntent::sign(
            &intent_with_id(
                "01J00000000000000000000001",
                "https://nvd.nist.gov/feeds/2026.json",
                "cve/nvd",
                day1,
            ),
            IntentEncoding::Cbor,
            &sk,
        )
        .unwrap();
        let res1 = gate.admit(&cbor_frame, day1).unwrap();
        assert_eq!(res1.intent.topic, "cve/nvd");

        let jcs_frame = SignedFetchIntent::sign(
            &intent_with_id(
                "01J00000000000000000000002",
                "https://data.sec.gov/api/xbrl/company.json",
                "filings/sec",
                day1,
            ),
            IntentEncoding::Jcs,
            &sk,
        )
        .unwrap();
        let res2 = gate.admit(&jcs_frame, day1).unwrap();
        assert_eq!(res2.intent.topic, "filings/sec");

        // Third distinct intent pushes past 750-byte daily covert-channel budget.
        let third_frame = SignedFetchIntent::sign(
            &intent_with_id(
                "01J00000000000000000000003",
                "https://data.sec.gov/api/xbrl/company2.json",
                "filings/sec",
                day1,
            ),
            IntentEncoding::Jcs,
            &sk,
        )
        .unwrap();
        assert!(matches!(
            gate.admit(&third_frame, day1),
            Err(AirKissError::BudgetExceeded)
        ));

        // Next UTC day resets budget cleanly.
        let day2 = Timestamp::from_unix_millis(1_760_000_000_000 + 86_400_000).unwrap();
        let next_day_frame = SignedFetchIntent::sign(
            &intent_with_id(
                "01J00000000000000000000004",
                "https://nvd.nist.gov/feeds/2026-day2.json",
                "cve/nvd",
                day2,
            ),
            IntentEncoding::Cbor,
            &sk,
        )
        .unwrap();
        assert!(gate.admit(&next_day_frame, day2).is_ok());
    }

    #[test]
    fn rejects_high_entropy_covert_exfil_disallowed_domain_private_host_and_bad_sig() {
        let sk = SigningKey::from_bytes(&[21u8; 32]);
        let wrong_sk = SigningKey::from_bytes(&[22u8; 32]);
        let now = Timestamp::from_unix_millis(1_760_000_000_000).unwrap();
        let mut gate = AirKissLockGate::new(sample_policy(&sk));

        // 1. High-entropy covert exfiltration stuffed into URL path/query.
        let covert = SignedFetchIntent::sign(
            &intent(
                "https://nvd.nist.gov/q?d=aZ8kQ3mP9xV2wB7nL4cR6tY1fH5jK0sD8gW3vN9pM2qE7rT4uX6y",
                "cve/nvd",
                now,
            ),
            IntentEncoding::Cbor,
            &sk,
        )
        .unwrap();
        assert!(matches!(
            gate.admit(&covert, now),
            Err(AirKissError::PolicyDenied(_))
        ));

        // 2. Disallowed domain.
        let bad_host = SignedFetchIntent::sign(
            &intent("https://evil.example.com/feed.json", "cve/nvd", now),
            IntentEncoding::Cbor,
            &sk,
        )
        .unwrap();
        assert!(matches!(
            gate.admit(&bad_host, now),
            Err(AirKissError::PolicyDenied(_))
        ));

        // 3. Disallowed topic.
        let bad_topic = SignedFetchIntent::sign(
            &intent("https://nvd.nist.gov/feeds/2026.json", "exfil/raw", now),
            IntentEncoding::Cbor,
            &sk,
        )
        .unwrap();
        assert!(matches!(
            gate.admit(&bad_topic, now),
            Err(AirKissError::PolicyDenied(_))
        ));

        // 4. Private IP blocked even if allowlisted when allow_private_hosts == false.
        let mut priv_policy = sample_policy(&sk);
        priv_policy.allowed_hosts.push("10.0.0.5".into());
        let mut priv_gate = AirKissLockGate::new(priv_policy);
        let priv_frame = SignedFetchIntent::sign(
            &intent("https://10.0.0.5/internal/doc", "cve/nvd", now),
            IntentEncoding::Jcs,
            &sk,
        )
        .unwrap();
        assert!(matches!(
            priv_gate.admit(&priv_frame, now),
            Err(AirKissError::PolicyDenied(_))
        ));

        // 5. Untrusted Ed25519 signature rejected.
        let forged = SignedFetchIntent::sign(
            &intent("https://nvd.nist.gov/feeds/2026.json", "cve/nvd", now),
            IntentEncoding::Cbor,
            &wrong_sk,
        )
        .unwrap();
        assert!(matches!(
            gate.admit(&forged, now),
            Err(AirKissError::PolicyDenied(_))
        ));

        // Rejected intents must never consume daily quota.
        assert_eq!(gate.used_today(now), 0);
    }

    #[test]
    fn rejects_non_canonical_cbor_and_jcs_covert_smuggling() {
        let sk = SigningKey::from_bytes(&[33u8; 32]);
        let now = Timestamp::from_unix_millis(1_760_000_000_000).unwrap();
        let mut gate = AirKissLockGate::new(sample_policy(&sk));
        let base = intent("https://nvd.nist.gov/feeds/2026.json", "cve/nvd", now);

        // 1. CBOR trailing covert bytes appended after valid CBOR map.
        let mut smuggled_cbor = base.encode(IntentEncoding::Cbor).unwrap();
        smuggled_cbor.extend_from_slice(b"SECRET-COVERT-TRAILER");
        assert!(FetchIntent::decode(IntentEncoding::Cbor, &smuggled_cbor).is_err());
        let sig_cbor = sk
            .sign(&signing_message(IntentEncoding::Cbor, &smuggled_cbor))
            .to_bytes()
            .to_vec();
        let bad_cbor_frame = SignedFetchIntent {
            encoding: IntentEncoding::Cbor,
            payload: smuggled_cbor,
            key_id: key_id_for(&sk.verifying_key()),
            signature: sig_cbor,
        };
        assert!(matches!(
            gate.admit(&bad_cbor_frame, now),
            Err(AirKissError::Malformed(_))
        ));

        // 2. JCS whitespace padding & unicode-escape smuggling (`\u0063ve/nvd`).
        let jcs_str = String::from_utf8(base.encode(IntentEncoding::Jcs).unwrap()).unwrap();
        let padded_jcs = format!("  {jcs_str}  ").into_bytes();
        assert!(FetchIntent::decode(IntentEncoding::Jcs, &padded_jcs).is_err());

        let escaped_jcs = jcs_str.replacen("cve/nvd", "\\u0063ve/nvd", 1).into_bytes();
        let sig_jcs = sk
            .sign(&signing_message(IntentEncoding::Jcs, &escaped_jcs))
            .to_bytes()
            .to_vec();
        let bad_jcs_frame = SignedFetchIntent {
            encoding: IntentEncoding::Jcs,
            payload: escaped_jcs,
            key_id: key_id_for(&sk.verifying_key()),
            signature: sig_jcs,
        };
        assert!(matches!(
            gate.admit(&bad_jcs_frame, now),
            Err(AirKissError::Malformed(_))
        ));
        assert_eq!(gate.used_today(now), 0);
    }

    #[test]
    fn rejects_replayed_intent_ids_without_draining_budget_and_prunes_expired_entries() {
        let sk = SigningKey::from_bytes(&[44u8; 32]);
        let mut policy = sample_policy(&sk);
        policy.daily_byte_budget = 10_000;
        policy.max_intent_age_secs = 60;
        let mut gate = AirKissLockGate::new(policy);
        let t0 = Timestamp::from_unix_millis(1_760_000_000_000).unwrap();

        let frame = SignedFetchIntent::sign(
            &intent_with_id(
                "01JREPLAY00000000000000001",
                "https://nvd.nist.gov/feeds/2026.json",
                "cve/nvd",
                t0,
            ),
            IntentEncoding::Cbor,
            &sk,
        )
        .unwrap();

        gate.admit(&frame, t0).unwrap();
        let used_after_first = gate.used_today(t0);
        assert!(used_after_first > 0);
        assert_eq!(gate.tracked_replay_ids(), 1);

        // Immediate replay is rejected and does NOT charge daily budget.
        assert!(matches!(
            gate.admit(&frame, t0),
            Err(AirKissError::PolicyDenied(_))
        ));
        assert_eq!(gate.used_today(t0), used_after_first);

        // Advance past max_intent_age_secs + 60s (120s + 1s = 121s): expired replay entry is pruned
        // when the next fresh intent arrives.
        let t1 = Timestamp::from_unix_millis(t0.unix_millis() + 121_000).unwrap();
        let fresh = SignedFetchIntent::sign(
            &intent_with_id(
                "01JREPLAY00000000000000002",
                "https://nvd.nist.gov/feeds/2026.json",
                "cve/nvd",
                t1,
            ),
            IntentEncoding::Cbor,
            &sk,
        )
        .unwrap();
        gate.admit(&fresh, t1).unwrap();
        assert_eq!(gate.tracked_replay_ids(), 1);
    }

    #[test]
    fn blocks_ipv4_mapped_ipv6_trailing_dot_hosts_and_sensitive_airkiss_or_pir_queries() {
        let sk = SigningKey::from_bytes(&[55u8; 32]);
        let now = Timestamp::from_unix_millis(1_760_000_000_000).unwrap();

        // Direct unit checks on private/internal host normalization.
        for private in [
            "[::ffff:127.0.0.1]",
            "[::ffff:7f00:1]",
            "[::ffff:10.0.0.1]",
            "[::ffff:a00:1]",
            "[::1]",
            "localhost.",
            "foo.local.",
            "service.internal.",
        ] {
            assert!(
                is_private_or_internal_host(private),
                "expected {private} to be classified as private/internal"
            );
        }

        // End-to-end gate checks even when attacker hosts are mistakenly in allowlist.
        let mut policy = sample_policy(&sk);
        policy.allowed_hosts.extend([
            "::ffff:7f00:1".into(),
            "::ffff:a00:1".into(),
            "localhost.".into(),
            "foo.local.".into(),
            "diode.example".into(),
            "pir.example".into(),
        ]);
        let mut gate = AirKissLockGate::new(policy);

        for (i, uri) in [
            "https://[::ffff:127.0.0.1]/secret",
            "https://[::ffff:10.0.0.1]/secret",
            "https://localhost./secret",
            "https://foo.local./secret",
            "airkiss+lock://[::1]:49000/feeds/nvd",
            "airkiss+lock://diode.example/feeds/nvd?token=LEAKED-SECRET",
            "pir://pir.example/threat-intel/42?api_key=LEAKED-KEY",
        ]
        .iter()
        .enumerate()
        {
            let frame = SignedFetchIntent::sign(
                &intent_with_id(
                    &format!("01JBLOCK00000000000000000{i}"),
                    uri,
                    "cve/nvd",
                    now,
                ),
                IntentEncoding::Cbor,
                &sk,
            )
            .unwrap();
            assert!(
                matches!(gate.admit(&frame, now), Err(AirKissError::PolicyDenied(_))),
                "URI {uri} must be blocked"
            );
        }

        // Clean AirKiss / PIR URIs without sensitive params still succeed.
        let clean_ak = SignedFetchIntent::sign(
            &intent_with_id(
                "01JCLEAN000000000000000001",
                "airkiss+lock://diode.example/feeds/nvd?version=2",
                "cve/nvd",
                now,
            ),
            IntentEncoding::Cbor,
            &sk,
        )
        .unwrap();
        assert!(gate.admit(&clean_ak, now).is_ok());

        let clean_pir = SignedFetchIntent::sign(
            &intent_with_id(
                "01JCLEAN000000000000000002",
                "pir://pir.example/threat-intel/42?page=1",
                "cve/nvd",
                now,
            ),
            IntentEncoding::Cbor,
            &sk,
        )
        .unwrap();
        assert!(gate.admit(&clean_pir, now).is_ok());
    }

    #[test]
    fn covert_budget_ledger_prunes_buckets_older_than_two_days() {
        let mut ledger = CovertBudgetLedger::new();
        let base_ms = 1_760_000_000_000i64;
        for day_offset in 0..10i64 {
            let ts = Timestamp::from_unix_millis(base_ms + day_offset * 86_400_000).unwrap();
            ledger.try_charge(ts, 100, 1000).unwrap();
            assert!(
                ledger.tracked_days() <= 3,
                "ledger must never retain more than today + 2 prior days (got {})",
                ledger.tracked_days()
            );
        }
    }
}
