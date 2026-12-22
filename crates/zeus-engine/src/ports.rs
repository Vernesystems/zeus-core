//! Ports the engine calls out through, owned by the embedding daemon.
//!
//! Approvals are **human-only** and their lifecycle (daemon-computed facts, request hash, expiry,
//! single-use decisions, channels) belongs to the daemon (spec 07). The engine only knows when a
//! decision is *needed* (transitions S02, S07, S11, S23, S41) and when one has been *taken*
//! ([`Engine::apply_approval`](crate::Engine::apply_approval)); it never decides, creates grants from
//! agent input, or reads cookies on behalf of an agent.

use async_trait::async_trait;
use bytes::Bytes;
use tokio_util::sync::CancellationToken;
use zeus_types::{
    Approval, ApprovalId, ApprovalKind, ApprovalSummary, ErrorEnvelope, GrantScope, Hex256, JobId,
    Origin, RunId, Validators, VerificationBasis,
};

/// What the engine asks the daemon to put in front of a human.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// Authoritative engine snapshot for daemon-computed approval facts, before initial persistence.
    pub job: Option<zeus_types::Job>,
    /// Canonical reserved final destination, including collision resolution.
    pub dest_path: Option<String>,
    /// What is being asked.
    pub kind: ApprovalKind,
    /// The job concerned.
    pub job_id: Option<JobId>,
    /// The run concerned.
    pub run_id: Option<RunId>,
    /// The origin concerned.
    pub origin: Option<Origin>,
    /// Scopes the human may choose (defaults per kind: [`ApprovalKind::default_allowed_scopes`]).
    pub allowed_scopes: Vec<GrantScope>,
    /// Why, for example `handoff.interrupted`, `session.first_use`, `retry.exhausted`, `grant.revoked`.
    pub reason_codes: Vec<String>,
    /// Display data computed by the engine from the job (redacted URL, size, source kind). The title is
    /// untrusted text.
    pub summary: ApprovalSummary,
}

/// The daemon's approvals manager, as the engine sees it.
#[async_trait]
pub trait ApprovalPort: Send + Sync {
    /// Creates the approval (assigns its id and expiry, computes the request hash, notifies the trust
    /// surfaces) and returns it. Fails with `policy.too_many_pending` when 50 are already pending.
    async fn request(&self, request: ApprovalRequest) -> Result<Approval, ErrorEnvelope>;

    /// Withdraws a pending approval because its job was canceled (decision `cancel`, actor `system`).
    async fn withdraw(&self, approval_id: ApprovalId) -> Result<(), ErrorEnvelope>;
}

/// Per-job network policy supplied by an embedding that runs workflows.
/// The returned transport must enforce approved host boundaries, robots and connected-peer policy
/// on every request, including redirects and range retries.
pub trait JobTransportFactory: Send + Sync {
    /// Construct a scoped transport. None is allowed only for ordinary, non-workflow downloads.
    fn for_job(
        &self,
        spec: &zeus_types::JobSpec,
    ) -> Result<Option<std::sync::Arc<dyn zeus_http::HttpTransport>>, ErrorEnvelope>;
    /// Resolve private transport bindings using the durable engine-minted job identity. The
    /// default preserves existing embedders; caller-controlled labels are never authority.
    fn for_job_id(
        &self,
        _job_id: JobId,
        spec: &zeus_types::JobSpec,
    ) -> Result<Option<std::sync::Arc<dyn zeus_http::HttpTransport>>, ErrorEnvelope> {
        self.for_job(spec)
    }
    /// Enforce run-wide commit budgets while the journal writer excludes concurrent commits.
    fn validate_commit(
        &self,
        _spec: &zeus_types::JobSpec,
        _txn: &dyn zeus_journal::ReadTxn,
        _range: zeus_types::ByteRange,
    ) -> Result<(), ErrorEnvelope> {
        Ok(())
    }
    /// Recheck identity-bound source authority at every durable commit, including after refresh
    /// or revocation. Existing workflow factories retain their original validation.
    fn validate_job_commit(
        &self,
        _job_id: JobId,
        spec: &zeus_types::JobSpec,
        txn: &dyn zeus_journal::ReadTxn,
        range: zeus_types::ByteRange,
    ) -> Result<(), ErrorEnvelope> {
        self.validate_commit(spec, txn, range)
    }
}

/// One received byte chunk delivered by a push-based or unidirectional ingest transport
/// (for example an `AIRKISS-RX` optical diode receiver or offline bundle stream).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestChunk {
    /// Byte offset inside the destination file (chunks may arrive in-order or out-of-order).
    pub offset: u64,
    /// Verified payload bytes to persist at `offset`.
    pub data: Bytes,
}

/// Metadata advertised by a [`PushReceiver`] before streaming chunks into the engine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngestMetadata {
    /// Total expected byte length when known ahead of time.
    pub total_bytes: Option<u64>,
    /// Optional suggested filename.
    pub filename: Option<String>,
    /// Optional declared media type.
    pub content_type: Option<String>,
    /// Optional expected SHA-256 digest supplied by the sender/manifest.
    pub expected_sha256: Option<Hex256>,
    /// Optional expected BLAKE3 digest supplied by the sender/manifest.
    pub expected_blake3: Option<Hex256>,
    /// Optional verification trust basis established by the transport (for example signed bundle).
    pub verification_basis: Option<VerificationBasis>,
    /// Optional validators associated with the ingested representation.
    pub validators: Validators,
}

/// Push-based byte stream feeding [`Engine::ingest_push`](crate::Engine::ingest_push).
///
/// Unlike [`zeus_http::HttpTransport`], a [`PushReceiver`] requires no return path or range
/// requests, enabling unidirectional optical diodes and offline streams to reuse Zeus's
/// `DataFile`, `RangeSet`, `Journal`, `Verify`, `AuditLog`, and `ArtifactStore` pipeline verbatim.
#[async_trait]
pub trait PushReceiver: Send + Sync {
    /// Returns stream metadata before payload chunks begin.
    async fn metadata(&self) -> Result<IngestMetadata, ErrorEnvelope>;

    /// Yields the next chunk, or `Ok(None)` when the stream has finished cleanly.
    async fn next_chunk(
        &mut self,
        cancel: &CancellationToken,
    ) -> Result<Option<IngestChunk>, ErrorEnvelope>;
}

/// Factory opening a [`PushReceiver`] for a push-ingested job alongside [`zeus_http::HttpTransport`].
#[async_trait]
pub trait IngestTransport: Send + Sync {
    /// Opens a push receiver bound to `job_id` and `spec`.
    async fn open_receiver(
        &self,
        job_id: JobId,
        spec: &zeus_types::JobSpec,
    ) -> Result<Box<dyn PushReceiver>, ErrorEnvelope>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_port_is_object_safe() {
        fn takes(_: Option<&dyn ApprovalPort>) {}
        fn takes_push(_: Option<&dyn PushReceiver>) {}
        fn takes_ingest(_: Option<&dyn IngestTransport>) {}
        takes(None);
        takes_push(None);
        takes_ingest(None);
    }
}
