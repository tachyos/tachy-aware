//! TachyAware semantic routing core.
//!
//! This crate intentionally has no network, framework, GPU, or control-plane
//! dependency. It consumes versioned facts and makes a deterministic decision
//! only after semantic hard gates pass. Signed scope checks are local. Lease
//! issuance and Completion authority remain in Tachy Data Layer and Warp.

#[cfg(feature = "signed")]
mod authority;
#[cfg(feature = "signed")]
pub use authority::{ConfirmedRoute, ExactRoute, PreparedRoute, RouteAuthority};
pub mod replicas;
#[cfg(feature = "wire")]
mod wire;

use std::cmp::Ordering;
use std::collections::HashSet;
use tachy_contract_ref::{canonical_digest, is_sha256, valid_identifier};
#[cfg(feature = "signed")]
use tachy_contract_ref::{ContractRef, SignedBinding};

/// Hard upper bound shared by the scope issuer and the local selector.
pub const MAX_ROUTE_CANDIDATES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionStatus {
    Ready,
    Partial,
    RecomputeRequired,
    Invalid,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "wire", derive(serde::Serialize, serde::Deserialize))]
pub enum ActualPath {
    LocalReuse,
    RemoteLoad,
    PrefetchThenRun,
    Recompute,
    Recovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteReject {
    UnauthorizedTenant,
    InvalidRouteScope,
    StaleRunEpoch,
    LeaseExpired,
    FencingMismatch,
    ModelRevisionMismatch,
    LayoutMismatch,
    CompletionNotUsable,
    EnvironmentEpochMismatch,
    ProviderCapabilityMismatch,
    BudgetExhausted,
    NoEligibleEndpoint,
    RouteExpired,
    DeadlineExceeded,
}

impl ActualPath {
    fn tag(self) -> u8 {
        match self {
            Self::LocalReuse => 1,
            Self::RemoteLoad => 2,
            Self::PrefetchThenRun => 3,
            Self::Recompute => 4,
            Self::Recovery => 5,
        }
    }
}

/// v0.2. The namespace binds the authenticated principal and project, domain,
/// plan, resource and run. Old unscoped inputs cannot acquire these fields by
/// default. The legacy verification bit has no authority in the signed API.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "wire",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct RouteScope {
    pub scope_id: String,
    pub tenant_id: String,
    pub run_id: String,
    pub run_epoch: u64,
    pub quantum_id: String,
    pub candidate_endpoint_ids: Vec<String>,
    pub allowed_fallbacks: Vec<ActualPath>,
    pub primary_path: ActualPath,
    pub namespace_digest: String,
    pub demand_ref: String,
    pub authorization_expires_at_ms: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub policy_revision: String,
    pub signer: String,
    pub scope_digest: String,
    pub signature_ref: String,
    #[cfg_attr(feature = "wire", serde(deserialize_with = "wire::unverified"))]
    pub signature_verified: bool,
}
struct CheckedScope<'a> {
    scope: &'a RouteScope,
    candidates: HashSet<&'a str>,
    candidate_digest: String,
    subject: String,
    expires_at_ms: u64,
}

#[cfg(feature = "signed")]
pub struct VerifiedScope<'a> {
    checked: CheckedScope<'a>,
    verified_at_ms: u64,
    authorization_scope_digest: String,
    revocation_epoch: u64,
}

impl RouteScope {
    fn checked(&self) -> Result<CheckedScope<'_>, RouteReject> {
        let invalid = RouteReject::InvalidRouteScope;
        if ![
            &self.scope_id,
            &self.tenant_id,
            &self.run_id,
            &self.quantum_id,
            &self.policy_revision,
            &self.signer,
            &self.demand_ref,
        ]
        .iter()
        .all(|v| valid_identifier(v))
            || !is_sha256(&self.namespace_digest)
            || self.issued_at_ms >= self.expires_at_ms.min(self.authorization_expires_at_ms)
            || !(1..=MAX_ROUTE_CANDIDATES).contains(&self.candidate_endpoint_ids.len())
            || self.allowed_fallbacks.len() > 4
        {
            return Err(invalid);
        }
        let mut candidates = HashSet::with_capacity(self.candidate_endpoint_ids.len());
        let mut ids = Vec::with_capacity(self.candidate_endpoint_ids.len());
        for id in &self.candidate_endpoint_ids {
            if !valid_identifier(id) || !candidates.insert(id.as_str()) {
                return Err(invalid);
            }
            ids.push(id.as_bytes());
        }
        let candidate_digest =
            canonical_digest("aware/candidates/v2", &ids).map_err(|_| invalid)?;
        // First byte is the primary path. Subsequent bytes are the ordered
        // authorized alternatives. No implicit path or delimiter is used.
        let mut paths = vec![self.primary_path.tag()];
        for path in &self.allowed_fallbacks {
            if paths.contains(&path.tag()) {
                return Err(invalid);
            }
            paths.push(path.tag());
        }
        let subject = canonical_digest(
            "aware/scope/v2",
            &[
                self.scope_id.as_bytes(),
                self.tenant_id.as_bytes(),
                self.run_id.as_bytes(),
                &self.run_epoch.to_be_bytes(),
                self.quantum_id.as_bytes(),
                candidate_digest.as_bytes(),
                &paths,
                self.namespace_digest.as_bytes(),
                self.demand_ref.as_bytes(),
                &self.issued_at_ms.to_be_bytes(),
                &self.expires_at_ms.to_be_bytes(),
                &self.authorization_expires_at_ms.to_be_bytes(),
                self.policy_revision.as_bytes(),
                self.signer.as_bytes(),
            ],
        )
        .map_err(|_| invalid)?;
        Ok(CheckedScope {
            scope: self,
            candidates,
            candidate_digest,
            subject,
            expires_at_ms: self.expires_at_ms.min(self.authorization_expires_at_ms),
        })
    }

    /// Recomputable subject of the signed binding, excluding signature metadata.
    pub fn subject_digest(&self) -> Result<String, RouteReject> {
        Ok(self.checked()?.subject)
    }

    fn check_at(&self, now_ms: u64) -> Result<CheckedScope<'_>, RouteReject> {
        let checked = self.checked()?;
        if self.issued_at_ms > now_ms
            || now_ms >= checked.expires_at_ms
            || checked.subject != self.scope_digest
            || !valid_identifier(&self.signature_ref)
        {
            return Err(RouteReject::InvalidRouteScope);
        }
        Ok(checked)
    }

    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        self.signature_verified && self.check_at(now_ms).is_ok()
    }

    /// `expected` and the issuer key must come from the current local policy,
    /// independently of the message. Never accept a serialized verification bit.
    #[cfg(feature = "signed")]
    pub fn verify<'a>(
        &'a self,
        binding: &SignedBinding<'_>,
        expected: &SignedBinding<'_>,
        public_key: &[u8; 32],
        signature: &[u8; 64],
        now_ms: u64,
    ) -> Result<VerifiedScope<'a>, RouteReject> {
        let mut checked = self.check_at(now_ms)?;
        if ContractRef::parse_versioned(&self.demand_ref, "tachy-data", "data-demand", "v1")
            .is_err()
            || binding.issuer != "loom"
            || binding.audience != "tachy-aware"
            || binding.subject_digest != checked.subject
            || binding.issuer != self.signer
            || binding.scope.tenant_id != self.tenant_id
            || binding.scope.policy_revision != self.policy_revision
        {
            return Err(RouteReject::InvalidRouteScope);
        }
        binding
            .verify(expected, public_key, signature, now_ms)
            .map_err(|_| RouteReject::InvalidRouteScope)?;
        checked.expires_at_ms = checked.expires_at_ms.min(binding.expires_at_ms);
        Ok(VerifiedScope {
            checked,
            verified_at_ms: now_ms,
            authorization_scope_digest: binding
                .scope
                .digest()
                .map_err(|_| RouteReject::InvalidRouteScope)?,
            revocation_epoch: binding.revocation_epoch,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "wire",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct RouteRequest {
    pub request_id: String,
    pub tenant_id: String,
    pub run_id: String,
    pub run_epoch: u64,
    pub model_revision: String,
    pub layout_fingerprint: String,
    pub environment_epoch: String,
    pub namespace_digest: String,
    pub demand_ref: String,
    pub deadline_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidencyEvidence {
    pub endpoint_id: String,
    pub namespace_digest: String,
    pub demand_ref: String,
    pub expires_at_ms: u64,
    pub source_revision: String,
    pub completion_ref: String,
    pub hit_prefix_length: u32,
    pub first_missing_token: Option<u32>,
    pub actual_path: ActualPath,
    pub completion_status: CompletionStatus,
    pub integrity_verified: bool,
    pub consumer_visible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointFacts {
    pub namespace_digest: String,
    pub demand_ref: String,
    pub path_intent: ActualPath,
    pub endpoint_id: String,
    pub tenant_id: String,
    pub run_epoch: u64,
    pub model_revision: String,
    pub layout_fingerprint: String,
    pub environment_epoch: String,
    pub provider_revision: String,
    pub lease_epoch: u64,
    pub fencing_token_digest: String,
    pub lease_expires_at_ms: u64,
    pub eligible: bool,
    pub provider_capable: bool,
    pub budget_remaining_bytes: u64,
    pub estimated_transfer_bytes: u64,
    pub queue_delay_ms: u64,
    pub transfer_delay_ms: u64,
    pub prefill_delay_ms: u64,
    pub activation_delay_ms: u64,
    pub staleness_penalty_ms: u64,
    pub residency: ResidencyEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "wire", derive(serde::Serialize))]
pub struct RouteDecision {
    pub scope_id: String,
    pub namespace_digest: String,
    pub policy_revision: String,
    pub decision_id: String,
    pub request_id: String,
    pub selected_endpoint: String,
    pub candidate_set_digest: String,
    pub hard_gate_digest: String,
    pub residency_evidence_ref: String,
    pub completion_evidence_ref: String,
    pub lease_epoch: u64,
    pub fencing_token_digest: String,
    pub run_epoch: u64,
    pub actual_path_intent: ActualPath,
    pub score_ms: u64,
    pub score_version: String,
    pub source_revision: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteError {
    pub code: RouteReject,
    pub endpoint_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RouteEngine {
    pub score_version: String,
    pub route_ttl_ms: u64,
}
impl Default for RouteEngine {
    fn default() -> Self {
        Self {
            score_version: "tachy-aware-score.v0.1".into(),
            route_ttl_ms: 1_000,
        }
    }
}

impl From<RouteReject> for RouteError {
    fn from(code: RouteReject) -> Self {
        Self {
            code,
            endpoint_id: None,
        }
    }
}

impl RouteEngine {
    /// Deterministic local replay only. For independently authorized routing
    /// use select_authorized with a current control and data layer projection.
    pub fn select(
        &self,
        request: &RouteRequest,
        scope: &RouteScope,
        endpoints: &[EndpointFacts],
        now_ms: u64,
    ) -> Result<RouteDecision, RouteError> {
        if !scope.signature_verified {
            return Err(RouteReject::InvalidRouteScope.into());
        }
        self.choose(
            request,
            &scope.check_at(now_ms)?,
            endpoints,
            now_ms,
            None,
            |_| true,
        )
    }

    /// Signed-scope replay with already validated endpoint facts. This API
    /// cannot independently check the current lease or completion. Use
    /// select_authorized when candidates and current facts are separate.
    #[cfg(feature = "signed")]
    pub fn select_verified(
        &self,
        request: &RouteRequest,
        verified: &VerifiedScope<'_>,
        endpoints: &[EndpointFacts],
        now_ms: u64,
    ) -> Result<RouteDecision, RouteError> {
        if now_ms != verified.verified_at_ms {
            return Err(RouteReject::InvalidRouteScope.into());
        }
        self.choose(request, &verified.checked, endpoints, now_ms, None, |_| {
            true
        })
    }

    fn choose(
        &self,
        request: &RouteRequest,
        checked: &CheckedScope<'_>,
        endpoints: &[EndpointFacts],
        now_ms: u64,
        authority_expiry_ms: Option<u64>,
        is_current: impl Fn(&EndpointFacts) -> bool,
    ) -> Result<RouteDecision, RouteError> {
        let scope = checked.scope;
        if now_ms >= request.deadline_ms {
            return Err(RouteReject::DeadlineExceeded.into());
        }
        if request.tenant_id != scope.tenant_id || request.run_id != scope.run_id {
            return Err(RouteReject::UnauthorizedTenant.into());
        }
        if request.run_epoch != scope.run_epoch {
            return Err(RouteReject::StaleRunEpoch.into());
        }
        if request.namespace_digest != scope.namespace_digest
            || request.demand_ref != scope.demand_ref
            || ![
                &request.request_id,
                &request.model_revision,
                &request.layout_fingerprint,
                &request.environment_epoch,
                &self.score_version,
            ]
            .iter()
            .all(|v| valid_identifier(v))
        {
            return Err(RouteReject::InvalidRouteScope.into());
        }
        let deadline = now_ms
            .checked_add(self.route_ttl_ms)
            .filter(|expiry| *expiry > now_ms)
            .ok_or(RouteReject::RouteExpired)?
            .min(checked.expires_at_ms)
            .min(authority_expiry_ms.unwrap_or(u64::MAX))
            .min(request.deadline_ms);
        // One bounded pass. A duplicate eligible identity is ambiguous even
        // when one copy looks cheaper or happens to have fresher evidence.
        let mut seen = HashSet::with_capacity(endpoints.len().min(checked.candidates.len()));
        let mut best = None;
        for endpoint in endpoints {
            if authority_expiry_ms.is_some() && !valid_identifier(&endpoint.endpoint_id) {
                return Err(RouteReject::NoEligibleEndpoint.into());
            }
            let in_scope = checked.candidates.contains(endpoint.endpoint_id.as_str());
            if (in_scope || authority_expiry_ms.is_some())
                && !seen.insert(endpoint.endpoint_id.as_str())
            {
                return Err(RouteReject::NoEligibleEndpoint.into());
            }
            if in_scope
                && hard_gate(request, scope, endpoint, now_ms).is_ok()
                && is_current(endpoint)
                && best.is_none_or(|prev| compare_score(endpoint, prev).is_lt())
            {
                best = Some(endpoint);
            }
        }
        let endpoint = best.ok_or(RouteReject::NoEligibleEndpoint)?;
        let expires_at_ms = deadline
            .min(endpoint.lease_expires_at_ms)
            .min(endpoint.residency.expires_at_ms);
        let hard_gate_digest = canonical_digest(
            "aware/gate/v2",
            &[
                checked.subject.as_bytes(),
                request.request_id.as_bytes(),
                request.model_revision.as_bytes(),
                request.layout_fingerprint.as_bytes(),
                request.environment_epoch.as_bytes(),
                endpoint.endpoint_id.as_bytes(),
                endpoint.provider_revision.as_bytes(),
                &endpoint.lease_epoch.to_be_bytes(),
                endpoint.fencing_token_digest.as_bytes(),
                endpoint.residency.source_revision.as_bytes(),
                endpoint.residency.completion_ref.as_bytes(),
                &endpoint.residency.hit_prefix_length.to_be_bytes(),
                &[endpoint.path_intent.tag()],
                &endpoint.estimated_transfer_bytes.to_be_bytes(),
                &endpoint.budget_remaining_bytes.to_be_bytes(),
                &expires_at_ms.to_be_bytes(),
            ],
        )
        .map_err(|_| RouteReject::InvalidRouteScope)?;
        let decision_id = canonical_digest(
            "aware/decision/v2",
            &[
                hard_gate_digest.as_bytes(),
                self.score_version.as_bytes(),
                &now_ms.to_be_bytes(),
            ],
        )
        .map_err(|_| RouteReject::InvalidRouteScope)?;
        Ok(RouteDecision {
            scope_id: scope.scope_id.clone(),
            namespace_digest: endpoint.namespace_digest.clone(),
            policy_revision: scope.policy_revision.clone(),
            decision_id,
            request_id: request.request_id.clone(),
            selected_endpoint: endpoint.endpoint_id.clone(),
            candidate_set_digest: checked.candidate_digest.clone(),
            hard_gate_digest,
            residency_evidence_ref: endpoint.residency.source_revision.clone(),
            completion_evidence_ref: endpoint.residency.completion_ref.clone(),
            lease_epoch: endpoint.lease_epoch,
            fencing_token_digest: endpoint.fencing_token_digest.clone(),
            run_epoch: scope.run_epoch,
            actual_path_intent: endpoint.path_intent,
            score_ms: projected_score(endpoint),
            score_version: self.score_version.clone(),
            source_revision: endpoint.residency.source_revision.clone(),
            issued_at_ms: now_ms,
            expires_at_ms,
        })
    }
}

fn hard_gate(
    request: &RouteRequest,
    scope: &RouteScope,
    endpoint: &EndpointFacts,
    now_ms: u64,
) -> Result<(), RouteReject> {
    if !endpoint.eligible
        || endpoint.namespace_digest != scope.namespace_digest
        || endpoint.demand_ref != scope.demand_ref
        || (endpoint.path_intent != scope.primary_path
            && !scope.allowed_fallbacks.contains(&endpoint.path_intent))
    {
        return Err(RouteReject::NoEligibleEndpoint);
    }
    if endpoint.tenant_id != request.tenant_id {
        return Err(RouteReject::UnauthorizedTenant);
    }
    if endpoint.run_epoch != scope.run_epoch {
        return Err(RouteReject::StaleRunEpoch);
    }
    if endpoint.model_revision != request.model_revision {
        return Err(RouteReject::ModelRevisionMismatch);
    }
    if endpoint.layout_fingerprint != request.layout_fingerprint {
        return Err(RouteReject::LayoutMismatch);
    }
    if endpoint.environment_epoch != request.environment_epoch {
        return Err(RouteReject::EnvironmentEpochMismatch);
    }
    if endpoint.lease_epoch == 0 || now_ms >= endpoint.lease_expires_at_ms {
        return Err(RouteReject::LeaseExpired);
    }
    if !is_sha256(&endpoint.fencing_token_digest) {
        return Err(RouteReject::FencingMismatch);
    }
    if !endpoint.provider_capable || !valid_identifier(&endpoint.provider_revision) {
        return Err(RouteReject::ProviderCapabilityMismatch);
    }
    if endpoint.estimated_transfer_bytes > endpoint.budget_remaining_bytes {
        return Err(RouteReject::BudgetExhausted);
    }
    if endpoint.residency.completion_status != CompletionStatus::Ready
        || !endpoint.residency.integrity_verified
        || !endpoint.residency.consumer_visible
        || !valid_identifier(&endpoint.residency.source_revision)
        || !valid_identifier(&endpoint.residency.completion_ref)
        || endpoint.residency.endpoint_id != endpoint.endpoint_id
        || endpoint.residency.namespace_digest != scope.namespace_digest
        || endpoint.residency.demand_ref != scope.demand_ref
        || now_ms >= endpoint.residency.expires_at_ms
        || endpoint.residency.first_missing_token.is_some()
    {
        return Err(RouteReject::CompletionNotUsable);
    }
    Ok(())
}
fn projected_score(endpoint: &EndpointFacts) -> u64 {
    endpoint
        .queue_delay_ms
        .saturating_add(endpoint.transfer_delay_ms)
        .saturating_add(endpoint.prefill_delay_ms)
        .saturating_add(endpoint.activation_delay_ms)
        .saturating_add(endpoint.staleness_penalty_ms)
}
fn compare_score(a: &EndpointFacts, b: &EndpointFacts) -> Ordering {
    projected_score(a)
        .cmp(&projected_score(b))
        .then_with(|| a.endpoint_id.cmp(&b.endpoint_id))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "signed")]
    mod authority;
    fn scope() -> RouteScope {
        let mut scope = RouteScope {
            primary_path: ActualPath::LocalReuse,
            namespace_digest: "a".repeat(64),
            demand_ref: format!("tachy-data:data-demand:one@v1#sha256={}", "d".repeat(64)),
            authorization_expires_at_ms: 10_000,
            scope_id: "scope-1".into(),
            tenant_id: "tenant-a".into(),
            run_id: "run-1".into(),
            run_epoch: 7,
            quantum_id: "q-1".into(),
            candidate_endpoint_ids: vec!["ep-a".into(), "ep-b".into()],
            allowed_fallbacks: vec![ActualPath::Recompute],
            issued_at_ms: 100,
            expires_at_ms: 10_000,
            policy_revision: "policy-1".into(),
            signer: "loom".into(),
            scope_digest: "sha256:scope".into(),
            signature_ref: "sig:scope-1".into(),
            signature_verified: true,
        };
        scope.scope_digest = scope.subject_digest().unwrap();
        scope
    }
    fn endpoint(id: &str, score: u64) -> EndpointFacts {
        EndpointFacts {
            namespace_digest: "a".repeat(64),
            demand_ref: format!("tachy-data:data-demand:one@v1#sha256={}", "d".repeat(64)),
            path_intent: ActualPath::LocalReuse,
            endpoint_id: id.into(),
            tenant_id: "tenant-a".into(),
            run_epoch: 7,
            model_revision: "model@v1".into(),
            layout_fingerprint: "layout@v1".into(),
            environment_epoch: "env-1".into(),
            provider_revision: "provider@v1".into(),
            lease_epoch: 2,
            fencing_token_digest: "b".repeat(64),
            lease_expires_at_ms: 10_000,
            eligible: true,
            provider_capable: true,
            budget_remaining_bytes: 1_000,
            estimated_transfer_bytes: 100,
            queue_delay_ms: score,
            transfer_delay_ms: 0,
            prefill_delay_ms: 0,
            activation_delay_ms: 0,
            staleness_penalty_ms: 0,
            residency: ResidencyEvidence {
                endpoint_id: id.into(),
                demand_ref: format!("tachy-data:data-demand:one@v1#sha256={}", "d".repeat(64)),
                namespace_digest: "a".repeat(64),
                expires_at_ms: 10_000,
                source_revision: "res:v1".into(),
                completion_ref: "completion:v1".into(),
                hit_prefix_length: 32,
                first_missing_token: None,
                actual_path: ActualPath::LocalReuse,
                completion_status: CompletionStatus::Ready,
                integrity_verified: true,
                consumer_visible: true,
            },
        }
    }
    fn request() -> RouteRequest {
        RouteRequest {
            request_id: "req-1".into(),
            tenant_id: "tenant-a".into(),
            run_id: "run-1".into(),
            run_epoch: 7,
            model_revision: "model@v1".into(),
            layout_fingerprint: "layout@v1".into(),
            environment_epoch: "env-1".into(),
            namespace_digest: "a".repeat(64),
            demand_ref: format!("tachy-data:data-demand:one@v1#sha256={}", "d".repeat(64)),
            deadline_ms: 9_000,
        }
    }
    #[test]
    fn selects_lowest_legal_score_deterministically() {
        let result = RouteEngine::default()
            .select(
                &request(),
                &scope(),
                &[endpoint("ep-a", 20), endpoint("ep-b", 10)],
                200,
            )
            .unwrap();
        assert_eq!(result.selected_endpoint, "ep-b");
        assert_eq!(result.score_ms, 10);
    }
    #[test]
    fn old_epoch_rejected_without_endpoint_leak() {
        let mut ep = endpoint("ep-a", 1);
        ep.run_epoch = 6;
        let err = RouteEngine::default()
            .select(&request(), &scope(), &[ep], 200)
            .unwrap_err();
        assert_eq!(err.code, RouteReject::NoEligibleEndpoint);
        assert_eq!(err.endpoint_id, None);
    }
    #[test]
    fn unusable_completion_rejected() {
        let mut ep = endpoint("ep-a", 1);
        ep.residency.completion_status = CompletionStatus::Partial;
        let err = RouteEngine::default()
            .select(&request(), &scope(), &[ep], 200)
            .unwrap_err();
        assert_eq!(err.code, RouteReject::NoEligibleEndpoint);
    }
    #[test]
    fn unsigned_scope_is_rejected() {
        let mut signed = scope();
        signed.signature_verified = false;
        let err = RouteEngine::default()
            .select(&request(), &signed, &[endpoint("ep-a", 1)], 200)
            .unwrap_err();
        assert_eq!(err.code, RouteReject::InvalidRouteScope);
    }

    #[test]
    fn environment_epoch_mismatch_is_not_scored() {
        let mut req = request();
        req.environment_epoch = "env-2".into();
        let err = RouteEngine::default()
            .select(&req, &scope(), &[endpoint("ep-a", 1)], 200)
            .unwrap_err();
        assert_eq!(err.code, RouteReject::NoEligibleEndpoint);
    }

    #[test]
    fn expired_scope_rejected() {
        let err = RouteEngine::default()
            .select(&request(), &scope(), &[endpoint("ep-a", 1)], 10_001)
            .unwrap_err();
        assert_eq!(err.code, RouteReject::InvalidRouteScope);
    }

    #[test]
    fn scope_and_deadline_expire_at_the_exact_boundary() {
        let mut exact_scope = scope();
        exact_scope.expires_at_ms = 200;
        exact_scope.scope_digest = exact_scope.subject_digest().unwrap();
        assert_eq!(
            RouteEngine::default()
                .select(&request(), &exact_scope, &[endpoint("ep-a", 1)], 200)
                .unwrap_err()
                .code,
            RouteReject::InvalidRouteScope
        );

        let mut exact_deadline = request();
        exact_deadline.deadline_ms = 200;
        assert_eq!(
            RouteEngine::default()
                .select(&exact_deadline, &scope(), &[endpoint("ep-a", 1)], 200)
                .unwrap_err()
                .code,
            RouteReject::DeadlineExceeded
        );
    }

    #[test]
    fn lease_expires_at_the_exact_boundary_before_scoring() {
        let mut ep = endpoint("ep-a", 1);
        ep.lease_expires_at_ms = 200;
        let err = RouteEngine::default()
            .select(&request(), &scope(), &[ep], 200)
            .unwrap_err();
        assert_eq!(err.code, RouteReject::NoEligibleEndpoint);
    }
    #[test]
    fn model_mismatch_not_scored() {
        let mut ep = endpoint("ep-a", 1);
        ep.model_revision = "model@v2".into();
        let err = RouteEngine::default()
            .select(&request(), &scope(), &[ep], 200)
            .unwrap_err();
        assert_eq!(err.code, RouteReject::NoEligibleEndpoint);
    }
    #[test]
    fn tie_break_stable_by_endpoint_id() {
        let result = RouteEngine::default()
            .select(
                &request(),
                &scope(),
                &[endpoint("ep-b", 10), endpoint("ep-a", 10)],
                200,
            )
            .unwrap();
        assert_eq!(result.selected_endpoint, "ep-a");
    }

    #[test]
    fn decision_never_outlives_the_lease_or_deadline() {
        let mut ep = endpoint("ep-a", 1);
        ep.lease_expires_at_ms = 221;
        let mut req = request();
        let engine = RouteEngine::default();
        assert_eq!(
            engine
                .select(&req, &scope(), &[ep.clone()], 200)
                .unwrap()
                .expires_at_ms,
            221
        );
        req.deadline_ms = 220;
        assert_eq!(
            engine
                .select(&req, &scope(), &[ep], 200)
                .unwrap()
                .expires_at_ms,
            220
        );
    }

    #[test]
    fn ready_with_a_gap_is_never_scored() {
        let mut ep = endpoint("ep-a", 1);
        ep.residency.first_missing_token = Some(16);
        assert!(RouteEngine::default()
            .select(&request(), &scope(), &[ep], 200)
            .is_err());
    }
    #[test]
    fn evidence_and_action_are_hard_gates_before_ranking() {
        let invalid = [
            |e: &mut EndpointFacts| e.demand_ref = "other".into(),
            |e: &mut EndpointFacts| e.namespace_digest = "b".repeat(64),
            |e: &mut EndpointFacts| e.residency.demand_ref = "other".into(),
            |e: &mut EndpointFacts| e.residency.namespace_digest = "b".repeat(64),
            |e: &mut EndpointFacts| e.residency.endpoint_id = "ep-b".into(),
            |e: &mut EndpointFacts| e.residency.source_revision.clear(),
            |e: &mut EndpointFacts| e.residency.consumer_visible = false,
            |e: &mut EndpointFacts| e.residency.integrity_verified = false,
            |e: &mut EndpointFacts| e.residency.expires_at_ms = 200,
            |e: &mut EndpointFacts| e.path_intent = ActualPath::Recovery,
            |e: &mut EndpointFacts| e.lease_epoch = 0,
            |e: &mut EndpointFacts| e.fencing_token_digest = "placeholder".into(),
            |e: &mut EndpointFacts| e.budget_remaining_bytes = 99,
            |e: &mut EndpointFacts| e.provider_capable = false,
        ];
        for change in invalid {
            let mut bad = endpoint("ep-a", 0);
            change(&mut bad);
            let engine = RouteEngine::default();
            let err = engine
                .select(&request(), &scope(), std::slice::from_ref(&bad), 200)
                .unwrap_err();
            assert_eq!(err, RouteReject::NoEligibleEndpoint.into());
            let chosen = engine
                .select(&request(), &scope(), &[bad, endpoint("ep-b", 100)], 200)
                .unwrap();
            assert_eq!(chosen.selected_endpoint, "ep-b");
        }
        let mut valid = endpoint("ep-a", 1);
        valid.residency.actual_path = ActualPath::RemoteLoad;
        valid.path_intent = ActualPath::Recompute;
        let decision = RouteEngine::default()
            .select(&request(), &scope(), &[valid], 200)
            .unwrap();
        assert_eq!(decision.actual_path_intent, ActualPath::Recompute);
    }

    #[test]
    fn scope_commitment_covers_ordered_candidates_paths_and_request_binding() {
        let original = scope();
        for mutate in [
            |s: &mut RouteScope| s.candidate_endpoint_ids.swap(0, 1),
            |s: &mut RouteScope| s.candidate_endpoint_ids.push("ep-c".into()),
            |s: &mut RouteScope| s.policy_revision = "v2".into(),
            |s: &mut RouteScope| s.primary_path = ActualPath::RemoteLoad,
            |s: &mut RouteScope| s.allowed_fallbacks.clear(),
            |s: &mut RouteScope| s.authorization_expires_at_ms -= 1,
            |s: &mut RouteScope| s.demand_ref = "other".into(),
            |s: &mut RouteScope| s.namespace_digest = "b".repeat(64),
        ] {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert_ne!(changed.subject_digest().unwrap(), original.scope_digest);
            assert!(!changed.is_valid_at(200));
        }
        let mut changed = original;
        changed.candidate_endpoint_ids = vec!["ep-a".into(), "ep-a".into()];
        assert!(changed.subject_digest().is_err());
        changed.candidate_endpoint_ids.clear();
        assert!(changed.subject_digest().is_err());

        let mut req = request();
        req.namespace_digest = "b".repeat(64);
        assert_eq!(
            RouteEngine::default()
                .select(&req, &scope(), &[endpoint("ep-a", 1)], 200)
                .unwrap_err(),
            RouteReject::InvalidRouteScope.into()
        );
    }

    #[test]
    fn all_deadlines_intersect_and_ambiguous_facts_are_rejected() {
        let engine = RouteEngine::default();
        let mut s = scope();
        s.authorization_expires_at_ms = 212;
        s.scope_digest = s.subject_digest().unwrap();
        let mut e = endpoint("ep-a", 1);
        assert_eq!(
            engine
                .select(&request(), &s, std::slice::from_ref(&e), 200)
                .unwrap()
                .expires_at_ms,
            212
        );
        e.residency.expires_at_ms = 211;
        assert_eq!(
            engine
                .select(&request(), &s, std::slice::from_ref(&e), 200)
                .unwrap()
                .expires_at_ms,
            211
        );
        assert!(engine
            .select(&request(), &s, &[e.clone(), e.clone()], 200)
            .is_err());
        for ttl in [0, u64::MAX] {
            let invalid = RouteEngine {
                route_ttl_ms: ttl,
                ..Default::default()
            };
            assert_eq!(
                invalid
                    .select(&request(), &s, std::slice::from_ref(&e), 200)
                    .unwrap_err()
                    .code,
                RouteReject::RouteExpired
            );
        }
    }

    #[cfg(feature = "signed")]
    #[test]
    fn signed_scope_requires_local_authority_even_with_a_true_legacy_bit() {
        use ed25519_dalek::{Signer, SigningKey};
        use tachy_contract_ref::ScopeRef;
        let signer = SigningKey::from_bytes(&[7; 32]);
        let public = signer.verifying_key().to_bytes();
        let mut signed = scope();
        let binding = SignedBinding {
            issuer: "loom",
            audience: "tachy-aware",
            scope: ScopeRef {
                tenant_id: "tenant-a",
                project_id: "project-a",
                isolation_domain: "private",
                policy_revision: "policy-1",
            },
            subject_digest: &signed.scope_digest.clone(),
            not_before_ms: 155,
            expires_at_ms: 215,
            revocation_epoch: 8,
        };
        let signature = signer.sign(&binding.signing_bytes().unwrap()).to_bytes();
        assert!(signed
            .verify(&binding, &binding, &public, &[0; 64], 200)
            .is_err());
        // One independently supplied policy field changes at a time.
        for policy_scope in [
            ScopeRef {
                project_id: "project-b",
                ..binding.scope
            },
            ScopeRef {
                isolation_domain: "other-domain",
                ..binding.scope
            },
        ] {
            let local_policy = SignedBinding {
                scope: policy_scope,
                ..binding
            };
            assert!(signed
                .verify(&binding, &local_policy, &public, &signature, 200)
                .is_err());
        }
        let revoked = SignedBinding {
            revocation_epoch: 9,
            ..binding
        };
        assert!(signed
            .verify(&binding, &revoked, &public, &signature, 200)
            .is_err());
        let wrong = SignedBinding {
            audience: "other",
            ..binding
        };
        let other = signer.sign(&wrong.signing_bytes().unwrap()).to_bytes();
        assert!(signed.verify(&wrong, &wrong, &public, &other, 200).is_err());
        assert!(signed
            .verify(&binding, &binding, &public, &signature, 215)
            .is_err());
        // A valid signature over a malformed or incompatible reference is
        // insufficient even when the local policy has the same subject.
        for invalid in [
            String::from("demand-1"),
            signed.demand_ref.replace("tachy-data", "wrong-owner"),
            signed.demand_ref.replace("data-demand", "data-lease"),
            signed.demand_ref.replace("@v1", "@v2"),
        ] {
            let mut altered = signed.clone();
            altered.demand_ref = invalid;
            altered.scope_digest = altered.subject_digest().unwrap();
            let malformed = SignedBinding {
                subject_digest: &altered.scope_digest,
                ..binding
            };
            let raw = signer.sign(&malformed.signing_bytes().unwrap()).to_bytes();
            assert!(altered
                .verify(&malformed, &malformed, &public, &raw, 200)
                .is_err());
        }
        signed.signature_verified = false;
        let verified = signed
            .verify(&binding, &binding, &public, &signature, 200)
            .unwrap();
        let engine = RouteEngine::default();
        let endpoints = [endpoint("ep-a", 1)];
        assert_eq!(
            engine
                .select_verified(&request(), &verified, &endpoints, 200)
                .unwrap()
                .expires_at_ms,
            215
        );
        assert!(engine
            .select_verified(&request(), &verified, &endpoints, 201)
            .is_err());
        signed.candidate_endpoint_ids[1] = "ep-c".into();
        signed.scope_digest = signed.subject_digest().unwrap();
        assert!(signed
            .verify(&binding, &binding, &public, &signature, 200)
            .is_err());
    }
}
