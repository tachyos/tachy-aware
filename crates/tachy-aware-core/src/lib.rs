//! TachyAware semantic routing core.
//!
//! This crate intentionally has no network, framework, GPU, or control-plane
//! dependency. It consumes versioned facts and makes a deterministic decision
//! only after semantic hard gates pass. Cryptographic verification, lease
//! issuance, and Completion authority remain in Tachy Data Layer and Warp.

use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionStatus {
    Ready,
    Partial,
    RecomputeRequired,
    Invalid,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteScope {
    pub scope_id: String,
    pub tenant_id: String,
    pub run_id: String,
    pub run_epoch: u64,
    pub quantum_id: String,
    pub candidate_endpoint_ids: Vec<String>,
    pub allowed_fallbacks: Vec<ActualPath>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub policy_revision: String,
    pub signer: String,
    pub scope_digest: String,
    pub signature_ref: String,
    pub signature_verified: bool,
}
impl RouteScope {
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        !self.scope_id.is_empty()
            && !self.tenant_id.is_empty()
            && !self.run_id.is_empty()
            && !self.quantum_id.is_empty()
            && !self.policy_revision.is_empty()
            && !self.signer.is_empty()
            && !self.scope_digest.is_empty()
            && !self.signature_ref.is_empty()
            && self.signature_verified
            && self.expires_at_ms >= self.issued_at_ms
            && now_ms >= self.issued_at_ms
            && now_ms < self.expires_at_ms
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

impl RouteEngine {
    /// Select the lowest-cost endpoint after semantic hard gates pass.
    /// Warp must revalidate the returned decision at activation.
    pub fn select(
        &self,
        request: &RouteRequest,
        scope: &RouteScope,
        endpoints: &[EndpointFacts],
        now_ms: u64,
    ) -> Result<RouteDecision, RouteError> {
        if !scope.is_valid_at(now_ms) {
            return Err(RouteError {
                code: RouteReject::InvalidRouteScope,
                endpoint_id: None,
            });
        }
        if now_ms >= request.deadline_ms {
            return Err(RouteError {
                code: RouteReject::DeadlineExceeded,
                endpoint_id: None,
            });
        }
        if request.tenant_id != scope.tenant_id || request.run_id != scope.run_id {
            return Err(RouteError {
                code: RouteReject::UnauthorizedTenant,
                endpoint_id: None,
            });
        }
        if request.run_epoch != scope.run_epoch {
            return Err(RouteError {
                code: RouteReject::StaleRunEpoch,
                endpoint_id: None,
            });
        }
        if request.namespace_digest.is_empty() || request.demand_ref.is_empty() {
            return Err(RouteError {
                code: RouteReject::InvalidRouteScope,
                endpoint_id: None,
            });
        }
        let mut legal = Vec::new();
        for endpoint in endpoints {
            if !scope
                .candidate_endpoint_ids
                .iter()
                .any(|id| id == &endpoint.endpoint_id)
            {
                continue;
            }
            if hard_gate(request, scope, endpoint, now_ms).is_ok() {
                legal.push(endpoint);
            }
        }
        let endpoint = legal
            .into_iter()
            .min_by(|a, b| compare_score(a, b))
            .ok_or(RouteError {
                code: RouteReject::NoEligibleEndpoint,
                endpoint_id: None,
            })?;
        let score_ms = projected_score(endpoint);
        let decision_id = format!(
            "{}:{}:{}",
            request.request_id, scope.quantum_id, endpoint.endpoint_id
        );
        let candidate_set_digest = stable_digest(
            &scope
                .candidate_endpoint_ids
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("|"),
        );
        let hard_gate_digest = stable_digest(&format!(
            "{}|{}|{}|{}|{}",
            request.tenant_id,
            request.model_revision,
            request.layout_fingerprint,
            scope.run_epoch,
            endpoint.environment_epoch
        ));
        Ok(RouteDecision {
            scope_id: scope.scope_id.clone(),
            namespace_digest: request.namespace_digest.clone(),
            policy_revision: scope.policy_revision.clone(),
            decision_id,
            request_id: request.request_id.clone(),
            selected_endpoint: endpoint.endpoint_id.clone(),
            candidate_set_digest,
            hard_gate_digest,
            residency_evidence_ref: endpoint.residency.source_revision.clone(),
            completion_evidence_ref: endpoint.residency.completion_ref.clone(),
            lease_epoch: endpoint.lease_epoch,
            fencing_token_digest: endpoint.fencing_token_digest.clone(),
            run_epoch: scope.run_epoch,
            actual_path_intent: endpoint.residency.actual_path,
            score_ms,
            score_version: self.score_version.clone(),
            source_revision: endpoint.residency.source_revision.clone(),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms
                .saturating_add(self.route_ttl_ms)
                .min(scope.expires_at_ms),
        })
    }
}

fn hard_gate(
    request: &RouteRequest,
    scope: &RouteScope,
    endpoint: &EndpointFacts,
    now_ms: u64,
) -> Result<(), RouteReject> {
    if !endpoint.eligible {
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
    if now_ms >= endpoint.lease_expires_at_ms {
        return Err(RouteReject::LeaseExpired);
    }
    if endpoint.fencing_token_digest.is_empty() {
        return Err(RouteReject::FencingMismatch);
    }
    if !endpoint.provider_capable || endpoint.provider_revision.is_empty() {
        return Err(RouteReject::ProviderCapabilityMismatch);
    }
    if endpoint.estimated_transfer_bytes > endpoint.budget_remaining_bytes {
        return Err(RouteReject::BudgetExhausted);
    }
    if endpoint.residency.completion_status != CompletionStatus::Ready
        || !endpoint.residency.integrity_verified
        || !endpoint.residency.consumer_visible
        || endpoint.residency.completion_ref.is_empty()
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
/// Stable summary only. Production signing and crypto hashing must come from shared Tachy security libraries.
fn stable_digest(input: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("fnv1a:{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> RouteScope {
        RouteScope {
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
        }
    }
    fn endpoint(id: &str, score: u64) -> EndpointFacts {
        EndpointFacts {
            endpoint_id: id.into(),
            tenant_id: "tenant-a".into(),
            run_epoch: 7,
            model_revision: "model@v1".into(),
            layout_fingerprint: "layout@v1".into(),
            environment_epoch: "env-1".into(),
            provider_revision: "provider@v1".into(),
            lease_epoch: 2,
            fencing_token_digest: "fence:ok".into(),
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
            namespace_digest: "ns:1".into(),
            demand_ref: "demand:1".into(),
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
}
