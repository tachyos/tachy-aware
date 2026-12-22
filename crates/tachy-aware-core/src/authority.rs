//! Ephemeral join of a signed scope, candidate observations, and the
//! independently authenticated control and data layer snapshot.
use super::{
    ActualPath, EndpointFacts, RouteDecision, RouteEngine, RouteError, RouteReject, RouteRequest,
    VerifiedScope, MAX_ROUTE_CANDIDATES,
};
use std::collections::HashMap;
use tachy_contract_ref::{is_sha256, valid_identifier, ScopeRef};

/// Current approved request and endpoint facts for one signed decision.
///
/// The caller obtains these facts from Loom, the Data Layer and Warp. Never
/// derive the snapshot from incoming candidates. Supply a single consistent
/// revision with a validity interval bounded by revocation and subscription
/// freshness. Exclude withdrawn entries and fail closed on subscription gaps.
/// The route subject is the currently approved RouteScope::subject_digest().
/// The snapshot is borrowed for this call only and cannot issue new rights.
#[derive(Clone, Copy)]
pub struct RouteAuthority<'a> {
    pub scope: ScopeRef<'a>,
    pub subject_digest: &'a str,
    pub revocation_epoch: u64,
    pub request: &'a RouteRequest,
    pub not_before_ms: u64,
    pub expires_at_ms: u64,
    pub endpoints: &'a [EndpointFacts],
}

impl RouteEngine {
    /// CT-T05. Intersect the signed and current windows, then exclude each
    /// candidate missing current authorization *before* comparing scores.
    /// Both lists are bounded by the v0.2 scope limit. Duplicate identifiers
    /// are ambiguous even if the cheaper record would win unambiguously.
    pub fn select_authorized(
        &self,
        request: &RouteRequest,
        verified: &VerifiedScope<'_>,
        endpoints: &[EndpointFacts],
        current: &RouteAuthority<'_>,
        now_ms: u64,
    ) -> Result<RouteDecision, RouteError> {
        let ledger = current.check(request, verified, now_ms)?;
        self.choose_current(request, verified, endpoints, &ledger, now_ms, None)
    }

    /// A ready prefix must cover this exact request, in tokens. Both the
    /// provider revision and path intent come from the approved stage plan.
    /// The historical path in Completion is a separate fact.
    pub fn prepare_exact<'a>(
        &self,
        request: &'a RouteRequest,
        verified: &'a VerifiedScope<'a>,
        endpoints: &[EndpointFacts],
        current: &RouteAuthority<'a>,
        required: ExactRoute<'_>,
        now_ms: u64,
    ) -> Result<PreparedRoute<'a>, RouteError> {
        if required.tokens == 0
            || required.lease_epoch == 0
            || !valid_identifier(required.completion_ref)
            || !is_sha256(required.fencing_token_digest)
            || !valid_identifier(required.provider_revision)
        {
            return Err(RouteReject::InvalidRouteScope.into());
        }
        let ledger = current.check(request, verified, now_ms)?;
        let decision = self.choose_current(
            request,
            verified,
            endpoints,
            &ledger,
            now_ms,
            Some(required),
        )?;
        let endpoint = ledger
            .by_id
            .get(decision.selected_endpoint.as_str())
            .copied()
            .ok_or(RouteReject::NoEligibleEndpoint)?;
        Ok(PreparedRoute {
            decision,
            request,
            verified,
            endpoint,
        })
    }

    fn choose_current(
        &self,
        request: &RouteRequest,
        verified: &VerifiedScope<'_>,
        endpoints: &[EndpointFacts],
        ledger: &CurrentEndpoints<'_>,
        now_ms: u64,
        required: Option<ExactRoute<'_>>,
    ) -> Result<RouteDecision, RouteError> {
        if now_ms != verified.verified_at_ms || endpoints.len() > MAX_ROUTE_CANDIDATES {
            return Err(RouteReject::InvalidRouteScope.into());
        }
        self.choose(
            request,
            &verified.checked,
            endpoints,
            now_ms,
            Some(ledger.expires_at_ms),
            |e| {
                required.is_none_or(|r| {
                    e.residency.hit_prefix_length == r.tokens
                        && e.residency.completion_ref == r.completion_ref
                        && e.lease_epoch == r.lease_epoch
                        && e.fencing_token_digest == r.fencing_token_digest
                        && e.provider_revision == r.provider_revision
                        && e.path_intent == r.path_intent
                }) && ledger.matches(e)
            },
        )
    }
}

struct CurrentEndpoints<'a> {
    by_id: HashMap<&'a str, &'a EndpointFacts>,
    expires_at_ms: u64,
}

impl CurrentEndpoints<'_> {
    fn matches(&self, endpoint: &EndpointFacts) -> bool {
        self.by_id
            .get(endpoint.endpoint_id.as_str())
            .is_some_and(|fact| endpoint.matches_authority(fact))
    }
}

impl<'a> RouteAuthority<'a> {
    fn check(
        &self,
        request: &RouteRequest,
        verified: &VerifiedScope<'_>,
        now_ms: u64,
    ) -> Result<CurrentEndpoints<'a>, RouteError> {
        if now_ms < self.not_before_ms
            || now_ms >= self.expires_at_ms
            || verified.revocation_epoch != self.revocation_epoch
            || verified.checked.subject != self.subject_digest
            || self.scope.digest().as_deref() != Ok(&verified.authorization_scope_digest)
            || self.request != request
            || self.endpoints.len() > MAX_ROUTE_CANDIDATES
        {
            return Err(RouteReject::InvalidRouteScope.into());
        }
        let mut by_id = HashMap::with_capacity(self.endpoints.len());
        for fact in self.endpoints {
            if !valid_identifier(&fact.endpoint_id)
                || by_id.insert(fact.endpoint_id.as_str(), fact).is_some()
            {
                return Err(RouteReject::NoEligibleEndpoint.into());
            }
        }
        Ok(CurrentEndpoints {
            by_id,
            expires_at_ms: self.expires_at_ms,
        })
    }
}

/// Approved constraints for a complete, already materialized prefix.
/// Do not infer the required length from a candidate's hit count.
#[derive(Clone, Copy)]
pub struct ExactRoute<'a> {
    pub tokens: u32,
    pub completion_ref: &'a str,
    pub lease_epoch: u64,
    pub fencing_token_digest: &'a str,
    pub provider_revision: &'a str,
    pub path_intent: ActualPath,
}

/// One in-process choice awaiting a fresh authority snapshot. It does not
/// reserve resources, issue a lease, or authorize a provider invocation.
pub struct PreparedRoute<'a> {
    decision: RouteDecision,
    request: &'a RouteRequest,
    verified: &'a VerifiedScope<'a>,
    endpoint: &'a EndpointFacts,
}

impl<'a> PreparedRoute<'a> {
    pub fn decision(&self) -> &RouteDecision {
        &self.decision
    }

    /// Consume the choice even on rejection. A changed score is harmless,
    /// a lost or changed hard fact requires a new choice. Never re-rank or
    /// extend a previously issued deadline while confirming a reservation.
    pub fn confirm(
        self,
        current: &RouteAuthority<'_>,
        now_ms: u64,
    ) -> Result<ConfirmedRoute<'a>, RouteError> {
        if now_ms < self.decision.issued_at_ms || now_ms >= self.decision.expires_at_ms {
            return Err(RouteReject::RouteExpired.into());
        }
        let ledger = current.check(self.request, self.verified, now_ms)?;
        if !ledger.matches(self.endpoint) {
            return Err(RouteReject::NoEligibleEndpoint.into());
        }
        Ok(ConfirmedRoute {
            expires_at_ms: self.decision.expires_at_ms.min(ledger.expires_at_ms),
            prepared: self,
            confirmed_at_ms: now_ms,
        })
    }
}

/// Local handoff to the stage dispatcher. No deserialization or reconstruction
/// from a RouteDecision. The dispatcher still checks the live quantum and Warp
/// independently checks the actual node, profile, lease and execution scope.
pub struct ConfirmedRoute<'a> {
    prepared: PreparedRoute<'a>,
    confirmed_at_ms: u64,
    expires_at_ms: u64,
}

impl ConfirmedRoute<'_> {
    pub fn decision(&self) -> &RouteDecision {
        &self.prepared.decision
    }
    pub fn request(&self) -> &RouteRequest {
        self.prepared.request
    }
    pub fn endpoint(&self) -> &EndpointFacts {
        self.prepared.endpoint
    }
    pub fn scope_digest(&self) -> &str {
        &self.prepared.verified.checked.subject
    }
    pub fn authorization_scope_digest(&self) -> &str {
        &self.prepared.verified.authorization_scope_digest
    }
    pub fn revocation_epoch(&self) -> u64 {
        self.prepared.verified.revocation_epoch
    }
    pub fn confirmed_at_ms(&self) -> u64 {
        self.confirmed_at_ms
    }
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
}

impl EndpointFacts {
    // Only delay observations may differ. Name every field so a new hard
    // constraint cannot be omitted silently. Residency includes the endpoint,
    // demand, revision, Completion, prefix, visibility, integrity and expiry.
    fn matches_authority(&self, fact: &Self) -> bool {
        let Self {
            namespace_digest,
            demand_ref,
            path_intent,
            endpoint_id,
            tenant_id,
            run_epoch,
            model_revision,
            layout_fingerprint,
            environment_epoch,
            provider_revision,
            lease_epoch,
            fencing_token_digest,
            lease_expires_at_ms,
            eligible,
            provider_capable,
            budget_remaining_bytes,
            estimated_transfer_bytes,
            residency,
            queue_delay_ms: _,
            transfer_delay_ms: _,
            prefill_delay_ms: _,
            activation_delay_ms: _,
            staleness_penalty_ms: _,
        } = self;
        *namespace_digest == fact.namespace_digest
            && *demand_ref == fact.demand_ref
            && *path_intent == fact.path_intent
            && *endpoint_id == fact.endpoint_id
            && *tenant_id == fact.tenant_id
            && *run_epoch == fact.run_epoch
            && *model_revision == fact.model_revision
            && *layout_fingerprint == fact.layout_fingerprint
            && *environment_epoch == fact.environment_epoch
            && *provider_revision == fact.provider_revision
            && *lease_epoch == fact.lease_epoch
            && *fencing_token_digest == fact.fencing_token_digest
            && *lease_expires_at_ms == fact.lease_expires_at_ms
            && *eligible == fact.eligible
            && *provider_capable == fact.provider_capable
            && *budget_remaining_bytes == fact.budget_remaining_bytes
            && *estimated_transfer_bytes == fact.estimated_transfer_bytes
            && *residency == fact.residency
    }
}
