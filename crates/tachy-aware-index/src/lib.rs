//! Bounded local projection. Data Layer remains the authority.
use std::collections::BTreeMap;
use tachy_aware_core::EndpointFacts;

#[derive(Debug, Default)]
pub struct ResidencyIndex {
    endpoints: BTreeMap<String, EndpointFacts>,
    source_revision: String,
    observed_at_ms: u64,
    max_staleness_ms: u64,
}
impl ResidencyIndex {
    pub fn new(
        source_revision: impl Into<String>,
        observed_at_ms: u64,
        max_staleness_ms: u64,
    ) -> Self {
        Self {
            endpoints: BTreeMap::new(),
            source_revision: source_revision.into(),
            observed_at_ms,
            max_staleness_ms,
        }
    }
    pub fn upsert(&mut self, endpoint: EndpointFacts) {
        self.endpoints
            .insert(endpoint.endpoint_id.clone(), endpoint);
    }
    pub fn remove(&mut self, endpoint_id: &str) {
        self.endpoints.remove(endpoint_id);
    }
    pub fn get(&self, endpoint_id: &str) -> Option<&EndpointFacts> {
        self.endpoints.get(endpoint_id)
    }
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }
    pub fn source_revision(&self) -> &str {
        &self.source_revision
    }
    pub fn is_stale_at(&self, now_ms: u64) -> bool {
        now_ms < self.observed_at_ms
            || self
                .observed_at_ms
                .checked_add(self.max_staleness_ms)
                .is_none_or(|expires| now_ms >= expires)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use tachy_aware_core::*;
    fn endpoint() -> EndpointFacts {
        EndpointFacts {
            namespace_digest: "a".repeat(64),
            demand_ref: "demand:1".into(),
            path_intent: ActualPath::LocalReuse,
            endpoint_id: "ep".into(),
            tenant_id: "t".into(),
            run_epoch: 1,
            model_revision: "m".into(),
            layout_fingerprint: "l".into(),
            environment_epoch: "e".into(),
            provider_revision: "p".into(),
            lease_epoch: 1,
            fencing_token_digest: "f".into(),
            lease_expires_at_ms: 100,
            eligible: true,
            provider_capable: true,
            budget_remaining_bytes: 1,
            estimated_transfer_bytes: 1,
            queue_delay_ms: 0,
            transfer_delay_ms: 0,
            prefill_delay_ms: 0,
            activation_delay_ms: 0,
            staleness_penalty_ms: 0,
            residency: ResidencyEvidence {
                endpoint_id: "ep".into(),
                namespace_digest: "a".repeat(64),
                demand_ref: "demand:1".into(),
                expires_at_ms: 100,
                source_revision: "r".into(),
                completion_ref: "c".into(),
                hit_prefix_length: 0,
                first_missing_token: None,
                actual_path: ActualPath::LocalReuse,
                completion_status: CompletionStatus::Ready,
                integrity_verified: true,
                consumer_visible: true,
            },
        }
    }
    #[test]
    fn projection_expiry_visible() {
        let mut index = ResidencyIndex::new("rev-1", 100, 50);
        index.upsert(endpoint());
        assert_eq!(index.len(), 1);
        assert!(index.is_stale_at(99));
        assert!(!index.is_stale_at(149));
        assert!(index.is_stale_at(150));
        assert!(index.is_stale_at(151));
        index.remove("ep");
        assert_eq!(index.len(), 0);
    }
}
