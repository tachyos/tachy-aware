#![cfg(feature = "wire")]
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use tachy_aware_core::*;
use tachy_contract_ref::{ScopeRef, SignedBinding};

const SCOPE: &str = include_str!("../../../examples/route-scope.v0.2.json");
const REQUEST: &str = include_str!("../../../examples/route-request.v0.2.json");
const DECISION: &str = include_str!("../../../examples/route-decision.v0.2.json");

#[test]
fn ingress_rejects_legacy_edited_and_self_verified_inputs() {
    for raw in [
        SCOPE.replace("false", "true"),
        SCOPE.replace("scope-demo", "other"),
        SCOPE.replace("@v1", "@v2"),
        SCOPE.replace("Recompute", "LocalReuse"),
        SCOPE.replacen('{', r#"{"run_epoch":0,"#, 1),
        SCOPE.replacen('{', r#"{"capability":true,"#, 1),
        "[]".into(),
        " ".repeat(96 * 1024) + SCOPE,
    ] {
        assert!(RouteScope::parse_v02(raw.as_bytes()).is_err());
    }
    for raw in [
        REQUEST.replace("@v1", "@v2"),
        REQUEST.replace("run-demo", ""),
        REQUEST.replacen('{', r#"{"request_id":"bad","#, 1),
    ] {
        assert!(RouteRequest::parse_v02(raw.as_bytes()).is_err());
    }
    for text in [SCOPE, REQUEST] {
        let obj: Value = serde_json::from_str(text).unwrap();
        for key in obj.as_object().unwrap().keys() {
            let mut missing = obj.clone();
            missing.as_object_mut().unwrap().remove(key);
            let bytes = serde_json::to_vec(&missing).unwrap();
            if text == SCOPE {
                assert!(RouteScope::parse_v02(&bytes).is_err(), "{key}");
            } else {
                assert!(RouteRequest::parse_v02(&bytes).is_err(), "{key}");
            }
        }
    }
}

#[test]
fn detached_signature_and_independent_wire_decision() {
    let s = RouteScope::parse_v02(SCOPE.as_bytes()).unwrap();
    let r = RouteRequest::parse_v02(REQUEST.as_bytes()).unwrap();
    let e = EndpointFacts {
        namespace_digest: "a".repeat(64),
        demand_ref: r.demand_ref.clone(),
        path_intent: ActualPath::LocalReuse,
        endpoint_id: "local-reference".into(),
        tenant_id: "tenant-a".into(),
        run_epoch: 0,
        model_revision: "weights-r7".into(),
        layout_fingerprint: "paged-kv-v1".into(),
        environment_epoch: "env-1".into(),
        provider_revision: "mock-v1".into(),
        lease_epoch: 1,
        fencing_token_digest: "b".repeat(64),
        lease_expires_at_ms: 81,
        eligible: true,
        provider_capable: true,
        budget_remaining_bytes: 1024,
        estimated_transfer_bytes: 0,
        queue_delay_ms: 1,
        transfer_delay_ms: 0,
        prefill_delay_ms: 3,
        activation_delay_ms: 2,
        staleness_penalty_ms: 0,
        residency: ResidencyEvidence {
            endpoint_id: "local-reference".into(),
            namespace_digest: "a".repeat(64),
            demand_ref: r.demand_ref.clone(),
            expires_at_ms: 83,
            source_revision: "residency-1".into(),
            completion_ref: "ready-1".into(),
            hit_prefix_length: 16,
            first_missing_token: None,
            actual_path: ActualPath::LocalReuse,
            completion_status: CompletionStatus::Ready,
            integrity_verified: true,
            consumer_visible: true,
        },
    };
    let engine = RouteEngine::default();
    let endpoints = [e];
    assert!(engine.select(&r, &s, &endpoints, 20).is_err());
    let current = SignedBinding {
        issuer: "loom",
        audience: "tachy-aware",
        scope: ScopeRef {
            tenant_id: "tenant-a",
            project_id: "campus",
            isolation_domain: "campus-retrieval",
            policy_revision: "policy-17",
        },
        subject_digest: "e94bf502faeb531a910dfc4919297f5c154fd41f73b7f82e46d260ee85687398",
        not_before_ms: 10,
        expires_at_ms: 82,
        revocation_epoch: 7,
    };
    let binding = SignedBinding {
        subject_digest: &s.scope_digest,
        ..current
    };
    let key = SigningKey::from_bytes(&[51; 32]);
    let signature = key.sign(&binding.signing_bytes().unwrap()).to_bytes();
    let public = key.verifying_key().to_bytes();
    let verified = s
        .verify(&binding, &current, &public, &signature, 20)
        .unwrap();
    let decision = engine
        .select_verified(&r, &verified, &endpoints, 20)
        .unwrap();
    let authority = RouteAuthority {
        scope: current.scope,
        subject_digest: current.subject_digest,
        revocation_epoch: current.revocation_epoch,
        request: &r,
        not_before_ms: current.not_before_ms,
        expires_at_ms: current.expires_at_ms,
        endpoints: &endpoints,
    };
    // CT-T05. A nonzero lease can still be different from the current one.
    let mut stale = endpoints.clone();
    stale[0].lease_epoch += 1;
    assert!(engine
        .select_authorized(&r, &verified, &stale, &authority, 20)
        .is_err());
    assert_eq!(
        engine
            .select_authorized(&r, &verified, &endpoints, &authority, 20)
            .unwrap(),
        decision
    );
    assert_eq!(
        serde_json::to_value(decision).unwrap(),
        serde_json::from_str::<Value>(DECISION).unwrap()
    );
    assert!(engine
        .select_verified(&r, &verified, &endpoints, 21)
        .is_err());
    let later = s
        .verify(&binding, &current, &public, &signature, 81)
        .unwrap();
    assert!(engine.select_verified(&r, &later, &endpoints, 81).is_err());
}
