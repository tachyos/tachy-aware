use super::*;
use ed25519_dalek::{Signer, SigningKey};
use tachy_contract_ref::ScopeRef;

const NOW: u64 = 200;

fn with_authority(test: impl FnOnce(&VerifiedScope<'_>, RouteAuthority<'_>)) {
    let signed = scope();
    let approved = scope();
    let binding = SignedBinding {
        issuer: "loom",
        audience: "tachy-aware",
        scope: ScopeRef {
            tenant_id: "tenant-a",
            project_id: "project-a",
            isolation_domain: "private",
            policy_revision: "policy-1",
        },
        subject_digest: &signed.scope_digest,
        not_before_ms: 150,
        expires_at_ms: 260,
        revocation_epoch: 9,
    };
    let expected = SignedBinding {
        subject_digest: &approved.scope_digest,
        ..binding
    };
    let signer = SigningKey::from_bytes(&[7; 32]);
    let signature = signer.sign(&binding.signing_bytes().unwrap()).to_bytes();
    let verified = signed
        .verify(
            &binding,
            &expected,
            &signer.verifying_key().to_bytes(),
            &signature,
            NOW,
        )
        .unwrap();
    let current = RouteAuthority {
        scope: expected.scope,
        subject_digest: expected.subject_digest,
        revocation_epoch: expected.revocation_epoch,
        request: &request(),
        not_before_ms: NOW,
        expires_at_ms: 230,
        endpoints: &[endpoint("ep-a", 30), endpoint("ep-b", 40)],
    };
    test(&verified, current);
}

#[test]
fn stale_cheap_observations_are_eliminated_before_scoring() {
    with_authority(|verified, current| {
        let engine = RouteEngine::default();
        let select = |candidates: &[EndpointFacts]| {
            engine.select_authorized(&request(), verified, candidates, &current, NOW)
        };
        let valid = [endpoint("ep-a", 1), endpoint("ep-b", 2)];
        let chosen = select(&valid).unwrap();
        assert_eq!(chosen.selected_endpoint, "ep-a");
        assert_eq!(chosen.score_ms, 1);
        assert_eq!(chosen.expires_at_ms, 230);

        // Every mutation used to pass the signed-scope-only replay gate.
        let mutations: &[fn(&mut EndpointFacts)] = &[
            |e| e.lease_epoch += 1,
            |e| e.fencing_token_digest = "e".repeat(64),
            |e| e.lease_expires_at_ms += 1,
            |e| e.residency.expires_at_ms += 1,
            |e| e.residency.completion_ref.push('x'),
            |e| e.residency.source_revision.push('x'),
            |e| e.residency.hit_prefix_length += 1,
            |e| e.residency.actual_path = ActualPath::RemoteLoad,
            |e| e.path_intent = ActualPath::Recompute,
            |e| e.provider_revision.push('x'),
            |e| e.estimated_transfer_bytes -= 1,
            |e| e.budget_remaining_bytes += 1,
        ];
        for change in mutations {
            let mut bad = valid.clone();
            change(&mut bad[0]);
            assert_eq!(
                engine
                    .select_verified(&request(), verified, &bad, NOW)
                    .unwrap()
                    .selected_endpoint,
                "ep-a"
            );
            assert_eq!(select(&bad).unwrap().selected_endpoint, "ep-b");
            assert_eq!(
                select(&bad[..1]),
                Err(RouteReject::NoEligibleEndpoint.into())
            );
        }
    });
}

#[test]
fn withdrawn_or_changed_data_facts_are_never_candidates() {
    with_authority(|verified, current| {
        let engine = RouteEngine::default();
        let valid = [endpoint("ep-a", 1)];
        let select = |ledger: &[EndpointFacts]| {
            engine.select_authorized(
                &request(),
                verified,
                &valid,
                &RouteAuthority {
                    endpoints: ledger,
                    ..current
                },
                NOW,
            )
        };
        assert!(select(&[]).is_err());
        let mutations: &[fn(&mut EndpointFacts)] = &[
            |e| e.eligible = false,
            |e| e.tenant_id.push('x'),
            |e| e.namespace_digest = "c".repeat(64),
            |e| e.demand_ref.push('x'),
            |e| e.run_epoch += 1,
            |e| e.model_revision.push('x'),
            |e| e.environment_epoch.push('x'),
            |e| e.layout_fingerprint.push('x'),
            |e| e.provider_capable = false,
            |e| e.lease_epoch += 1,
            |e| e.fencing_token_digest = "c".repeat(64),
            |e| e.lease_expires_at_ms = NOW,
            |e| e.residency.endpoint_id = "ep-b".into(),
            |e| e.residency.completion_status = CompletionStatus::Partial,
            |e| e.residency.consumer_visible = false,
            |e| e.residency.integrity_verified = false,
            |e| e.residency.first_missing_token = Some(16),
            |e| e.residency.expires_at_ms = NOW,
        ];
        for change in mutations {
            let mut ledger = [endpoint("ep-a", 30)];
            change(&mut ledger[0]);
            assert_eq!(select(&ledger), Err(RouteReject::NoEligibleEndpoint.into()));
        }
    });
}

#[test]
fn snapshot_and_signature_must_both_be_current_for_this_request() {
    with_authority(|verified, current| {
        let engine = RouteEngine::default();
        let valid = [endpoint("ep-a", 1)];
        let select = |authority: RouteAuthority<'_>, now| {
            engine.select_authorized(&request(), verified, &valid, &authority, now)
        };
        assert_eq!(
            select(
                RouteAuthority {
                    expires_at_ms: 270,
                    ..current
                },
                NOW
            )
            .unwrap()
            .expires_at_ms,
            260
        );
        assert!(select(current, NOW + 1).is_err());
        let changed = RouteRequest {
            run_epoch: 8,
            ..request()
        };
        for authority in [
            RouteAuthority {
                scope: ScopeRef {
                    project_id: "other",
                    ..current.scope
                },
                ..current
            },
            RouteAuthority {
                scope: ScopeRef {
                    isolation_domain: "other",
                    ..current.scope
                },
                ..current
            },
            RouteAuthority {
                request: &changed,
                ..current
            },
            RouteAuthority {
                revocation_epoch: 10,
                ..current
            },
            RouteAuthority {
                not_before_ms: NOW + 1,
                ..current
            },
            RouteAuthority {
                expires_at_ms: NOW,
                ..current
            },
            RouteAuthority {
                subject_digest: &"c".repeat(64),
                ..current
            },
        ] {
            assert_eq!(
                select(authority, NOW),
                Err(RouteReject::InvalidRouteScope.into())
            );
        }
        // Changing both the model request and observation cannot rebind
        // an existing namespace to a different approved plan.
        let mut changed_endpoint = valid.clone();
        changed_endpoint[0].model_revision = "other".into();
        let changed_request = RouteRequest {
            model_revision: "other".into(),
            ..request()
        };
        assert!(engine
            .select_authorized(&changed_request, verified, &changed_endpoint, &current, NOW)
            .is_err());
    });
}

#[test]
fn duplicate_facts_and_oversized_lists_are_rejected_in_both_directions() {
    with_authority(|verified, current| {
        let engine = RouteEngine::default();
        let valid = [endpoint("ep-a", 1)];
        let duplicates = [endpoint("ep-a", 1), endpoint("ep-a", 2)];
        let mut oversized: Vec<_> = (0..=MAX_ROUTE_CANDIDATES)
            .map(|n| endpoint(&format!("outside-{n}"), 1))
            .collect();
        oversized[0] = valid[0].clone();
        for ambiguous in [&duplicates[..], &oversized] {
            assert!(engine
                .select_authorized(&request(), verified, ambiguous, &current, NOW)
                .is_err());
            let bad = RouteAuthority {
                endpoints: ambiguous,
                ..current
            };
            assert!(engine
                .select_authorized(&request(), verified, &valid, &bad, NOW)
                .is_err());
        }
        let full = &oversized[..MAX_ROUTE_CANDIDATES];
        let capped = RouteAuthority {
            endpoints: full,
            ..current
        };
        assert!(engine
            .select_authorized(&request(), verified, full, &capped, NOW)
            .is_ok());
    });
}

mod exact;
