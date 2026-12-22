//! Exact admission and the second authority observation at dispatch.
use super::*;

#[test]
fn exact_request_excludes_matching_but_wrong_size_facts_before_scoring() {
    with_authority(|verified, current| {
        for wrong in [0, 31, 33, u32::MAX] {
            let mut candidates = [endpoint("ep-a", 1), endpoint("ep-b", 5)];
            candidates[0].residency.hit_prefix_length = wrong;
            let snapshot = candidates.clone();
            let current = RouteAuthority {
                endpoints: &snapshot,
                ..current
            };
            let engine = RouteEngine::default();
            // The generic replay has no expected-length parameter. This is
            // a legal choice there, not evidence for a 32-token handoff.
            let choice = engine
                .select_authorized(current.request, verified, &candidates, &current, NOW)
                .unwrap();
            assert_eq!(choice.selected_endpoint, "ep-a");
            let exact = engine
                .prepare_exact(current.request, verified, &candidates, &current, EXACT, NOW)
                .unwrap();
            assert_eq!(
                exact.decision().selected_endpoint,
                "ep-b",
                "exact demand is 32, got {wrong}"
            );
            assert!(engine
                .prepare_exact(
                    current.request,
                    verified,
                    &candidates[..1],
                    &current,
                    EXACT,
                    NOW
                )
                .is_err());
        }
    });
}

const EXACT: ExactRoute<'static> = ExactRoute {
    tokens: 32,
    completion_ref: "completion:v1",
    lease_epoch: 2,
    fencing_token_digest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    provider_revision: "provider@v1",
    path_intent: ActualPath::LocalReuse,
};

#[test]
fn exact_path_and_provider_are_required_even_for_an_authorized_alternative() {
    with_authority(|verified, current| {
        let engine = RouteEngine::default();
        let mut data = current.endpoints.to_vec();
        data[0].path_intent = ActualPath::Recompute; // allowed fallback but not the selected plan
        data[1].provider_revision.push('x');
        let snapshot = RouteAuthority {
            endpoints: &data,
            ..current
        };
        assert!(engine
            .select_authorized(current.request, verified, &data, &snapshot, NOW)
            .is_ok());
        assert!(engine
            .prepare_exact(current.request, verified, &data, &snapshot, EXACT, NOW)
            .is_err());
        for requirement in [
            ExactRoute { tokens: 0, ..EXACT },
            ExactRoute {
                provider_revision: "",
                ..EXACT
            },
            ExactRoute {
                path_intent: ActualPath::Recovery,
                ..EXACT
            },
        ] {
            assert!(engine
                .prepare_exact(
                    current.request,
                    verified,
                    current.endpoints,
                    &current,
                    requirement,
                    NOW
                )
                .is_err());
        }
    });
}

#[test]
fn confirmation_rechecks_the_same_choice_without_extending_or_rescoring() {
    with_authority(|verified, current| {
        let engine = RouteEngine::default();
        let prepare = || {
            engine
                .prepare_exact(
                    current.request,
                    verified,
                    current.endpoints,
                    &current,
                    EXACT,
                    NOW,
                )
                .unwrap()
        };
        let mut new_scores = current.endpoints.to_vec();
        new_scores[1].queue_delay_ms = 0;
        let fresh = RouteAuthority {
            endpoints: &new_scores,
            not_before_ms: 201,
            expires_at_ms: 220,
            ..current
        };
        let confirmed = prepare().confirm(&fresh, 201).unwrap();
        assert_eq!(confirmed.decision().selected_endpoint, "ep-a");
        assert_eq!(confirmed.decision().expires_at_ms, 230);
        assert_eq!(confirmed.expires_at_ms(), 220);
        assert_eq!(confirmed.confirmed_at_ms(), 201);
        assert_eq!(confirmed.scope_digest(), current.subject_digest);
        assert_eq!(
            confirmed.authorization_scope_digest(),
            current.scope.digest().unwrap()
        );
        assert_eq!(confirmed.revocation_epoch(), 9);
        assert_eq!(confirmed.request(), current.request);
        assert_eq!(confirmed.endpoint().residency.hit_prefix_length, 32);
        let long = RouteAuthority {
            expires_at_ms: 300,
            ..current
        };
        assert_eq!(prepare().confirm(&long, 229).unwrap().expires_at_ms(), 230);
        assert!(prepare().confirm(&long, 230).is_err());
        assert!(prepare()
            .confirm(
                &RouteAuthority {
                    not_before_ms: 1,
                    ..current
                },
                199
            )
            .is_err());
        assert!(prepare().confirm(&fresh, 220).is_err());
        assert!(prepare().confirm(&fresh, 200).is_err());
    });
}

#[test]
fn changed_authority_or_handoff_after_selection_requires_fresh_routing() {
    with_authority(|verified, current| {
        let engine = RouteEngine::default();
        let prepare = || {
            engine
                .prepare_exact(
                    current.request,
                    verified,
                    current.endpoints,
                    &current,
                    EXACT,
                    NOW,
                )
                .unwrap()
        };
        let other_request = RouteRequest {
            request_id: "other".into(),
            ..request()
        };
        let duplicate = [endpoint("ep-a", 1), endpoint("ep-a", 1)];
        for changed in [
            RouteAuthority {
                endpoints: &[],
                ..current
            },
            RouteAuthority {
                endpoints: &duplicate,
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
                revocation_epoch: 10,
                ..current
            },
            RouteAuthority {
                request: &other_request,
                ..current
            },
            RouteAuthority {
                subject_digest: &"e".repeat(64),
                ..current
            },
        ] {
            assert!(prepare().confirm(&changed, 205).is_err());
        }
        for change in [
            |e: &mut EndpointFacts| e.residency.consumer_visible = false,
            |e: &mut EndpointFacts| e.residency.integrity_verified = false,
            |e: &mut EndpointFacts| e.residency.hit_prefix_length = 31,
            |e: &mut EndpointFacts| e.residency.completion_ref.push('x'),
            |e: &mut EndpointFacts| e.residency.actual_path = ActualPath::Recovery,
            |e: &mut EndpointFacts| e.residency.source_revision.push('x'),
            |e: &mut EndpointFacts| e.provider_revision.push('x'),
            |e: &mut EndpointFacts| e.environment_epoch.push('x'),
            |e: &mut EndpointFacts| e.lease_epoch += 1,
            |e: &mut EndpointFacts| e.fencing_token_digest = "a".repeat(64),
            |e: &mut EndpointFacts| e.budget_remaining_bytes -= 1,
            |e: &mut EndpointFacts| e.eligible = false,
        ] {
            let mut data = current.endpoints.to_vec();
            change(&mut data[0]);
            let err = prepare()
                .confirm(
                    &RouteAuthority {
                        endpoints: &data,
                        ..current
                    },
                    205,
                )
                .err()
                .unwrap();
            assert_eq!(err, RouteReject::NoEligibleEndpoint.into());
        }
    });
}

#[test]
fn exact_choice_does_not_let_another_valid_transfer_starve_the_intended_one() {
    with_authority(|verified, current| {
        for replace in [
            |e: &mut EndpointFacts| e.lease_epoch += 1,
            |e: &mut EndpointFacts| e.fencing_token_digest = "d".repeat(64),
            |e: &mut EndpointFacts| e.residency.completion_ref.push('2'),
        ] {
            let mut reports = [endpoint("ep-a", 1), endpoint("ep-b", 4)];
            replace(&mut reports[0]);
            let snapshot = reports.clone();
            let fresh = RouteAuthority {
                endpoints: &snapshot,
                ..current
            };
            let choice = RouteEngine::default()
                .prepare_exact(current.request, verified, &reports, &fresh, EXACT, NOW)
                .unwrap();
            assert_eq!(choice.decision().selected_endpoint, "ep-b");
        }
    });
}
