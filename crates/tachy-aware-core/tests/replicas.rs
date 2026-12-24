use tachy_aware_core::{
    replicas::{select, Candidate, Replica},
    MAX_ROUTE_CANDIDATES,
};

fn endpoint(group: u64, queue_ms: u64, ready_ms: u64) -> Candidate<'static> {
    Candidate {
        replica: Replica {
            cell: 1,
            group,
            stage: 2,
            generation: 1,
            revision: 5,
            manifest: "ring-v1",
            ready: true,
            slots: 1,
            expires_ms: 200,
        },
        queue_ms,
        ready_ms,
    }
}

#[test]
fn aliases_count_once_and_preserve_deterministic_group_order() {
    let a = endpoint(1, 80, 100);
    let alias = endpoint(1, 100, 0);
    let b = endpoint(2, 99, 0);
    for set in [[a, alias, b], [b, alias, a]] {
        let selected = select(&set, 2, 5, 0, 2).unwrap();
        assert_eq!(set[selected.index].replica.group, 2);
        assert_eq!(selected.score_ms, 99);
        let only_first = select(&set, 2, 5, 0, 1).unwrap();
        assert_eq!(set[only_first.index].replica.group, 1);
        assert_eq!(only_first.score_ms, 100);
    }
    let tied = [a, endpoint(2, 100, 1)];
    assert_eq!(select(&tied, 2, 5, 0, 2).unwrap().index, 0);
}

#[test]
fn a_conflicting_alias_beyond_the_limit_still_excludes_the_group() {
    let a = endpoint(1, 1, 5);
    let b = endpoint(2, 10, 9);
    for conflict in [
        Replica {
            manifest: "changed",
            ..a.replica
        },
        Replica {
            generation: 2,
            ..a.replica
        },
        Replica {
            ready: false,
            ..a.replica
        },
        Replica {
            slots: 0,
            ..a.replica
        },
    ] {
        let set = [
            a,
            b,
            Candidate {
                replica: conflict,
                ..a
            },
        ];
        assert_eq!(select(&set, 2, 5, 1, 1).unwrap().index, 1);
    }
}

#[test]
fn stale_or_exhausted_facts_and_unbounded_inputs_do_not_select() {
    let a = endpoint(1, 1, 2);
    assert!(select(&[a], 2, 5, 0, 0).is_none());
    assert!(select(&[a], 3, 5, 0, 1).is_none());
    assert!(select(&[a], 2, 6, 0, 1).is_none());
    assert!(select(&[a], 2, 5, 198, 1).is_none());
    assert!(select(&[a; MAX_ROUTE_CANDIDATES + 1], 2, 5, 0, 1).is_none());
    assert!(select(&[endpoint(1, u64::MAX, 1)], 2, 5, 1, 1).is_none());
    let selected = select(&[a], 2, 5, 1, 1).unwrap();
    assert!(selected.is_current(&a.replica, 2));
    assert!(!selected.is_current(
        &Replica {
            generation: 2,
            ..a.replica
        },
        2
    ));
    assert!(!selected.is_current(
        &Replica {
            ready: false,
            ..a.replica
        },
        2
    ));
    assert!(!selected.is_current(&a.replica, 200));
}
