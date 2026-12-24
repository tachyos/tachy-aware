//! Bounded shortlist for one already scoped local projection. This is a cost
//! hint, never a RouteDecision, a slot reservation or a Completion. The caller
//! still checks current authorization, group membership and request data.

use crate::MAX_ROUTE_CANDIDATES;
use std::collections::BTreeMap;
use tachy_contract_ref::valid_identifier;

/// All aliases in the same snapshot must agree on these service-level facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Replica<'a> {
    pub cell: u64,
    pub group: u64,
    pub stage: u64,
    pub generation: u64,
    pub revision: u64,
    pub manifest: &'a str,
    pub ready: bool,
    pub slots: u32,
    pub expires_ms: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Candidate<'a> {
    pub replica: Replica<'a>,
    /// Remaining waits from the same observation instant. Data preparation
    /// overlaps the wait for a compute slot.
    pub queue_ms: u64,
    pub ready_ms: u64,
}

#[derive(Debug)]
pub struct Selection<'a> {
    pub index: usize,
    pub score_ms: u64,
    observed: Replica<'a>,
    selected_ms: u64,
}

impl Selection<'_> {
    /// Reject this hint if any hard fact changed before the slot claim.
    pub fn is_current(&self, current: &Replica<'_>, now_ms: u64) -> bool {
        self.observed == *current && now_ms >= self.selected_ms && now_ms < current.expires_ms
    }
}

/// Deduplicate before applying the distinct-group budget. Order by stable
/// Cell/group identity, keeping the first alias on a tie. Scan the entire
/// bounded snapshot so a later conflicting alias cannot revive a stale group.
pub fn select<'a>(
    candidates: &[Candidate<'a>],
    stage: u64,
    revision: u64,
    now_ms: u64,
    limit: usize,
) -> Option<Selection<'a>> {
    if stage == 0 || revision == 0 || limit == 0 || candidates.len() > MAX_ROUTE_CANDIDATES {
        return None;
    }
    let mut groups = BTreeMap::new();
    for (index, candidate) in candidates.iter().enumerate() {
        let replica = candidate.replica;
        if replica.stage != stage || replica.revision != revision {
            continue;
        }
        let score = candidate.queue_ms.max(candidate.ready_ms);
        let entry = groups
            .entry((replica.cell, replica.group))
            .or_insert(Some(Selection {
                index,
                score_ms: score,
                observed: replica,
                selected_ms: now_ms,
            }));
        if let Some(choice) = entry {
            if choice.observed != replica {
                *entry = None;
            } else if score < choice.score_ms {
                choice.index = index;
                choice.score_ms = score;
            }
        }
    }
    groups
        .into_values()
        .flatten()
        .filter(|choice| {
            let r = choice.observed;
            r.cell != 0
                && r.group != 0
                && r.generation != 0
                && valid_identifier(r.manifest)
                && r.ready
                && r.slots != 0
                && now_ms
                    .checked_add(choice.score_ms)
                    .is_some_and(|start| start < r.expires_ms)
        })
        .take(limit)
        .min_by_key(|choice| choice.score_ms)
}
