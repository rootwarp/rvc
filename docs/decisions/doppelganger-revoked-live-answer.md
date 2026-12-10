# Decision record: a live answer from a beacon node revoked in flight is dropped

- Status: accepted, standing. A change needs a maintainer decision.
- Date: 2026-12-06
- Issue: #759 (follow-up of PR #756, RSA F-2)
- Origin: the admission fence of #745 (issue #707) and the witness rule of #756 and #758

## Context

During the doppelganger window, rvc asks each admitted beacon node for the
liveness of each pending key, for the previous epoch and the current epoch.
`BnManager::post_validator_liveness_merged` merges the answers per validator
index:

- A live answer from any node wins.
- A not-live answer counts only when its node is a witness. After the
  not-live answer, rvc reads `/eth/v1/node/syncing` from the same node. The
  node must be in the Synced tier, not syncing, not optimistic, and with its
  execution client online. The node must also still be admitted at the
  merge.
- Anything else is omitted. That epoch stays unobserved for that index.

The admission fence applies to each attempt. Before the request, the pool
reads the admission stamp of the node. When the result arrives, the pool
checks the stamp again. If the node was revoked, or its admission generation
moved, the pool replaces the result with `BeaconError::RevokedInFlight`. The
pool does not read the result. Thus the fence drops a live answer, a not-live
answer and an error the same way.

At run time, the main pool revokes an admitted node only when a re-check
parses a chain identity that is different from the agreed identity: the
genesis validators root, the genesis fork version, the genesis time, the
slot duration, `SLOTS_PER_EPOCH` or the fork schedule.

Thus a live answer from a node that the pool revokes while the request is in
flight is not a live sample. If another admitted node is a witness and
answers not-live for the same index and epoch, that epoch counts as not-live,
and the window can continue to close.

## Decision

Keep the fence. A result from a node that is revoked while its request is in
flight is not liveness evidence. This applies also when the answer is live.
This is the only exception to the rule "a live answer from any admitted node
wins".

## Rationale

1. **A revocation means a different chain identity.** The node showed a spec
   or a genesis that is not the chain that rvc signs for. On a different
   chain, a validator index can be a different validator. Its liveness answer
   is thus not evidence about the keys of this process.
2. **A live answer stops the validator until an operator acts.** A detection
   refuses each new signature, writes the detection record and exits with
   code 12. Each next start exits with code 12 again until an operator runs
   `rvc doppelganger clear-detection`. A live answer from a node on a
   different chain would cause a false detection with this cost.
3. **One fence for all duty data.** The fence drops each result from a
   revoked node: duties, blocks, SSE chunks and liveness answers. A liveness
   exception would make the fence depend on the content of the answer.
4. **The cost is small.** The drop needs a revocation inside the time of one
   liveness request. The not-live answer that can then close the epoch comes
   from a witness: a node on the agreed chain, in the Synced tier, that is
   not syncing. The witness rule (#758) already accepts that answer as
   evidence for that epoch. The revoked node adds no evidence about the
   agreed chain that the witness does not have.

## Rejected alternative

Keep each live answer whatever the admission, and let the admission control
only not-live evidence. A Codex review of PR #756 rated the drop P1 (block).
The Rust Security Auditor rated it P3.

This alternative is rejected because of rationale 1 and 2: a node on a
different chain could latch a false detection and stop the validator.

To change the policy, the liveness attempt must keep an `Ok` result from a
revoked node with a mark, the merge must count its live entries and drop its
not-live entries, and the test
`liveness_from_a_node_revoked_mid_request_is_not_a_live_sample` must change.
Get a maintainer decision first.

## What still counts

- A live answer from a node whose stamp held when the answer arrived counts,
  also when the pool revokes that node before the merge.
- A not-live answer counts only from a witness whose admission still holds at
  the merge.

## Observability

Both counters are in `crates/vc/bn-manager/src/metrics.rs` and have the label
`endpoint` (`scheme://host:port`, with no user information and no path):

- `rvc_doppelganger_liveness_revoked_in_flight_total`: one increment for each
  liveness result that the fence dropped. A live answer is one of them.
- `rvc_doppelganger_not_live_unwitnessed_total`: one increment for each
  liveness answer with a not-live entry that did not count, because the node
  was not a witness or its admission moved before the merge.

A window that stays open with these counters at zero has a different cause,
for example a failed liveness query. The liveness loop logs
"doppelganger liveness unobserved" one time for each key and epoch that stays
unobserved.

## Tests that pin this decision

All are in `crates/vc/bn-manager/src/manager.rs`:

- `liveness_from_a_node_revoked_mid_request_is_not_a_live_sample`: the only
  answer is live, from a node revoked in flight. The merged call returns
  `RevokedInFlight`, and the revoked-in-flight counter of that endpoint
  increases by one.
- `merge_liveness_checks_the_admission_of_each_client_index_at_the_merge`:
  a live answer from a node revoked after its answer still counts.
- `merge_liveness_counts_each_result_dropped_as_revoked_in_flight_by_endpoint`
  and `merge_liveness_counts_each_unwitnessed_not_live_answer_by_endpoint`:
  the two counters.
