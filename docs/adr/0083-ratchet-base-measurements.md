# ADR 0083: Compare against the measured PR base

Status: Proposed.

## Context

The advisory ratchet initially used the PR's Python collector and the base's
stored scoreboard. The stored numbers could lag a merged improvement, allowing
a later PR to give the improvement back within the old baseline.

## Decision

The ratchet measures both revisions with the Python collector from the event's
exact base commit. Main pushes publish a static snapshot keyed by that commit.
The base job uses a snapshot only from a successful main push of the same
workflow and SHA. It measures the base on a miss and passes the snapshot to
the PR job by artifact ID. The comparison verifies the guarded rows' SHA.
The checked-in scoreboard remains the fixed reference for fitness.

The known-issue guard reads the ROADMAP from the exact base and head
checkouts and compares entries. The snapshot continues to carry the
weighted open count for fitness. See the [collector rules](../../tools/ratchet/README.md#fitness-and-pr-check).

The PR workflow uses read-only permissions and disposable Windows runners.
Dependency caching excludes workspace crates and has a distinct cache key
partition for the lockfile and vendored sources. Candidate code is compiled
on the PR runner, separate from the base measurement. The PR workflow file
is itself reviewable input. Changes to the workflow or collector surface
in the job summary, and the check remains advisory.

The Windows test skip guard uses the fixed scoreboard cap and checks the
completed Windows job after a successful main CI push. The log only becomes
available after the job completes, so this guard runs separately from the
static PR comparison. The same command can check a completed PR CI job from
the base checkout. The scoreboard uses a recent maximum on ReFS and requires
a ReFS run of both partitions to confirm zero. See the
[collection rules](../../tools/ratchet/README.md#collection-rules).
