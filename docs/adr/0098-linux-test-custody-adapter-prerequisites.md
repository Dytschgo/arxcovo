# 0098 Linux TEST custody adapter prerequisites

Status: Partial implementation under [ADR 0097](0097-linux-clone3-cgroup-spawn.md).

The dormant SessionController bridge keeps transport ownership by full boot
identity. A bounded synchronous worker owns the custody port. The async guest
monitor owns the readiness watch sender and retires it on disconnect or stop.
A guest shutdown event and its command reply permit a graceful closure
attempt. The custody port must still prove and commit the exact boot's release.
Artifact disposal requires its own durable offline proof.

The guest QMP continue frame requires a writer permit on every nonblocking
write or flush poll. A pending write drops its permit. The next poll checks
cancellation and the absolute deadline and takes a fresh permit. A possible
write followed by an unconfirmed reply or fence loss is uncertain. The QMP
stream closes on failure. Cgroup controls are addressed through held
directory descriptors on one mount. Writes require an installed writer
permit and follow a fresh comparison of the held relative path. Asset
hashing uses positional reads from offset zero.

## Native launch prerequisites

The qualifier and guest bootstrap require authenticated message credentials
and close-on-exec ancillary descriptor receipt. Peer credentials on a
pre-clone socket pair identify its creator. The pinned rustix configuration
enables filesystem and process APIs. Enable and review its safe networking
APIs, or supply an equivalent reviewed inherited-channel mechanism, before
wiring the launch helper.

The installed profile must independently establish the protections required
by [ADR 0096](0096-linux-test-storage-custody.md) and guest
`Rights::Confined`. These include an enforcing writer domain with a quota
observer, exclusion of competing leaf writers and signals, and exclusion of
same-UID interference. The owner-session profile has no provider for these
proofs. Keep native launch and dispatch closed until the provider can bind
them to the exact attempt and the original wait handle.

Relative to F-1 `0e803b9b`, this change adds zero unsafe blocks.
Linux runtime, KVM, delegated cgroup2 and Sentinel paths are
**unverified on real hardware**.
