# 0095 Held QEMU assets for Linux qualification

Status: Proposed for LH-02 implementation review. Native acceptance is
**unverified on real hardware**.

## Context

[ADR 0092](0092-linux-test-vm-hosts.md) requires the Linux worker to bind one
held QEMU child to verified launch inputs. A bounded full-file digest measures
the bytes read at verification time. The child must consume those same
objects, with file contents protected through launch and termination.

## Decision

The dormant Linux KVM prelaunch qualifier uses protected enrollment anchors
for two distinct regular files, the QEMU executable and BIOS. A trusted
issuer resolves each role relative to the protected enrollment root on the
approved mount, which is protected against untrusted changes. It opens the
anchor there and binds it to an independently
approved size and full-byte SHA-256 pin and a separate SHA-256 fs-verity digest
for each role. The filesystem hosting each asset must support fs-verity.
Keep enrollment anchors live through comparison so the qualifier can match
the held descriptors to the same objects.

The qualifier requires read-only descriptors for both roles, checks identity
against the anchors, measures fs-verity on each descriptor, and checks the
existing bounded full-byte pins. A missing or mismatched identity, digest, or
file role refuses qualification before KVM probing or launch. The fs-verity
digest is distinct from the full-file digest. Keep both pins independent.
[Linux kernel fs-verity documentation](https://docs.kernel.org/filesystems/fsverity.html)

Bind launch and recovery evidence to the same qualification attempt. The
native worker must prove that the confined QEMU child for that attempt receives
the original held descriptors and uses the approved loader, libraries, modules,
and ancillary firmware. It must exclude competing descriptor holders and
QMP peers and keep an independent pause fence in effect until the child dies.
The recovery owner must survive worker loss, retain or recover that attempt's
custody, confirm the child has been reaped and its containment is empty, and
durably settle release before the held resources can be dropped. A pathname can change even when the
file contents have fs-verity protection.

## Deployment and acceptance

Use the [Sentinel readiness runbook](../sentinel-test-vm-readiness.md) to
record the supported filesystem, enrolled file identities, both approved
pins, and the confined child's access to the same held objects. Initial
preflight remains read-only. Any provisioning or filesystem change requires
the existing review and Sentinel authorization procedure. Keep KVM and TEST
activation closed while the required evidence is unproved.

Prove refusal on missing, mismatched, or aliased evidence with portable tests.
On Sentinel, prove the positive native measurement from both held descriptors
and the exact child and recovery boundaries before enabling the installed
route. Asset upgrades require fresh enrollment and pins.
