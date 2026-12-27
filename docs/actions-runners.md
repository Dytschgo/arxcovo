# GitHub Actions jobs in throwaway VMs

`tools/actions/runner.mjs` serves one queued GitHub Actions job in a new VM and
then stops. Live operation requires both `enabled: true` and the command-line
flag `--github-egress`. It adds no service, schedule, listener or webhook.
For local builds without GitHub, see [the scheduler](ci-scheduler.md).

The controller keeps the GitHub App key and installation token. The
`arxd actions-vm` worker receives only the single-use runner registration.
It passes it through a private guest port to a memory-backed file with mode
`0600`. The guest unlinks that file before starting the upstream runner.
See [ADR 0109](adr/0109-actions-runner.md).

The controller tests use a synthetic GitHub API and worker. On Linux KVM,
`probe-archive` verified the official runner 2.339.1, ran its version command
inside stock Ubuntu 24.04 and confirmed VM removal in 59.1 seconds. A wrong
digest stopped before VM creation. Interrupting a separate probe removed
the VM. None of these tests used a GitHub App or guest network access.

The prepared-image path and a live GitHub registration and job remain
**unverified on real hardware**.

## What it serves

Only a job that passes all of these:

- The repository is private and belongs to an organization. Its ID, name and
  owner ID match the config. Public, internal, archived and forked repositories
  are refused, and so is this one.
- The runner group is a separate group of that organization. It allows exactly
  this repository, forbids public repositories, and is restricted to exactly one
  workflow at `refs/heads/<branch>`.
- The branch is protected. The run's commit is the branch's current commit, and
  the workflow file at that commit has the SHA-256 the owner reviewed.
- The run comes from `push` or `workflow_dispatch`, not from a fork or a pull
  request, and calls no reusable workflow. Both the actor and the person who
  triggered this attempt are on the owner's list of user IDs.
- Exactly one job has the configured name. It is queued, unassigned, and its
  only label is the routing label for this job, run and attempt.

All of it is checked again after the VM has booted, just before a runner is
registered. The run's commit no longer has to be the newest one by then.

## Test the worker offline

Use an ordinary login on a Linux x64 KVM host. Start from a working
[simple VM configuration](simple-vm-tools.md). Make a private copy of its
server file in a short private path outside the repository. Give the copy a
fresh, empty, private `state_dir` named `actions-vms` and an unused local
endpoint. Keep `simple_vm_mode.enabled` true. Omit `transfer_dir`,
`dashboard_status` and `static_vm`. The worker validates the file without
opening the endpoint. Keep the controller's claim directory separate too.

The first test boots stock Ubuntu offline, delivers a test value to the guest
and checks that it was consumed and removed. No App, key, or runner is needed.

```sh
arxd actions-vm probe --config /home/example/runner/server.json
```

Next choose **one** runner source.

- **Upstream archive on stock Ubuntu.** Save the official Linux x64 tarball
  from [actions/runner releases](https://github.com/actions/runner/releases)
  as `actions-runner-linux-x64.tar.gz` alongside the private server file. Use
  the matching release's SHA-256 for `PIN` and `worker.archiveSha256` below.
  The host reads at most 256 MiB, checks the digest and sends the archive in
  parts of at most 64 MiB. The guest checks the whole digest again before it
  extracts the files as `nobody`. Nothing is unpacked on the host.
- **Owner-prepared image.** Omit `worker.archiveSha256`. Pin a bootable
  `actions-runner` entry under `simple_vm_mode.images` as described in
  [ADR 0105](adr/0105-simple-vm-mode.md). It must fit the 20 GiB temporary
  disk and have an unconfigured GitHub runner in `/opt/actions-runner`,
  writable by `nobody`. Include any tools the job needs. Never put registration
  files or credentials into the image.

```sh
# Archive
arxd actions-vm probe-archive --config /home/example/runner/server.json --archive-sha256 "$PIN"
# Prepared image
arxd actions-vm probe-image --config /home/example/runner/server.json
```

These probes also run `Runner.Listener --version` inside the offline guest.
`done` and exit 0 require success and confirmed removal. `removed` and exit 1
mean the attempt failed but the worker confirmed teardown. For `failed`,
check the private VM state before trying again. Keep the runner current by
testing a new release offline and changing its pin.

## Set up GitHub

Live mode needs Linux, an ordinary login (root is refused) and the Node version
in `package.json`.

1. **GitHub App.** Create one for this purpose and install it in the
   organization. The controller checks for this exact set of permissions.

   | Permission | Access |
   | --- | --- |
   | Repository: Actions | read |
   | Repository: Contents | read |
   | Repository: Metadata | read |
   | Organization: Self-hosted runners | write |

2. **Runner group.** Create it in the organization with *Selected repositories*
   (this one only), public repositories off, and *Selected workflows* set to
   `ORG/REPO/.github/workflows/FILE.yml@refs/heads/BRANCH`.

3. **Workflow.** Give the job a fixed `name` and only the routing label. `build`
   below is the config's `jobKey`:

   ```yaml
   jobs:
     vm:
       name: vm build
       runs-on: arxcovo-build-${{ github.run_id }}-${{ github.run_attempt }}
       timeout-minutes: 20
   ```

   Do not add `self-hosted` or a `group`. Pin actions to commit hashes.
   The SHA-256 covers only the workflow file. For multiple hosts, assign a
   distinct job name and `jobKey` to each controller. Claims are local, so
   never start controllers for the same route with separate claim directories.

4. **Private files.** Put the config, the App key and the server config in
   directories with mode `0700`, and give the files mode `0600`. Everything must
   be outside any Git repository and contain no symlinks. Create an empty state
   directory with mode `0700`.

```json
{
  "version": 1,
  "enabled": false,
  "organization": { "login": "example-org", "id": 11 },
  "repository": { "name": "private-repo", "id": 22 },
  "runnerGroupId": 33,
  "workflow": {
    "id": 44,
    "path": ".github/workflows/vm.yml",
    "branch": "main",
    "sha256": "<sha256sum of the reviewed workflow file>",
    "jobName": "vm build",
    "jobKey": "build"
  },
  "actorIds": [55],
  "events": ["workflow_dispatch"],
  "app": { "id": 66, "installationId": 77, "privateKeyPath": "/home/example/runner/app.pem" },
  "worker": {
    "binary": "/opt/example/arxd",
    "sha256": "<sha256sum of arxd>",
    "archiveSha256": "<the official runner archive SHA-256>",
    "serverConfig": "/home/example/runner/server.json"
  },
  "stateDirectory": "/home/example/runner/state"
}
```

Replace digest placeholders with 64 lowercase hexadecimal digits. The only
optional field is `worker.archiveSha256`. Duplicate and unknown keys are refused.

## Use it

```sh
node tools/actions/runner.mjs plan --config /home/example/runner/config.json
node tools/actions/runner.mjs run --config /home/example/runner/config.json --github-egress
```

`plan` reads only the config. It needs no key and contacts nobody. `run` takes
the oldest suitable job, or reports `idle`. Both print one line of JSON with
fixed codes and numeric IDs. The plan includes the configured route pattern.
The live flag admits the existing [public web proxy](adr/0105-simple-vm-mode.md)
for this VM. It can reach public HTTP and HTTPS destinations beyond GitHub.
There is no guest network card or inbound port.

| Exit status | Meaning |
| --- | --- |
| 0 | `idle`, or `completed`: the job ended on this runner and cleanup is confirmed. `conclusion` holds the job's own result, which can be `failure`. |
| 1 | The attempt ended early. `outcome` says why. |
| 2 | Refused before contacting GitHub. |

Time limits are fixed: 10 minutes to boot, 5 minutes for GitHub to assign the
job, 25 minutes for the job, then about 1 minute each for the result, the VM
shutdown and the runner removal. Ctrl-C or SIGTERM stops the attempt and still
cleans up.

## What happens in one run

1. Create the `active` file in the state directory. If it exists, stop.
2. Get an installation token for this one repository. It stays in memory and is
   revoked at the end.
3. Check the policy, choose a job, and record a claim for it.
4. Start `arxd` by its pinned SHA-256, without a shell or inherited
   environment. Wait for `ready`, then check everything again.
5. Record a random runner name, then ask GitHub once for a just-in-time runner.
   Send its configuration to the worker over stdin and keep the pipe open.
6. Watch until the job ends on this runner and the worker reports `done`.
7. Close the pipe, wait for the VM to go, and remove the runner if GitHub has
   not already done so. Remove `active` only if both are confirmed.

No GitHub request that changes something is repeated. A claimed job attempt is
never served again, whatever happened to it. Re-run the job in GitHub to get a
new attempt. While a job is watched, two lost polls in a row are tolerated; the
third ends the attempt. A 403, a 429, a `retry-after` or an exhausted quota ends
all calls at once, cleanup included.

## When a run says `unresolved-attempt`

An earlier run crashed or could not confirm its cleanup, so a VM or a runner may
remain. The controller does not guess. To recover:

1. Make sure no controller and no `actions-vm` worker is still running, and that
   the worker's VM and its disk are gone.
2. Read the newest `claim-*.jsonl` in the state directory. If it has a
   `registering` line, search the organization's runners for that `runnerName`.
   Remove that runner, and only that one.
3. If there is a `registering` line but no `registered` line and no such runner,
   GitHub's answer was lost. Wait a few minutes and look once more. Nobody
   received that configuration, so the runner cannot come online.
4. Delete `active`. Keep the claim files; they prevent a second run of the job.

## Limits

- **GitHub does not bind a runner to a job.** The unique label, the single
  allowed workflow and the second check make another job very unlikely, but only
  the VM contains one that arrives anyway. The controller notices a wrong
  assignment by polling, so such a job can run for some seconds first.
- **Changes after the last check are not seen.** The policy is not read again
  while the job runs.
- **`protected` is GitHub's own flag.** The controller does not check which
  rules it stands for. Require reviews and forbid force pushes on the branch.
- **The job can use its own GitHub token** and any secrets the workflow gives
  it, over the VM's GitHub egress. Keep `permissions:` in the workflow minimal.
- **Commits that arrive quickly:** a run whose commit is no longer the newest on
  the branch is skipped.
- **An aborted worker must confirm removal.** Any other exit or lost reply
  leaves the `active` file, even if the VM is gone.
- **A runner that GitHub still shows as busy** cannot be removed. After a minute
  the attempt ends as unresolved.
- **Any program under the same login** can read the App key and the state.

## GitHub references

REST API version `2026-03-10`:
[self-hosted runners](https://docs.github.com/en/rest/actions/self-hosted-runners),
[runner groups](https://docs.github.com/en/rest/actions/self-hosted-runner-groups),
[workflow runs](https://docs.github.com/en/rest/actions/workflow-runs),
[workflow jobs](https://docs.github.com/en/rest/actions/workflow-jobs),
[App permissions](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps).
