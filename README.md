# Arxcovo

AGPL-3.0 home-lab manager, under development. The first complete v1 is not ready
for owner acceptance. The Windows backend supports authenticated local MCP and
bounded commands under the current login. Electron can open a selected
`arxd` dashboard. It starts offline by default.

## Simple VMs in Claude Code

With simple mode configured, you can [try a temporary VM](docs/simple-vm-tools.md),
choose an image before boot, check serial output and extend the VM's lifetime.
Simple mode is opt-in and runs under the ordinary login. Use it for trusted
experiments. The [read-only desktop view](docs/dashboard-api.md#simple-vms)
uses a local pipe or socket.

## Builds and remote screens

- [Install a connected host](docs/connected-hosts.md) on macOS, Linux or
  Windows under your login. Pair machines privately, share named builds
  and let agents manage the apps you choose. The network listener starts
  disabled.
- [Schedule a build](docs/ci-scheduler.md) with `arxd ci plan --config FILE`
  and `arxd ci run --config FILE`. A private pipeline selects host commands
  or temporary, offline VMs. VM jobs can take source files and return build
  artifacts. Connected hosts run named recipes. Cluster forwarding of
  commands requires an enrolled Linux target and a matching grant.
- [Test a GitHub Actions runner offline](docs/actions-runners.md) with
  `arxd actions-vm probe --config FILE`. Live jobs require a separately
  configured private organization repository. This public repository is
  ineligible.
- [Open RustDesk](docs/remote-desktop.md) from the desktop app's **Remote
  desktop** menu. On Windows x64, Arxcovo can install and update the official
  portable client when you use it. The [built-in viewer](docs/built-in-viewer.md)
  opens an existing VNC WebSocket and defaults to view only. Neither option
  gives a headless VM a desktop.

## What can be tested

The Windows foreground daemon supports host inventory, tool discovery, bounded
commands and persisted activity through authenticated local MCP. With an execution
configuration, Windows defaults to the unelevated account running the daemon.
That shares the account's file and credential access. The optional dedicated
account choice currently refuses execution with setup-required; it does not fall
back to the current account.

The daemon entry point is `arxd --config <private-daemon-config>`; its stdio bridge
is `arxd mcp-stdio --client-config <private-client-config>`. These require prepared
private configuration and matching credentials. See [Windows execution accounts](docs/windows-execution-accounts.md)
for the account and identity contract. The prepared owner package has not completed
its launcher or actual Claude Code acceptance journey. This is a backend preview,
not an installer or completed single-host acceptance.

The [installed-service guide](docs/service-install.md) covers a different,
privileged deployment route. Installation uses the eligible installing owner's
own account under [ADR 0094](docs/adr/0094-installing-owner-execution-accounts.md);
the service supervisor identity cannot substitute for owner execution. Windows
retains the verified owner-worker contract; Linux reports `owner_session_absent`
until its authenticated backend is wired and reviewed. macOS has no reviewed
owner executor yet. The
LocalSystem client identity must not be used for the per-user foreground route.

The per-login host uses direct pairing. Replicated cluster enrollment/startup
and three-node acceptance remain incomplete. Strict
VM creation, snapshot/restore, script-vault activation and dashboard management are
later v1 work.
See [v1 readiness](docs/v1-readiness.md) for the acceptance path and blockers.
Those strict paths are **unverified on real hardware** in this batch.

## Development

Install Rust via rustup (pinned toolchain), Node 24.18.0, npm 11.16.0, and
cargo-nextest 0.9.151. Before running commands on the owner's Windows PC, follow
[D: scratch setup](docs/dev-scratch.md): set TMP, TEMP, CARGO_TARGET_DIR,
CARGO_HOME and any npm/Playwright cache paths explicitly on D:. Check C: free
space before builds; pause large builds below 20 GB. Existing owner caches stay
untouched.

```sh
npm ci
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked
npm run lint
npm test
npm run build
npx playwright install chromium
npm run smoke
npm run test:desktop
npm start -w desktop
```

To sign in to an existing foreground dashboard, supply its origin at launch.
For a dashboard on the example port, run this from the repository root.

```sh
npm start -w desktop -- --dashboard-origin=http://localhost:47613
```

The [desktop connection guide](docs/dashboard-api.md#desktop) covers service
addresses, HTTPS and the session lifetime. To see Claude Code's VMs in the
**VMs** view, [enable read-only status over local IPC](docs/dashboard-api.md#simple-vms).
Simple mode opens no dashboard port. Keep held native tests and CI attempts paused.
See [progress](docs/PROGRESS.md) and [CI setup](docs/ci-administration.md).
