# Connect a Mac, Windows PC or Linux machine

Run **one private host per login**. The computer you work from is the
controller. A worker runs named builds and apps you define there. The same
installation can be both. Your agent only needs the controller's local MCP
connection.

Use software you trust. Programs have your login's access to files and
credentials. Keep untrusted repositories and public pull requests off these
machines. A name limits what an agent can ask for. It cannot make an unsafe
program safe.

## Install on each computer

Use a native `arxd` binary for the machine. If you have one already,
open a terminal in its folder. Otherwise, from a source checkout, run
`cargo build --locked -p arxd --bin arxd` and open a terminal in
`target/debug` or your configured Cargo output directory. Use your normal
login. Leave the destination folder for `install` to create.

**macOS or Linux**

```sh
dir="$HOME/ArxcovoHost"
./arxd host install --dir "$dir"
"$dir/arxd" host check --dir "$dir"
"$dir/arxd" host serve --dir "$dir"
```

**Windows PowerShell**

```powershell
$dir = 'D:\ArxcovoHost'
.\arxd.exe host install --dir $dir
& "$dir\arxd.exe" host check --dir $dir
& "$dir\arxd.exe" host serve --dir $dir
```

Pick a **new** directory, with an existing parent and no links or reparse
points. On Unix the full path including `/host.sock` must fit in 100 bytes.
Install copies the binary and creates private settings and credentials.
Nothing is registered at boot. Leave `serve` running in a terminal or run
it under a login supervisor. Use Ctrl+C for orderly shutdown. With
`--until-eof` a supervisor can also stop it by closing its input pipe.

The initial installation opens only a local pipe or Unix socket. From a
second terminal, check `arxd host status --dir DIRECTORY local`. The
empty build and service lists are intentional. In this guide, substitute
the installed binary's full path for `arxd` if it is outside your search
path. Keep the terminal running `serve` open while using the host. Stop
the host with Ctrl+C before closing it.

## Run a first job offline

The same binary can check its own settings as a named job. This takes no
compiler, pairing or network access. Stop `serve` with Ctrl+C. In the
new `host.json`, set `builds` to the following object. Leave `listen`
set to `null`.

```json
{
  "verify": {
    "program": "DIR/arxd",
    "args": ["host", "check", "--dir", "DIR"],
    "cwd": "DIR"
  }
}
```

On macOS and Linux, replace every `DIR` with the absolute path of the
new installation. Use the real directory name, including the full home
path. The host does not expand `~` or `$HOME`.

On Windows, use `arxd.exe` and escaped backslashes. This PowerShell
command prints the replacement object for the example installation.

```powershell
$dir = 'D:\ArxcovoHost'
@{ verify = @{
  program = (Join-Path $dir 'arxd.exe')
  args = @('host', 'check', '--dir', $dir)
  cwd = $dir
  env = @{ SystemRoot = $env:SystemRoot }
} } | ConvertTo-Json -Depth 4
```

Run `host check` and `host serve` again as above. From another terminal,
use the installed binary and replace `DIRECTORY` with the same location.

```text
arxd host status --dir DIRECTORY local
arxd host build --dir DIRECTORY local verify 30
```

Status should list `verify`. Look for `"kind": "finished"` and
`"exit_code": 0` in the build result. A worker can share this check
with a controller by adding `verify` to its build grant.

## Pick what the machine offers

Stop the host and edit only `host.json`. Keep it private. This example uses
one existing, trusted project on a Unix worker. Substitute real, absolute
paths to regular binaries, directories and the worker's private interface.
Use the final paths rather than symlinks or shims. For Windows use native
`.exe` paths and include needed variables such as `SystemRoot`.

```json
{
  "version": 1,
  "listen": null,
  "builds": {
    "unit": {
      "program": "/opt/build/bin/cargo",
      "cwd": "/srv/example",
      "args": ["test", "--locked", "--offline", "-j", "1"],
      "env": {
        "PATH": "/opt/build/bin:/usr/bin:/bin",
        "CARGO_HOME": "/srv/cache/cargo",
        "CARGO_TARGET_DIR": "/srv/cache/example"
      }
    }
  },
  "services": {
    "docs": {
      "program": "/opt/apps/docs-server",
      "cwd": "/srv/docs",
      "args": ["--loopback"]
    }
  },
  "start_on_launch": [],
  "share": {
    "desk": {"builds": ["unit"], "services": ["docs"]}
  }
}
```

- `program` and `cwd` are required. There is no command shell, environment
  expansion, inherited environment or console I/O. Define all required
  variables in `env`. Keep secrets out of arguments and settings.
- Use names of 1–32 lowercase letters, digits, underscores and hyphens,
  beginning with a letter. The controller name `local` is reserved.
- The local client can manage the configured catalog. Each entry of
  `share` limits a paired controller to the listed names. An empty grant
  permits inventory only. Pairing never grants access through another hop.
- `start_on_launch` is a list of native apps to start when the host runs.
  Apps must stay in the foreground and tolerate forced stops. Bind apps
  privately. The host does not change their network settings.
- Run `host check` and restart `host serve` after editing. Check validates
  settings and paths only. It never starts a program or probes a peer.

## Pair once

1. On the worker, set `listen` to a quoted numeric address and port of
   the **worker's** private interface. Use a LAN or Tailscale address or
   loopback for a local test. Use brackets around IPv6 and a port above
   1023. Wildcard and public addresses are refused. Restart the worker.
2. On the worker, run
   `arxd host invite --dir WORKER --name desk --file NEW_PRIVATE_FILE`.
   The name must match the controller grant in `share`.
3. Transfer that invitation through a trusted, private channel. It is a
   **one-use credential valid for 15 minutes**. Keep it out of chats,
   source control, command arguments and logs. The invitation file and its
   parent directory must be private to the receiving login.
4. On the controller, while the worker is running, run
   `arxd host connect --dir CONTROLLER --name mini --file PRIVATE_COPY`.
   Choose a new local alias. The controller creates its own key, which does
   not leave the machine.
5. Check `arxd host list --dir CONTROLLER` and
   `arxd host status --dir CONTROLLER mini`. Listing reads saved aliases.
   Status contacts the worker and shows only the shared catalog. Securely
   retire the invitation copies after pairing.

To cut access, run `arxd host revoke --dir WORKER --name desk` on the
**worker**. Work already accepted may finish. On the controller,
`arxd host forget --dir CONTROLLER --name mini` removes the local profile
only. For a lost pairing reply, expired invitation or expired controller
certificate, revoke, forget any saved profile and issue a fresh invitation.
A controller certificate lasts up to one year.

## Use a connected host

```text
arxd host build   --dir CONTROLLER mini unit 300
arxd host service --dir CONTROLLER mini docs start
arxd host service --dir CONTROLLER mini docs status
arxd host service --dir CONTROLLER mini docs restart
arxd host service --dir CONTROLLER mini docs stop
arxd host activity --dir CONTROLLER
```

Use `local` as the target for work on the controller. A running process
does not establish application health. Native app stop and restart end the
process tree forcibly. Ordinary shutdown stops the apps started by this
host. On Unix, an app that creates a new process group can escape cleanup.
After a forced host crash, check for surviving processes before restarting.
A stale Unix socket blocks startup. Never remove it while the host may
still be running.

For an existing [simple-mode static VM](simple-vm-tools.md), add
`"static_vm": {"name": "site", "client_config": "/absolute/private/client.json"}`
to the worker's settings. Give this name to a controller only if it should
control the entire VM. Its actions are `status`, `start`, `stop` and
`health`. Stop preserves its disk. This path neither creates a VM nor
installs a hypervisor on the Mac.

## Connect Claude Code

Register the installed controller binary once in your chosen project.
Replace each placeholder with an absolute path. Use `arxd.exe` on Windows.

```text
claude mcp add --transport stdio arxcovo-hosts -- BINARY mcp-stdio --client-config CLIENT_FILE
```

`CLIENT_FILE` is the controller's `client.json`. Do not copy it to workers.
Ask Claude Code to list hosts, inspect a target and run a named build.
The tools are `host_list`, `host_status`, `host_build`, `host_service`
and `host_activity`. They cannot edit recipes, pair machines, publish a
service, execute supplied shell text or delete a VM.

Run `claude mcp get arxcovo-hosts` in the same project to check the
connection. If you kept the first job, try asking Claude Code to list
the local host's builds, run `verify` with a 30-second limit and report
the exit code. Use `claude mcp remove --scope local arxcovo-hosts` to
remove just the local registration created above.

The last 100 completed build and service calls in this session are
available through activity. Replies omit application output. Check the
worker's own state after an `unknown` result. Never assume that a timeout
or a disconnected caller means it is safe to run the same job again.

See [parallel builds](ci-scheduler.md#use-connected-hosts) and
[the trust model](adr/0110-connected-hosts.md).
