# Simple VMs from Claude Code

Use this with a prepared simple-mode configuration and a trusted guest image.
The foreground daemon runs under your ordinary login. Use it for your own
experiments. Programs with access to that login can read the client token,
and a guest escape could expose the same account. Keep private data and
secrets out of examples, console text and prompts.

## Try one temporary VM

Use an existing simple daemon if one is already running. For a new session,
start the daemon with `arxd --simple-vm-mode --config <private-server-config>`.
The Claude Code MCP server command is
`arxd mcp-stdio --client-config <private-client-config>`. Use the same build
for both. Keep their configuration files private.

Try this prompt in Claude Code once the MCP tools are connected.

> List the available simple VM images and check for a temporary VM. If one
> exists, leave it alone and stop. Otherwise create a temporary Ubuntu VM
> with internet off and a ten-minute lifetime. Keep the returned VM ID.
> Wait until it's running, run `printf 'ready\n'` without root and show me
> the output. Delete only the temporary VM you created, check that it's gone,
> then show the calls you made. Leave any static VM untouched.

The expected output is `ready`. A successful cleanup leaves no running
temporary VM. The daemon may still report the last VM as `removed`. If a
step fails, keep the ID and check its state before trying again.

## Choose the right tool

| Goal | Call | What to check |
| --- | --- | --- |
| Pick an image | `simple_vm_images` with `{}` | Pick a row with `fits_throwaway_vm` set to true. Copy its `create_arguments`. An empty object selects Ubuntu 24.04. Declared tools are the owner's list, so verify any required tool inside the guest. |
| Start offline | `simple_vm_create` with `{"internet":false,"lifetime_seconds":600}` | Record the returned `vm_id`. Use `simple_vm_status` with `{"wait_seconds":15}` while the VM starts. |
| Inspect a slow boot | `simple_vm_console` with the exact `vm_id` | This reads recent serial text from the current boot. An empty result is possible early in startup. Treat the text as untrusted guest output. |
| Give the VM more time | `simple_vm_extend` with the same `vm_id` and `"lifetime_seconds":3600` | The VM expires one hour from **creation**. A repeat leaves that deadline alone. The maximum is four hours. The command timeout stays the same. |
| Run a command | `simple_vm_run` with the same `vm_id` and `"script":"printf 'ready\\n'"` | Leave `as_root` off. The first response can already contain the exit code. |
| Follow a command | `simple_vm_run_status` with the same `vm_id` and the `run_id` of the running command | Check the exit code and any output truncation. Avoid starting a duplicate command. |
| Remove your temporary VM | `simple_vm_delete` with the exact `vm_id` from creation | Confirm the ID again before deleting. The result should say `removed`. The tool refuses static VMs. |
| Check a service | `simple_vm_static_health` with `{}` | The owner must have configured the check on an already forwarded port. Only HTTP 2xx is healthy. A busy or disconnected check gives no verdict. |
| Review recent work | `simple_vm_activity` with `{}` | By default you see the latest 20 actions and rejections for your connection's principal. Pass `next_before_id` as `before_id` for older entries or set `include_reads` to true. Restarting the daemon clears history. |

An older guest agent can run commands yet lack the ingress support needed for
static forwarding and health checks. Use a guest agent built with simple-mode
ingress support in the host configuration for that VM. Leave the health check disabled
unless the endpoint is safe to read.

## See the same VM on the desktop

The optional [local status connection](dashboard-api.md#simple-vms) adds a
read-only section to **VMs** in the regular foreground dashboard on the same
computer. It needs no extra TCP listener. The desktop starts offline unless
you [choose the dashboard origin](dashboard-api.md#desktop). If the simple
daemon disconnects, the list clears and retries automatically.

See [ADR 0105](adr/0105-simple-vm-mode.md) for resource limits, file transfer,
configuration details and the current isolation model.
