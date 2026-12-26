# 0107: Remote desktop through the external RustDesk client

Status: owner-directed, 2026-12-26. The owner wants to reach hosts and VMs from
the desktop app, starting with RustDesk. RustDesk should come as a dependency
with automatic updates, and stay entirely external.

## Decision

The Electron app gets one opt-in switch, `--remote-devices=<absolute file>`. The
owner's private file lists hosts and VMs with a label and a numeric RustDesk ID.
They appear in the native menu. A click starts the official client with
`--connect <ID>` ([upstream FAQ](https://github.com/rustdesk/rustdesk/wiki/FAQ#command-line)).
Without the switch nothing changes. The owner guide is
[remote-desktop.md](../remote-desktop.md); the code is `desktop/remote.cjs`.

- **External.** No RustDesk code, binary, library or configuration is in this
  repository or in the app. It runs as its own detached process and keeps its
  own login, settings and servers.
- **Native menu only.** There is no preload, IPC, URL handler or API for this.
  The renderer, a dashboard and the network can neither see the list nor start
  anything. The rules for origins, navigation and requests are unchanged.
- **The file is data.** Unknown, missing and repeated names, duplicates, links,
  hard links and files over 16 KiB stop the app at startup. Six to twelve digits
  cannot be read as another option, a host name or a URL. Messages never contain
  a path, a label or an ID.
- **Direct start.** The program is started without a shell, with two arguments.
  Its output is not read. Variables that begin with `ELECTRON_`, `NODE_` or
  `ARX` are not passed on.
- **Honest result.** Arxcovo reports a missing, refused or failed program in a
  native dialog. It cannot know whether RustDesk then connects, and says so.

## Which program

By default it is the installed client, at one fixed path per system. The path
does not come from the file, `PATH`, the registry or an environment variable.
Links are refused in every component. On Linux the program and its directories
must belong to root and be writable by root only. On macOS only write access for
everyone is refused, because an app is often dragged into place by its user. On
Windows the protection is the access list of `C:\Program Files`; Node cannot
read it.

`"managedRustDesk": true` uses the official portable client instead, only on
Windows x64. WinGet no longer offers RustDesk, and an ordinary login cannot
write to `C:\Program Files`. `desktop/rustdesk-dependency.cjs` and
`tools/setup-rustdesk.ps1` download, verify and update it without elevation and
return its path. The app asks for this only on a click, one click at a time. It
accepts only `Arxcovo-RustDesk\RustDesk.exe` beside the device file, checks it
for links again, and never falls back to another program.

Updates of an installed client belong to RustDesk.

## What this does not cover

- Programs under the same login can read the file, see the ID in the process
  list and replace the managed client between its check and its start.
- The signature covers the portable file. That program unpacks itself into the
  login's `%LOCALAPPDATA%` and runs from there, and Arxcovo does not check the
  unpacked files.
- Node reports only symlinks and junctions as links. Other Windows reparse
  points are a known limitation, as for the app's own assets.
- Whoever controls RustDesk's release and signing key controls the client.
- Arxcovo's simple VMs ([ADR 0105](0105-simple-vm-mode.md)) have no network
  card, so RustDesk cannot reach them.

## Later: a built-in VNC viewer

A separate built-in viewer can use an existing screen endpoint without
installing RustDesk in the guest. It needs an isolated window, limits on
guest data and an explicit choice before it sends keyboard or pointer input.

## Alternatives

- **RustDesk links (`rustdesk://`).** Rejected: any program can register for the
  scheme, and the page would need a way to open links.
- **RustDesk's code or binary in the app.** Rejected: Arxcovo would have to
  ship every security update itself, and the owner wants it external.
- **Any configured program path.** Rejected: whoever can change the file could
  then choose what a click runs.
