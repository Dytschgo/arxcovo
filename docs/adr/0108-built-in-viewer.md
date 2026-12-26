# 0108: A built-in viewer for VNC screens

Status: owner-directed, 2026-12-26. The owner wants a remote desktop inside the
app for hosts and VMs, beside the external RustDesk client of
[ADR 0107](0107-external-remote-desktop.md).

## Decision

A device in the owner's private file can have a `viewer`: the WebSocket address
of a VNC server that the owner already runs. A click in the native menu opens it
in a separate window. The owner guide is
[built-in-viewer.md](../built-in-viewer.md); the code is in `desktop/viewer/`.

- **noVNC 1.7.0, unmodified and bundled.** It is a pinned npm dependency, built
  into local files. The page loads nothing from anywhere else. Its cryptography,
  protocol and drawing are upstream's.
- **A client only.** Arxcovo adds no listener, proxy, bridge, tunnel or scan,
  and does not change a VM or its hypervisor.
- **An exact address.** `wss:` with the system's certificate checks, or `ws:`
  only for a numeric loopback address, where nothing leaves the computer. A
  name such as `localhost` is not enough for `ws:`, because it can be pointed
  elsewhere. User names, queries, fragments and escapes are refused, so the
  address is no place for a credential.
- **Watching is the default.** Keys and mouse are sent only with
  `"viewOnly": false` in the file. The page has no switch for it.
- **Its own window and session.** The window has a sandbox, no Node, no preload
  and no IPC. Its session is new for each window and in memory. The dashboard's
  window, session, policy and origin rules are unchanged.
- **Nothing by itself.** No connection without a click, no reconnect and no
  stored password.

## How the page is held to one address

Two independent limits apply. The page's Content-Security-Policy names the exact
address in `connect-src`, and the session's request filter cancels everything
else, also after a redirect. A policy cannot name an IPv6 address, so there it
allows the scheme and the filter alone decides the address.

The page needs its address without a preload script. The session answers one
request to `app://arxcovo-viewer/connection.json` from memory, once. That host
exists only inside a viewer's session. The scheme `app` is the one that the app
already registers.

Every permission is denied except Chromium's three for reaching private and
loopback addresses (`local-network`, `local-network-access` and
`loopback-network`). A bridge at home is such an address. The permission does
not say which one; the two limits above do.

The viewer refuses to open if the app was started with a switch that redirects
addresses or skips certificate checks. Console messages of the page are stopped,
because Chromium names the address when a WebSocket fails.

## Data from the other side

A VNC server can be hostile, and a guest controls what is on its screen.

- Its bytes are read only in the sandboxed page. If that process ends, the
  window closes and the app goes on.
- noVNC limits its receive buffer to 40 MiB, and Chromium limits the size of a
  canvas. An exception in noVNC ends the connection.
- Names, reasons and clipboard text from the server are not shown, stored or
  passed on.
- Waiting for the server ends after 20 seconds, before and after the sign-in.

## What this does not cover

- `ws:` on loopback is open to every program on the computer. Only the VNC
  server can ask for a password there.
- VNC's own password check is weak. For another computer, protection comes from
  TLS, not from that password.
- The viewer cannot tell a missing server from a refused certificate, or a
  closed connection from a lost one. It says so.
- noVNC tells the server that it knows the extended clipboard and may ask for
  its text. The answer is dropped, and text from this computer is never sent.
- Servers that want a key confirmed (RSA-AES) or a target name are refused with
  an explanation.
- A flaw in Chromium or noVNC could give a hostile server the sandboxed page.
  Updates of both are Arxcovo's to ship.
- Arxcovo's simple VMs ([ADR 0105](0105-simple-vm-mode.md)) do not get a viewer
  address from this. That would be a decision about the VMs.

## Alternatives

- **Plain VNC over TCP.** Rejected: a page cannot open TCP, so the app would
  need a bridge with a listener or IPC of its own.
- **A preload script or IPC for the address.** Rejected: one response from
  memory does the same without any bridge between page and app.
- **The address in the page's URL.** Rejected: URLs reach titles, errors and
  logs.
- **A tab or frame in the dashboard.** Rejected: a page that reads data from an
  untrusted guest should share nothing with the owner's sign-in.
- **noVNC's own web page.** Rejected: it brings a clipboard, stored settings,
  reconnects and connection details in URLs.
