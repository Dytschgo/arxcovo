# Built-in remote screen

The Arxcovo desktop app can show the screen of a host or VM in a window of its
own, over VNC. It works beside [RustDesk](remote-desktop.md): a device can have
either or both. Use it for a machine that already offers a VNC screen through a
WebSocket, for example a VM without a network card whose hypervisor shows its
screen.

It is off until you add a `viewer` to a device in your private device file.
Nothing connects before you click. The reasons are in
[ADR 0108](adr/0108-built-in-viewer.md).

## What you need

A VNC server with a WebSocket address. The app does not speak plain VNC over
TCP, and it does not start a server or a bridge for you. Common ways to get one:

- QEMU can offer it itself, with `websocket=` in its `-vnc` option.
- [websockify](https://github.com/novnc/websockify) puts one in front of any
  other VNC server.

| Address | When |
| --- | --- |
| `wss://name/path` | Everywhere. This computer must trust the certificate |
| `ws://127.0.0.1:5700/` or `ws://[::1]:5700/` | Only on this computer. Also for the local end of an SSH tunnel that you opened yourself |

Set a VNC password, on this computer too: every program here can reach a
loopback address. Do not offer plain VNC or `ws:` to your network. VNC's own
password check is weak, uses only the first eight characters and encrypts
nothing after it.

## Add it to a device

```json
{
  "devices": [
    {
      "kind": "vm",
      "label": "Build VM",
      "viewer": {"url": "ws://127.0.0.1:5700/", "viewOnly": true}
    }
  ]
}
```

| Name | Rule |
| --- | --- |
| `url` | The full address in its normal form, at most 512 characters: lowercase name, no default port, and a path, even if it is only `/`. User names, `?`, `#` and `%` are refused |
| `viewOnly` | Optional, `true` or `false`. Default `true`: you see the screen, and no key or mouse movement is sent. `false` gives you control |

Do not put a password or a secret token in the path. A service whose address
carries a ticket, as in `?ticket=`, does not work with this viewer.

## Use it

Choose the device in the native **Remote desktop** menu. The window says at all
times whether it is connected, and whether you only watch or have control.

- **Password.** The window asks only if the server wants one. It is used for
  that one connection and not saved, so the next connection asks again.
- **Fit to window** scales the picture. Off means one to one, with scroll bars.
  The remote resolution never changes.
- **Keyboard, with control.** Keys go to the remote screen while the window
  shows "Keyboard: remote", including Tab and Ctrl+W. **Ctrl+Alt+G** gives the
  keyboard back to the window. Click the screen to type there again. Keys that
  the system handles itself, such as Alt+Tab, stay on this computer.
- **Send Ctrl+Alt+Del** is a button, because Windows keeps that key combination
  for itself.
- **Disconnect** ends the connection. It never comes back by itself; choose
  **Connect again**. Closing the app's main window closes every remote screen.

There is no clipboard, file transfer, sound or printing.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| The app exits with a message about `"viewer"` | It names the rule. Correct the device file |
| Could not connect | Check that the server and its bridge run, and that the path is right. With `wss:`, open the same name in a browser and look at its certificate. The viewer cannot tell these causes apart |
| No answer | The server took longer than 20 seconds. A server that waits for someone to accept the connection also does this |
| Sign-in refused | Check the password. Some servers refuse everyone for a while after several attempts |
| This sign-in is not supported | The server wants a key confirmed or a target name. Set it to an ordinary VNC password |
| The connection ended | The other side closed it, or the network failed. The viewer cannot tell which |
| The remote screen does not open while a start switch weakens … checks | Start the app without switches such as `--ignore-certificate-errors` |

## What stays private

- The address goes from your device file to the window's memory. It is not in
  the window's URL or title, on a command line or in the app's output.
- The window has its own session in memory. It shares no cookies, storage or
  sign-in with the dashboard and can reach only the address in your file.
- Text that the other side puts on its clipboard, its name for the screen and
  its error texts are dropped.
- Other programs under your login can read your device file, look at your
  screen and reach your loopback addresses. This viewer does not change that.
- `wss:` uses the system's proxy settings and certificates, as a browser does.
  A proxy or a company certificate there applies here too.

## Build and test

`npm run build`, run from the repository root, writes the page to
`desktop/viewer/dist`. That folder also gets `THIRD-PARTY.txt` with the licences
of noVNC and the font; keep it when you pass the app on.

`desktop/viewer/*.test.cjs` run without Electron, a build or a network.
`desktop/tests/vnc-viewer.spec.ts` exercises the built viewer in Electron with
an in-memory VNC server. `desktop/tests/viewer-bridge.spec.ts` goes through the
native menu and Chromium's WebSocket to a temporary loopback test server. It
checks the pixels on the canvas. Neither test uses a live device, a TLS
certificate or a proxy.
