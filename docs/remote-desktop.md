# Remote desktop

The Arxcovo desktop app can open your own computers and VMs in
[RustDesk](https://rustdesk.com). You list them in a private file, and they
appear in the native **Remote desktop** menu, with hosts and virtual machines in
separate submenus. A click starts the official RustDesk client for that one
device. RustDesk stays a separate program with its own window, settings, login
and updates.

This is off unless you start the app with `--remote-devices`. See
[ADR 0107](adr/0107-external-remote-desktop.md) for the design.
If the device already offers VNC over a WebSocket, you can use the
[built-in viewer](built-in-viewer.md) on its own or alongside RustDesk.
When both are set up, the device menu offers **Open RustDesk** and
**View screen** or **Control screen**. You choose one for each connection.

## 1. Prepare each host or VM

1. Install the official RustDesk client on it.
2. For attended use, accept each connection in RustDesk on the other
   computer. Arxcovo never asks for or passes on a RustDesk password.
3. Note its RustDesk ID, without the spaces that RustDesk shows.

A VM needs its own desktop and its own network connection to RustDesk's
servers. **Arxcovo's simple VMs have neither a network card nor, with the Ubuntu
server image, a desktop, so RustDesk cannot reach them.** This also holds with
`internet: true`, which gives only web access through a proxy. List VMs that
you run elsewhere, such as an ordinary Hyper-V VM with a desktop.

## 2. Write the device file

Keep the file in a folder of its own that only your login can use, outside
every repository. On Windows, run these commands in PowerShell as your ordinary
login:

```powershell
$folder = "$env:LOCALAPPDATA\Arxcovo-Devices"
New-Item -ItemType Directory $folder
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls $folder /inheritance:r /grant:r "*${me}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"
notepad "$folder\devices.json"
```

On macOS and Linux, create the file in your home directory and run
`chmod 600` on it.

```json
{
  "managedRustDesk": false,
  "devices": [
    {"kind": "host", "label": "Office PC", "rustdeskId": "<digits only>"},
    {"kind": "vm", "label": "Build VM", "rustdeskId": "<digits only>"}
  ]
}
```

| Name | Rule |
| --- | --- |
| `devices` | 1 to 32 entries. Each needs a kind, a label and at least one of `rustdeskId` and `viewer` |
| `kind` | `host` or `vm` |
| `label` | 1 to 40 letters, digits, single spaces or `. _ - ( ) '`; each label only once, and no RustDesk ID in it |
| `rustdeskId` | A string of 6 to 12 digits. Use each ID only once |
| `viewer` | A [VNC WebSocket address and optional control setting](built-in-viewer.md). Defaults to view only |
| `managedRustDesk` | Optional, `true` or `false`. Default `false`. `true` only on Windows x64 |

The file can be at most 16 KiB. It cannot set executable paths, extra
command-line arguments or passwords. Only the viewer accepts an address.

## 3. Choose where RustDesk comes from

### The installed client (default)

Install the official client for all users. Arxcovo uses only these paths and
starts nothing if the program is missing, reached through a link, or, on
Linux and macOS, writable by others:

| System | Program |
| --- | --- |
| Windows | `C:\Program Files\RustDesk\RustDesk.exe` |
| macOS | `/Applications/RustDesk.app/Contents/MacOS/RustDesk` |
| Linux | `/usr/share/rustdesk/rustdesk`, from the official package |

Other folders, Flatpak and AppImage are not supported.

For an existing installation, use [RustDesk's updater](https://github.com/rustdesk/rustdesk/wiki/FAQ#automatic-update)
where supported. Its [Windows option](https://rustdesk.com/docs/en/self-host/client-configuration/advanced-settings/#allow-auto-update)
does not cover outgoing-only clients. Linux packages use their own update
process. Leave incoming access off if you only need to connect out.

### The managed client (Windows x64)

With `"managedRustDesk": true`, Arxcovo gets the official portable client for
you. It needs no administrator rights and installs no Windows service.

- **On a click, never at startup.** The first click downloads the client from
  RustDesk's GitHub releases, so it can take a while. Later clicks check for a
  new version at most once a day after a successful check.
- **Checked before each start.** Setup checks the size and SHA-256 digest
  published by the [official release](https://github.com/rustdesk/rustdesk/releases/latest)
  before replacing the client. The publisher's Windows signature and the
  RustDesk product identity must pass on every launch. If the update check
  fails, only a verified existing copy can start. The minimum version is 1.5.5.
- **Where it is.** In `Arxcovo-RustDesk`, beside your device file. The folder of
  the device file must belong to your login, and only you, administrators and
  the system may have access. Otherwise nothing is downloaded or started.
- **One click at a time.** A click during a download is not kept. Arxcovo says
  that it is still busy; click again later.

You can do the same by hand, from the repository root:

```powershell
./tools/setup-rustdesk.ps1 -DevicesFile "$env:LOCALAPPDATA\Arxcovo-Devices\devices.json"
```

Add `-CheckOnly` to check the copy that is there without downloading anything.
If Windows policy blocks local PowerShell scripts, use the installed client.
The helper leaves script policy and incoming connection settings alone.

This client is for opening other devices. On a computer that you want to reach
at any time, install RustDesk normally, because the portable client has no
service to answer before you log in.

## 4. Start and use it

```powershell
npm start -w desktop -- "--remote-devices=$env:LOCALAPPDATA\Arxcovo-Devices\devices.json"
```

It can be combined with `--dashboard-origin`. The path must be absolute and on
this computer, without links or network shares. Then choose **Remote desktop >
Hosts** or **Remote desktop > Virtual machines** and click a device. Sign in to
it in RustDesk's own window. Closing Arxcovo leaves that window open.

The file is read once. Restart the app after a change.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| The app exits with `--remote-devices refused` | The message names the rule or the number of the entry, but never your data. Correct the file |
| `cannot be read (ENOENT)` | The file is not there. Check the path |
| RustDesk is not installed | Install it for all users, or use the managed client |
| RustDesk could not be prepared | Check the internet connection and the folder's permissions. Run the setup command above |
| RustDesk is still being prepared | Wait for the first click to finish, then click again |
| RustDesk opens but does not connect | Arxcovo knows only that the program was started. Look at the message in RustDesk's window |

## What stays private, and what does not

- The page in the app gets no labels, IDs or paths and cannot open the menu's
  devices. Nothing new listens on the network, and Arxcovo writes none of this
  data to its output.
- The menu shows labels but not IDs. Dialogs show neither.
- **Other programs under your login** can read the device file. They can also
  see the ID on RustDesk's command line while it runs. With the managed client
  they could replace the program too, since your login may write to its folder.
- **On Windows, Arxcovo itself does not check who can read the device file**
  when the managed client is off. Use a private folder as shown above.
- RustDesk keeps its own history and logs, and its servers handle the
  connection. Its settings let you choose your own server.

The command that Arxcovo runs is `--connect <ID>`, described in
[RustDesk's FAQ](https://github.com/rustdesk/rustdesk/wiki/FAQ#command-line).
