# NetMon for Windows

A tiny network traffic monitor that sits on the Windows 11 taskbar: live upload/download rate plus a 60-second graph, with a one-click list of every open connection.

![NetMon on the Windows 11 taskbar](docs/overlay.png)

- **~53 KB** single native executable, no runtime, no installer
- **~2 MB** private memory and **~0.05 %** of one CPU core at idle (measured; see [Footprint](#footprint))
- No network traffic, no telemetry, no admin rights

[![build](https://github.com/Taggs/Netmon-Windows/actions/workflows/build.yml/badge.svg)](https://github.com/Taggs/Netmon-Windows/actions/workflows/build.yml)

## Install

1. Download `netmon.exe` from the [latest release](https://github.com/Taggs/Netmon-Windows/releases/latest) and put it anywhere (e.g. `%USERPROFILE%\bin`).
2. Run it. The binary is unsigned, so SmartScreen may warn on first run: **More info → Run anyway**. Verify against `netmon.exe.sha256` if you like:
   ```powershell
   (Get-FileHash .\netmon.exe -Algorithm SHA256).Hash
   ```
3. Right-click the overlay → **Start with Windows** to launch it at sign-in.

Requires Windows 10 1703+; designed for Windows 11.

## Use

| Action | Result |
|---|---|
| **Left-click** | Connection list: process, PID, protocol, local/remote address and port, TCP state (TCP + UDP, IPv4 + IPv6) |
| **Left-drag** | Move along the taskbar (remembered) |
| **Right-click** | Active interface · Open Resource Monitor (Network tab) · Start with Windows · Reset position · Exit |

In the connection list: click a column to sort; type to filter on anything shown (process, PID, `ip:port`, state); **Connected only** hides listeners and UDP. Shortcuts: `Ctrl+F` filter, `F5` refresh, `Ctrl+C` copy selected rows (tab-separated), `Ctrl+A` select all, `Esc` close. Auto-refreshes every 2 s.

Rates are bits per second, 1000-based (Kbps / Mbps / Gbps). Green is download, orange is upload; the graph auto-scales to the busiest second in view.

## How it works

- **Interface**: the one Windows would route internet traffic through (`GetBestInterfaceEx` against 8.8.8.8, IPv6 fallback). This is a local routing-table lookup; no packets are sent. Re-evaluated on route changes (`NotifyRouteChange2`) and every 15 s, so VPNs and Wi-Fi/Ethernet switches are followed.
- **Rates**: interface octet counters (`GetIfEntry2`) sampled once per second on a coalescable timer, divided by the measured interval.
- **Overlay**: a per-pixel-alpha layered window kept above the taskbar, anchored to the left of the notification area. It hides for fullscreen apps, presentations and an auto-hidden taskbar, and follows DPI, theme (light/dark) and taskbar changes, including Explorer restarts.
- **Connections**: `GetExtendedTcpTable` / `GetExtendedUdpTable` with owning PIDs; process names from one Toolhelp snapshot per refresh. All popup data is freed when the window closes.
- **Resource Monitor**: it has no command-line switch for a tab, but it restores whichever tab is marked `focused="true"` in `%LOCALAPPDATA%\resmon.resmoncfg`. NetMon moves that flag to Network before launching it.
- **Efficiency**: one UI thread, fixed 60-sample ring buffers, one reusable bitmap, EcoQoS (efficiency mode) and below-normal priority.

## Configuration

Optional values under `HKCU\Software\NetMon` (restart NetMon after changing):

| Value | Type | Default | Meaning |
|---|---|---|---|
| `FontFace` | REG_SZ | `Segoe UI Variable Text` | Overlay font (Windows 11 taskbar clock font; falls back to Segoe UI) |
| `FontSize` | REG_DWORD | `12` | Pixels at 100 % scaling |
| `FontWeight` | REG_DWORD | `400` | 400 regular, 600 semibold, 700 bold |
| `OffsetRight96` | REG_DWORD | auto | Set by dragging; delete (or **Reset position**) to re-anchor to the tray |
| `PopW96`, `PopH96` | REG_DWORD | 900 × 520 | Last connection-list size |

Autostart is the `NetMon` value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.

## Footprint

Measured on Windows 11 26H2 at 150 % scaling:

| State | Private memory | Working set | CPU |
|---|---|---|---|
| Idle (60 s) | 1.9 MB | 1.8 MB | 31 ms / min (≈0.05 % of one core) |
| Connection list open | 2.5 MB | 12 MB* | refresh every 2 s |
| After closing list | 2.4 MB | 1.7 MB | — |

\*Mostly shared system DLL pages (common controls, theming). Repeated open/close cycles do not grow memory, handles or GDI objects.

## Build

Linux (cross-compile):

```sh
sudo apt install mingw-w64
make
```

Windows (MSYS2 UCRT64 or MinGW64 shell):

```sh
pacman -S mingw-w64-ucrt-x86_64-gcc make
make CC=gcc WINDRES=windres
```

Every push is built by GitHub Actions; pushing a `v*` tag publishes a release with `netmon.exe` and its SHA-256.

## Limitations

- Primary monitor's taskbar only; vertical taskbars are not supported.
- No per-process bandwidth (that needs admin rights and ETW tracing, at a noticeably higher cost).
- If Resource Monitor is already open, NetMon brings it to the front without switching its tab.

## Uninstall

Right-click → untick **Start with Windows** → **Exit**, then delete `netmon.exe`. Optionally remove `HKCU\Software\NetMon`.

## License

[MIT](LICENSE)
