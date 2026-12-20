<div align="center">

# Vexel

**Smart Split-Tunnel VPN & Proxy Router for Windows**

[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20amd64-0078D6?logo=windows&logoColor=white)](https://www.microsoft.com/windows)
[![Core](https://img.shields.io/badge/Core-Xray--core%20%2B%20Wintun-6366F1)](https://github.com/XTLS/Xray-core)

**English** | **[فارسی (Persian)](README.fa.md)**

</div>

---

**Vexel** is an open-source, portable Windows desktop VPN & smart split-tunnel proxy router written in **Go** (Clean Architecture) with a native **Edge WebView2** interface and embedded **Xray-core** + **Wintun / gVisor** stack.

It lets you run standalone full-device VPN (Proxy-only, System TUN, or Hybrid) alongside fine-grained per-app split-tunneling, domain/IP/CIDR rules, Active Directory / LAN auto-bypass, local TCP port forwarding, and live traffic monitoring.

---

## Features

### 1. Standalone VPN & Xray Core (`Configs & Subscriptions`)
- **Three Connection Modes:**
  - **Proxy-only:** Local mixed `SOCKS5` + `HTTP/HTTPS CONNECT` listener (`127.0.0.1:10908` by default, configurable) with no Wintun interface required and no Admin prompt needed.
  - **System TUN VPN:** Full-system Wintun adapter (`Vexel-VPN`) powered by Xray-core and an isolated closable gVisor TCP/UDP stack (`closableTunHandler`) that tears down and removes the Wintun adapter cleanly on disconnect or exit.
  - **Hybrid (TUN + Proxy):** Runs both System TUN and the local mixed proxy simultaneously.
- **Broad Protocol & Format Support:** Parses `vless://`, `vmess://`, `ss://`, `trojan://`, `hy2://` / `hysteria2://`, `wireguard://`, Base64/plain subscription feeds, and Xray JSON configs.
- **Unlimited Configs & Subscriptions:**
  - Add single or bulk configs, add/edit/refresh/delete unlimited subscriptions (editing URL preserves healthy node state for matching configs).
  - Visual quota usage bar and expiration countdown badge per subscription.
  - Automatic background subscription updates on configurable intervals (`30m` to `24h`, default `6h`) plus automatic refresh and probing on startup and when adding configs.
  - Delete confirmation modal warning the user and cleanly disconnecting if the active config/subscription is removed.
- **Health Check, Country Flags & Geo-Restriction Filtering:**
  - Concurrent speed/reachability and exit-IP country probing (`https://www.google.com/generate_204` or custom URL).
  - Multi-select geo-blocked country filter (defaults: `IR, RU, CN, BY, KP, CU, SY`, plus custom 2-letter ISO codes).
  - Vector SVG country flags, dynamic country filter dropdown, search, and column sorting (Name, Protocol, Ping).
  - Automatic best-node selection & mid-connection failover skipping blocked countries.
- **LAN Sharing & System Proxy:** Optional automatic Windows System Proxy toggle and **Allow connections from LAN** with one-click copyable LAN proxy endpoints, live uptime counter, and structured connection status strip.

### 2. Per-App Split-Tunneling (`Apps`)
- Pick apps from live running processes (searchable dropdown with extracted `.exe` icons) or browse executables on disk.
- Automatic child-process tree tracking and discovered target domains/IPs inspection modal with per-destination test requests.
- Route each app independently: **Direct**, **Through Tunnel**, **Block**, external **Custom Proxy**, or **Built-in Xray Config** (Auto non-geo-blocked, Fastest, or Specific node).
- **Launch / Relaunch with Proxy** button directly from the app list.

### 3. IP, CIDR & Domain Routing (`IP & Domain Rules`)
- Deterministic precedence: **Exact IP → Longest CIDR → Longest Domain Suffix → Default Policy** (`Direct`, `Tunnel`, `Block`).
- Single and bulk rule entry, plus optional internal DNS IP mapping and Windows NRPT support.
- **Country** downloads the selected country's registered IPv4 ranges from [IPverse on GitHub](https://github.com/ipverse/country-ip-blocks) and applies **Direct** or **Through Tunnel** as one rule. Select the country again and click **Download & Apply** to refresh it. The offline copy is stored in `%LOCALAPPDATA%\Vexel\Countries\country-XX-ipv4.json`. Manual IP and subnet rules take priority. Registration can differ from a server's physical location.

### 4. Local Port Forwarding (`Local Port Forward`)
- Create local TCP port-forwarding bridges for non-proxy-aware tools such as **SSMS**, **RDP**, **SSH**, and database/internal clients, routed according to policy.

### 5. Live Telemetry & System Connections (`Monitor & Probe`)
- Real-time connection counters, byte throughput telemetry, and live event logs.
- Inspect active Windows process TCP connections and create routing rules with one click.
- Built-in destination probe to verify exactly which adapter/proxy a target resolves and routes through.

### 6. Optional Background Windows Helper Service (`VexelService`)
- One-time elevated install of `VexelService` (`C:\ProgramData\Vexel\VexelService.exe`) so standard (non-Administrator) GUI sessions can start/stop/hot-swap Wintun TUN over authenticated local loopback IPC without repeated UAC prompts.
- Quick header icon button with tooltip to **Install**, **Start**, or **Restart** the service, plus full controls in Settings.

### 7. Native Windows Desktop Experience
- **Dynamic System Tray Icon:** Displays a green status dot inside the `V` logo when a config is connected and a red dot when disconnected, with an English tray menu (`Show Vexel` / `Exit Vexel`).
- **Splash & Shutdown Screens:** Instant native Win32 splash windows on startup and service cleanup on exit.
- **Single-Instance Guard:** Launching a second copy brings the existing window to the foreground.
- **Bilingual UI (English / Persian):** Runtime language switching with full RTL/LTR support and bundled `Vazirmatn` font.
- **Persistent settings and JSON import/export/reset** use `%LOCALAPPDATA%\Vexel\vexel-config.json` in the profile of the signed-in desktop user. The Settings page shows the active path.

---

## Architecture

Vexel follows **Clean Architecture** and **SOLID** boundaries:

```text
cmd/tunnelrouter/            Composition root, single-instance guard, service CLI flags, tray sync
internal/
  domain/                    Core entities, defaults, errors (zero external dependencies)
  ports/                     Small segregated interfaces (proxy, winnet, winservice, xraycore, storage)
  usecase/                   GatewayService, PolicyEngine, ConfigOrchestrator (failover & probing)
  infra/
    xraycore/                Xray-core config builder, subscription fetcher, closable Wintun/gVisor TUN
    winnet/                  Adapter/AD discovery, IP_UNICAST_IF dialer, route/NRPT, process & icon inspection
    winservice/              Windows SCM installer/controller + authenticated LocalSystem IPC server
    proxy/                   Mixed SOCKS5 + HTTP/HTTPS CONNECT local proxy
    dns/                     Local UDP DNS forwarder/resolver
    bridge/                  Local TCP port-forward manager
    storage/                 Atomic JSON config persistence
    telemetry/               Ring buffer for live traffic/event logs
  delivery/
    api/                     Local authenticated HTTP/JSON API
    gui/                     WebView2 desktop window, native splash, dynamic System Tray icon
      web/                   Embedded HTML/CSS/JS frontend & i18n
tools/genicon/               Programmatic multi-resolution .ico generator
```

---

## Building from Source

### Prerequisites
- **Go 1.27+** (`CGO_ENABLED=0` supported)
- **Windows 10 / 11 (amd64)** with Microsoft Edge WebView2 Runtime (preinstalled on modern Windows)
- Optional: `windres` (MinGW/binutils) to embed `.syso` application icon & manifest resources

### Build & Test

```powershell
.\build.ps1
```

`build.ps1` runs resource compilation (when `windres` is available), `go vet ./...`, `go test -v ./...`, and outputs a standalone portable binary to:

```text
dist\Vexel.exe
```

---

## Notes
- To install the service, open Vexel normally and select **Install Service**. Only the installer requests administrator credentials. The GUI stays open under your account.
- **Run as administrator** and **Restart as Admin** use the desktop user's configuration and Windows DPAPI identity for the current local or Remote Desktop session. The elevated GUI uses the same user's roaming AppData if local AppData is unavailable. If it cannot identify that desktop or access either folder, it reports an error. It does not import a separate administrator profile.
- When Vexel is elevated, launching an app from a rule requires a full `.exe` path and a non-elevated desktop. The app runs with that desktop user's permissions.
- Wintun (`wintun.dll`) is embedded cleanly and extracted when TUN/Hybrid mode is used.
