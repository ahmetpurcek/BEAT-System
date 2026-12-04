# Ashwire

**Linux LAN security console — discovery, capture, IDS, active response, and IP-camera assessment in one window.**

Ashwire is a C11 desktop application built on Raylib/raygui. It watches a LAN segment, turns one packet/device pipeline into several views (packet list, alerts, per-site observations), and can act on the network through raw packet injection and iptables.

The user interface is in Turkish. UI labels are quoted in this document exactly as they appear on screen.

> **Authorized use only.** Use Ashwire only on networks and devices you own or have explicit permission to test. See [Legal](#11-legal).

---

## Contents

1. [Overview](#1-overview)
2. [Features](#2-features)
3. [Requirements](#3-requirements)
4. [Installation (Kali/Debian)](#4-installation-kalidebian)
5. [Build](#5-build)
6. [Running](#6-running)
7. [GUI tour](#7-gui-tour)
8. [Camera workflow (SENTINEL tab)](#8-camera-workflow-sentinel-tab)
9. [Project layout](#9-project-layout)
10. [Limits and operational notes](#10-limits-and-operational-notes)
11. [Legal](#11-legal)

---

## 1. Overview

Ashwire is not a collection of unrelated scripts. The same `PacketRecord` produced by the capture layer feeds the packet viewer, the IDS and the ARBITER engine. Device discovery feeds the watchlist, which in turn bounds what the IDS and the capture session will process.

| Stage | Engine | Result |
|---|---|---|
| 1. Discovery | `arp_scanner` | Devices on the local segment, with vendor/hostname and device class |
| 2. Scope | `gui_scope` → `ids_scope_set()` / `arbiter_set_scope()` | Watchlist (`İZLEME LİSTESİ`) used by capture and IDS |
| 3. Visibility | `siphon` + `filter_engine` | Dissected packets, PDU/hex view, display filter, `.pcap` export |
| 4. Detection | `warden` | Signature and behavioural alerts with severity, score, confidence and evidence bits |
| 5. Response | `arp_block`, `arbiter` + `raw_inject` | ARP black-hole, DNS sinkhole / TCP RST / ICMP, iptables `ASHWIRE_SB` |

A separate camera line runs beside the IDS pipeline:

```
arp_scanner ──► İZLEME LİSTESİ (scope) ──► siphon ──► filter_engine ──► SIPHON
                                              │
                                              ├──► warden ──► WARDEN / headless JSONL
                                              └──► arbiter ──► raw_inject + iptables ASHWIRE_SB

arp_block ──► KES / AÇ (per device, raw ARP)

camera line (independent of the watchlist)
sentinel_discovery ──► sentinel_vuln ──► sentinel_access ──► sentinel_video (ffmpeg)
                              └──────── sentinel_net (TCP/TLS/HTTP/ONVIF helpers)
```

### 1.1 Scope semantics

The watchlist is the IDS scope boundary. Its behaviour is not identical on every surface:

| Surface | Watchlist behaviour |
|---|---|
| Live capture / IDS | `AĞI İZLE` refuses to start with an empty list. With an empty list the IDS processes nothing (`ids_scope_allows()` returns false). |
| Per-device capture | The `İZLE` button on a device row starts a capture session for that device even if it is not in the list. |
| ARBITER | The GUI mirrors the watchlist into the ARBITER scope. An empty scope means "all observed devices". |
| ARP black-hole | Independent; triggered per device with `KES` / `AÇ`. |
| Port scanner | Independent; target is selected manually. |
| Camera line | Independent; it does not read the watchlist. |

### 1.2 Enforcement position

Ashwire is not an inline gateway. To act on another device's traffic it must first be in path:

- `İZLE` on a device starts two-way ARP spoofing and full-MITM partner poisoning, so traffic between that device and the rest of the LAN passes through the host.
- `AĞI İZLE` starts gateway-level spoofing for the devices in the watchlist.

Without that position, the reactive DNS/RST/ICMP engines cannot see the victim's packets. The iptables chain is also attached to `INPUT` and `OUTPUT`, so rules can always affect the local host's own traffic.

---

## 2. Features

| Area | What is available |
|---|---|
| **Device discovery** | Raw ARP sweep combined with `/proc/net/arp` and `ip neigh`; hostname/vendor lookup; device classification (router, computer, phone, IoT); automatic background scan every 15 s |
| **Watchlist** | `İZLEME LİSTESİ` panel; `TÜMÜNÜ EKLE`, per-device add/remove; drives IDS scope and mirrors into ARBITER |
| **Live capture** | `libpcap` capture with a limited `procfs` fallback when permissions are missing; L2–L7 dissection; DNS qname, TLS SNI, HTTP `Host` and QUIC SNI written to `app_domain` |
| **Packet viewer** | Wireshark-style 3-pane layout: live packet table (with quick protocol chips, `SAAT` / `GÖRELİ` / `DELTA` timestamps, `AKIŞI TAKİP ET`, pause/resume, keyboard `↑`/`↓`/`Esc`), expandable PDU layer tree, fixed-grid Hex/ASCII dump with live layer byte-range highlighting, `FullStats` breakdown, own-ARP hiding, and editable/timestamped `.pcap` recording (`/tmp/ashwire.pcap` or `/tmp/ashwire_YYYYMMDD_HHMMSS.pcap`) |
| **Display filter** | Wireshark-style syntax: `ip.addr/src/dst`, `tcp/udp.port`, protocol names, unary `!` / `not`, numeric `frame.len >/>=/</<=`, `domain`/`sni`/`tls.sni`/`http.host`/`dns.qry`, `tcp.flags.*` (`syn`, `ack`, `fin`, `rst`, `psh`, `urg`, `ece`, `cwr`), `info contains`, `&&`/`||` and parentheses |
| **IDS** | 20 payload signatures plus stateful behavioural detectors: ARP spoof/MITM, fast and slow port scans, SSH brute force, floods, DNS tunnel/DGA, malware/exploit indicators. Alerts carry severity, score, confidence and `IDS_EV_*` evidence bits; duplicate alerts and false positives (`Bastırılan FP`) are tracked and suppressed; includes interactive `TEHDİT HARİTASI` (`HOSTLAR` / `OLAYLAR`) and 1-click SOC triage |
| **ARP black-hole** | Two-way forged ARP replies cut a device's path to the gateway (`KES`); correct replies restore it (`AÇ`). This is not a MITM and does not forward traffic |
| **ARBITER** | Shared `HEDEF IP` selector feeding `BLOCKLIST` (`SİTELER` / `IP'LER` views; exact, subdomain, `*.domain`, glob and `*` rules; DNS sinkhole, TCP RST, or both; ICMP `port unreachable` for QUIC; deterministic iptables `ASHWIRE_SB` chain in `FORWARD`, `INPUT` and `OUTPUT`), `RATE LIMITER` (per-IP `tc`/HTB bandwidth shaping with explicit `İND/YÜK` presets up to `200/100 Mbit`), and `HISTORY` |
| **Site observations** | `HISTORY` ledger shows which device contacted which domain, hit count, last-seen time, method filter chips (`DNS`, `TLS`, `HTTP`, `QUIC`), expandable event details, and active rule status |
| **QUIC SNI** | OpenSSL-based SNI extraction from QUIC Initial packets (UDP/443), used by the dissector and by site rules |
| **Port scanner** | Multi-target selection (discovered devices + extra IP/CIDR/range input); 11 scan modes (`TCP Connect`, `TCP SYN`, `TCP SYN + Frag`, `TCP FIN`, `TCP NULL`, `TCP XMAS`, `TCP ACK`, `TCP Window`, `TCP Maimon`, `UDP`, `IP Protokol (nmap -sO)`); `Top 100`, `1-1024`, `ÖZEL`, `Tümü` port specs; `T0`–`T5` timing templates; advanced rate/jitter/retry/TTL/decoy/MAC-spoof/fragmentation/adaptive-RTT/`-sV` version detection; `PARALEL` or `SIRALI KUYRUK` execution; TLS & confidence badges |
| **Headless IDS** | GUI-less IDS with stdout output, JSONL export, duration limit and FP-suppression counters (SIEM / FP measurement) |
| **Firmware analysis** | Offline image analysis: container/filesystem detection, extraction, SHA-256, `crypt(3)` hash checks, secret/unsafe-call/pre-auth scanning, findings with severity, CVSS, CWE and evidence |
| **Camera discovery** | ARP/UDP knock plus camera-signature TCP ports, RTSP `OPTIONS`/`DESCRIBE`, HTTP signatures, ONVIF WS-Discovery, SSDP/UPnP, mDNS, MAC OUI and TLS certificate probing; `CAM_EV_*` evidence bitmask and 0–100 confidence score |
| **Camera fingerprint / vulnerability probes** | Hikvision ISAPI, Dahua RPC2, Xiongmai backdoor and anonymous device-info probes; ONVIF `GetDeviceInformation` / `GetProfiles` / `GetStreamUri` with WS-UsernameToken, Basic and Digest fallback |
| **Camera access** | RTSP path discovery, anonymous stream attempt, 96-entry default credential set, custom wordlist loader, and manual username/password; runs in a single background worker thread |
| **In-app camera view & recording** | Hidden `ffmpeg` subprocess decoded into a raylib texture; up to 8 streams in `1×1` / `2×2` / `3×3` grid or `ODAK 1×1` focus mode, automatic reconnect, snapshots to `snapshots/cam_<ip>.png`, and segmented MP4 recording (`KAYDET` / `● REC`) to `snapshots/rec_<ip>_%03d.mp4`; no external player or browser |
| **Global text selection & clipboard** | Browser-style panel-scoped mouse drag selection across all tabs, double-click smart token selection (IPs, MACs, URLs, domains, CVEs), triple-click full-span selection (copies untruncated text even on `"..."` clipped cells), `Ctrl+C` / `Esc`, right-click context menu on active selection (`Seçimi Kopyala`, `Seçimi Temizle`), `I-beam` hover cursor, and enhanced text inputs (`Ctrl+A/C/X/V`, double-click select all, right-click `Kopyala / Yapıştır / Kes / Temizle`) |

---

## 3. Requirements

### 3.1 Build-time

| Component | Detected by | Kali/Debian package | Required | Used for |
|---|---|---|---|---|
| C11 compiler | CMake | `build-essential` | Yes | GCC/Clang |
| CMake ≥ 3.16 | — | `cmake` | Yes | Build system |
| pkg-config | CMake | `pkg-config` | Yes | `raylib`, `glfw3`, `libpcap` discovery |
| raylib | `pkg-config raylib` | `libraylib-dev` | Yes | Window, input, textures |
| GLFW | `pkg-config glfw3` | `libglfw3-dev` | Yes | raylib window backend |
| libpcap | `pkg-config libpcap` | `libpcap-dev` | Yes | Live capture |
| OpenSSL | `find_package(OpenSSL)` | `libssl-dev` | **Yes** | QUIC SNI, camera TLS, SHA/MD5 in `sentinel_net` |
| libcrypt / libxcrypt | `crypt.h` + `libcrypt` | `libcrypt-dev` | **Yes** | `crypt(3)` in firmware analysis |
| OpenGL | `find_package(OpenGL)` | `libgl1-mesa-dev` | Yes | raylib renderer |
| X11 headers | `find_package(X11)` | `libx11-dev` `libxrandr-dev` `libxinerama-dev` `libxcursor-dev` `libxi-dev` `libxext-dev` | No at configure time | Static raylib/GLFW linking |
| pthread, libm, libdl | CMake / linker | `build-essential` | Yes | Threads, math, dynamic loading |

Notes:

- **OpenSSL is mandatory.** `sentinel_net.c` uses OpenSSL EVP for MD5/SHA1, so CMake aborts with a fatal error if `libssl-dev` is missing.
- **libcrypt is mandatory.** Current glibc no longer provides `crypt()`; the firmware path needs `crypt.h` and `libcrypt`.
- `libraylib-dev` in current Kali provides raylib 6.2.0 (`libraylib-dev 6.2+ds-1`). This tree is verified against that version. Older raylib/raygui combinations are not verified.

### 3.2 Run-time

| Tool | Package | Needed for | Missing behaviour |
|---|---|---|---|
| `ffmpeg` | `ffmpeg` | Camera live view, snapshot, MP4 recording | Discovery/access still work; `İZLE` / `KAYDET` report that ffmpeg is unavailable |
| `iptables` | `iptables` | `ASHWIRE_SB` kernel DROP layer | DNS/RST/ICMP injection still works; kernel layer is disabled |
| `ip`, `tc` | `iproute2` | Default route, neighbour table, and `ARBITER` HTB rate limiting | Interface/gateway autodetection or `RATE LIMITER` shaping unavailable |
| `xhost` | `x11-xserver-utils` | Giving root access to the X11 display | Only needed when launching the GUI with `sudo` |
| `binwalk`, `unsquashfs`, `debugfs` | `binwalk`, `squashfs-tools`, `e2fsprogs` | Firmware extraction layers | That layer is skipped and reported as such |

`tar`, `gzip` and `cpio` are used directly by the firmware path and are normally present in the base system.

---

## 4. Installation (Kali/Debian)

### 4.1 Install build dependencies

```bash
sudo apt update

# Toolchain and pkg-config
sudo apt install -y build-essential cmake pkg-config git

# Capture, TLS and crypt
sudo apt install -y libpcap-dev libssl-dev libcrypt-dev

# raylib + GLFW + OpenGL + X11 development headers
sudo apt install -y libraylib-dev libglfw3-dev \
    libgl1-mesa-dev libgles2-mesa-dev \
    libx11-dev libxrandr-dev libxinerama-dev libxcursor-dev \
    libxi-dev libxext-dev
```

`libraylib-dev` pulls the matching runtime package (`libraylib620` on current Kali).

### 4.2 Verify the dependencies

```bash
cmake --version
gcc --version
pkg-config --version

pkg-config --modversion raylib
pkg-config --modversion glfw3
pkg-config --modversion libpcap
pkg-config --modversion openssl

test -f /usr/include/crypt.h && echo "crypt.h: OK"
```

Expected on the verified host: raylib 6.2.0, GLFW 3.5.1, libpcap 1.11.0, OpenSSL 3.6.5.

### 4.3 If raylib is not packaged

If `pkg-config --modversion raylib` fails, build raylib from source. The GLFW, OpenGL and X11 packages from step 4.1 are also inputs to this build.

```bash
git clone --depth 1 https://github.com/raysan5/raylib.git /tmp/raylib-src
cmake -S /tmp/raylib-src -B /tmp/raylib-src/build \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON
cmake --build /tmp/raylib-src/build -j"$(nproc)"
sudo cmake --install /tmp/raylib-src/build
sudo ldconfig

pkg-config --modversion raylib
```

If `pkg-config` still cannot see the installation:

```bash
export PKG_CONFIG_PATH="/usr/local/lib/pkgconfig:$PKG_CONFIG_PATH"
```

For a system-wide runtime path, make sure `/usr/local/lib` is in the linker cache (usually handled by `ldconfig`), or add it to `/etc/ld.so.conf.d/` and run `sudo ldconfig` again.

For reproducible builds, pin a raylib release tag instead of cloning the default branch.

### 4.4 Install run-time tools

```bash
sudo apt install -y ffmpeg iptables iproute2

# Only needed to launch the GUI with sudo on X11
sudo apt install -y x11-xserver-utils
```

### 4.5 Optional firmware tools

```bash
sudo apt install -y binwalk squashfs-tools e2fsprogs
```

These are not needed to build or to run the GUI/IDS. `--sentinel-fw` reports skipped layers when a tool is missing.

---

## 5. Build

### 5.1 Configure and compile

From the project root:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

`CMAKE_BUILD_TYPE` defaults to `Release` if omitted. The project uses C11 and `_GNU_SOURCE`.

Ninja is optional:

```bash
sudo apt install -y ninja-build
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

### 5.2 Expected configure output

On the verified host, configure prints (abridged):

```text
-- Checking for module 'raylib'
--   Found raylib, version 6.2.0
-- Checking for module 'glfw3'
--   Found glfw3, version 3.5.1
-- GLFW bulundu: 3.5.1 (raylib pencere arka ucu)
-- Checking for module 'libpcap'
--   Found libpcap, version 1.11.0
-- Found OpenSSL: /usr/lib/x86_64-linux-gnu/libcrypto.so (found version "3.6.5")
-- libcrypt bulundu: /usr/lib/x86_64-linux-gnu/libcrypt.so
-- Found OpenGL: /usr/lib/x86_64-linux-gnu/libOpenGL.so
-- Found X11: /usr/include
-- ffmpeg bulundu: /usr/bin/ffmpeg (canli izleme / kayit / snapshot)
-- iptables bulundu: /usr/sbin/iptables (ARBITER ASHWIRE_SB zinciri)
-- ip bulundu: /usr/sbin/ip (ip route / ip neigh)
-- Platform: Linux
-- Derleyici: /usr/bin/cc
```

The build messages are Turkish because they come from the project's `CMakeLists.txt`.

The binary is written to:

```text
build/ashwire
```

### 5.3 Verify the build

```bash
test -x build/ashwire && echo "binary: OK"
file build/ashwire
ldd build/ashwire | grep -E 'raylib|glfw|pcap|ssl|crypto|crypt'
./build/ashwire --headless --help
```

The last command prints the headless/firmware usage and exits successfully. Note that `--help` is only handled in headless mode; `./build/ashwire --help` without `--headless` starts the GUI.

### 5.4 Clean and out-of-tree rebuild

A reproducible check that does not touch the existing `build/` directory:

```bash
rm -rf /tmp/ashwire-build
cmake -S . -B /tmp/ashwire-build -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/ashwire-build -j"$(nproc)"
file /tmp/ashwire-build/ashwire
```

To rebuild in place:

```bash
rm -rf build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

### 5.5 Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Could NOT find PkgConfig` | `pkg-config` missing | `sudo apt install pkg-config` |
| `None of the required 'raylib' found` | raylib dev package missing | `sudo apt install libraylib-dev`, or build from source (4.3) |
| `Package 'glfw3', required by 'virtual:world', not found` | GLFW dev package missing | `sudo apt install libglfw3-dev` |
| `Package 'libpcap', required by 'virtual:world', not found` | libpcap dev package missing | `sudo apt install libpcap-dev` |
| `OpenSSL bulunamadi (libssl-dev)` | OpenSSL is mandatory here | `sudo apt install libssl-dev` |
| `libcrypt bulunamadi (crypt.h + ...)` | libxcrypt headers/library missing | `sudo apt install libcrypt-dev` |
| `Could NOT find OpenGL` | GL headers missing | `sudo apt install libgl1-mesa-dev` |
| `X11 basliklari yok: paylasilan raylib/glfw ile derleme surer` | X11 headers absent; not fatal for shared raylib | Install the X11 dev packages if you use static raylib/GLFW |
| `undefined reference to 'crypt'` | libcrypt not linked / stale cache | Install `libcrypt-dev`, then `rm -rf build` and reconfigure |
| `error while loading shared libraries: libraylib.so...` | Source-installed raylib not in loader cache | `sudo ldconfig`; check `/usr/local/lib` |
| `Failed to initialize GLFW` / `cannot open display` | No `DISPLAY`, or `sudo` lost X11 authorization | Run from a graphical session; use `xhost +local:root` before `sudo -E` |
| `XDG_RUNTIME_DIR is invalid or not set` | GLFW warning under some sessions | Usually harmless; the window still opens |
| `FONT: Roboto-Regular.ttf bulunamadi` | `assets/` not next to the binary or project root | Keep `assets/fonts/` with the deployment, or run from the project root |
| No devices / no packets | Wrong interface, missing privileges, or empty watchlist | Run as root; check the default-route interface; add devices with `TÜMÜNÜ EKLE` |
| Camera `İZLE` refuses to start | No access result yet, or ffmpeg missing | Run `OTONOM ERİŞ` or enter credentials first; install `ffmpeg` |

### 5.6 Build notes

- The project is built with `-Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers`. On GCC 16.2.0 the build emits 122 warnings (mostly `-Wstringop-truncation` and unused static functions) and still succeeds. The build is not `-Werror`.
- There is no automated test suite (`ctest`) in the tree. The verification steps in 5.3 and 6.4 are the intended build/runtime checks.
- `build/` and `sentinel_fw/` are git-ignored.

---

## 6. Running

### 6.1 GUI

```bash
./build/ashwire
```

Device discovery starts automatically (background scan every 15 seconds). The font is resolved relative to the executable directory and the project root, so running from `build/` works.

### 6.2 Root vs. non-root

The full feature set needs root:

| Capability | Needs root | Reason |
|---|---|---|
| Live capture | Yes (unless `CAP_NET_RAW` is granted) | `AF_PACKET` / libpcap |
| ARP black-hole | Yes | Raw ARP frame injection |
| ARBITER | Yes | Raw injection + `iptables` |
| Camera discovery | No | TCP/RTSP/HTTP/ONVIF/SSDP/mDNS; ARP phase uses a UDP knock and the neighbour table |
| Port scanner (GUI) | Raw modes (`TCP SYN`, `FIN`, `NULL`, `XMAS`, `ACK`, `Window`, `Maimon`, `UDP`, `-sO`): Yes; `TCP Connect`: No | Raw IP/TCP/UDP packet crafting (`CAP_NET_RAW`) |
| Camera live view | No | `ffmpeg` subprocess |

Run with root and X11 access:

```bash
xhost +local:root
sudo -E ./build/ashwire
xhost -local:root
```

Without root the application still opens: capture falls back to `procfs` (local socket events only) and raw-socket enforcement is disabled. The UI reports this state (for example `ARP motoru kapalı (root/cap_net_raw gerekli)`).

### 6.3 First run

1. Wait for `AĞDAKİ CİHAZLAR` to populate.
2. Click `TÜMÜNÜ EKLE` (or add devices one by one with `İzleme Listesine Ekle`).
3. Start `AĞI İZLE` from the header. With an empty watchlist the app refuses and shows `İzleme listesi boş: önce cihaz ekleyin (TÜMÜNÜ EKLE)`.
4. To capture and MITM a single device, select it and click `İZLE` on its row.
5. Use `KES` / `AÇ` for the ARP black-hole.

### 6.4 Headless IDS

```bash
sudo ./build/ashwire --headless [OPTIONS]
```

`--help` / `-h` is handled here, not in GUI mode.

| Option | Description |
|---|---|
| `--iface <name>` | Capture interface (default: auto) |
| `--scope <ip,ip,...>` | Watchlist as a comma-separated IP list |
| `--scope-cidr <CIDR>` | Build the watchlist from a CIDR (e.g. `192.168.1.0/24`) |
| `--local-ip <ip>` | This host's IP (self-traffic filter) |
| `--local-mac <mac>` | This host's MAC (ARP spoof detection) |
| `--gateway-ip <ip>` | Gateway IP (default: auto) |
| `--gateway-mac <mac>` | Gateway MAC (default: auto) |
| `--duration <sec>` | Run time (`0` = until Ctrl+C) |
| `--out <file>` | Also write alerts as JSONL |
| `--quiet` | Suppress alert lines on stdout; keep counters |

Example:

```bash
sudo ./build/ashwire --headless \
    --iface eth0 \
    --scope-cidr 192.168.1.0/24 \
    --duration 60 \
    --out alarms.jsonl
```

Scope is mandatory for useful output. With no `--scope` / `--scope-cidr`, the run prints `Izleme kapsami: 0 IP`, processes no packets and produces zero alerts.

At exit the summary reports:

```text
[HEADLESS] islenen paket : <n>
[HEADLESS] toplam uyari : <n>
[HEADLESS] bastirilan FP: <n>
[HEADLESS] aktif tracker: <n>
[HEADLESS] gorulen benzersiz uyari: <n>
```

JSONL field layout (illustrative values, not a captured alert):

```json
{"ts":"YYYY-MM-DD HH:MM:SS","sig":"...","src":"192.168.1.50","dst":"192.168.1.1","dport":0,"score":0.00,"sev":"...","conf":0,"ev":0,"desc":"..."}
```

| Field | Meaning |
|---|---|
| `ts` | Alert timestamp |
| `sig` | Signature/rule name |
| `src`, `dst` | Source and destination IP |
| `dport` | Destination port |
| `score` | Numeric risk score |
| `sev` | Severity label |
| `conf` | Confidence (0–100) |
| `ev` | Evidence bitmask |
| `desc` | Human-readable description |

### 6.5 Offline firmware analysis

```bash
./build/ashwire --sentinel-fw /path/to/firmware.bin
```

No root and no network access are required. The command prints a summary and any findings, and extracts into `sentinel_fw/<first 16 hex characters of the SHA-256>/` relative to the current directory (git-ignored).

Summary fields:

| Field | Meaning |
|---|---|
| `imaj`, `sha256` | Image path and digest |
| `kapsayici` | Detected container (or `bilinmiyor`) |
| `dosya sist.` | Detected filesystem |
| `sifreli` | High-entropy / encrypted indication |
| `dosya/ikili` | File and binary counts |
| `sir` | Secret findings |
| `riskli cagri` | Unsafe-call findings |
| `pre-auth` | Pre-authentication candidate count |
| `cikarim` | Extraction directory |

Each finding prints severity, CVSS, status, title, detail, class, CWE and evidence. Missing `binwalk` / `unsquashfs` / `debugfs` only skips the corresponding layer.

---

## 7. GUI tour

The application uses a unified dark console HUD (Ashwire Ember Node vector logo, top-level navigation tabs, live passive/active status indicator, `AĞI İZLE` trigger, and clock) across six top-level tabs, with global mouse text selection (`Ctrl+C`, right-click `Seçimi Kopyala` / `Seçimi Temizle` on active selections, double-click smart token selection, and full clipboard shortcuts in all text inputs).

### 7.1 DASHBOARD

Two-region layout:

- **Left — `AĞDAKİ CİHAZLAR`**: live search filter (`Filtrele: IP, MAC, hostname, üretici...`), discovered devices with `AĞ GEÇİDİ` / `YEREL` badges, and per-device `İZLE` (capture + MITM) and `KES` / `AÇ` (ARP black-hole) buttons.
- **Right — telemetry, lists & logs**:
  - Top stat cards: `CİHAZ`, `AĞ GEÇİDİ`, and `BU CİHAZ`.
  - Side-by-side `İZLEME LİSTESİ` (IDS/capture scope; `TÜMÜNÜ EKLE`, per-item remove, `BOŞALT`) and `ENGELLENEN CİHAZLAR` (active ARP black-hole entries).
  - Compact `CİHAZ DETAYI` (IP, MAC, hostname, vendor, security flags) when a device is selected.
  - Scrollable `TARAMA KAYITLARI` discovery log.

### 7.2 WARDEN

Two-region SOC layout:

- **Left**: engine telemetry summary (rules, packets, flows, alerts, `Bastırılan FP`, correlation), live search filter, severity filter chips, `FP gizle` toggle, and an interactive single-screen `TEHDİT HARİTASI` (`HOSTLAR` / `OLAYLAR` mode toggle).
- **Right**: four clickable severity cards (`KRİTİK`, `YÜKSEK`, `ORTA`, `DÜŞÜK`), `TEHDİT ALARMLARI` table, and bottom `ALARM DETAYI` drawer displaying confidence %, `IDS_EV_*` evidence pills, and 1-click SOC triage actions.
- When the IDS is idle, the panel shows `IDS pasif — 'Ağı İzle' ile ağ trafiğini analiz edin.`

### 7.3 SIPHON

Wireshark-style 3-pane packet analyzer:

- **Controls & stats**: target selection, `AĞI İZLE` / `DURDUR`, ARP spoof state (`ARP SPOOF: AKTIF` / `KAPALI`) and poisoned peer count, live `FullStats` protocol breakdown, `Kendi ARP gizle`, and editable/timestamped `PCAP KAYDET` export (`/tmp/ashwire.pcap` or `/tmp/ashwire_YYYYMMDD_HHMMSS.pcap`).
- **Filter bar**: display filter supporting `!`/`not`, `frame.len`, `domain`/`sni`/`tls.sni`/`http.host`/`dns.qry`, `tcp.flags.*`, `ip.*`, `tcp/udp.port`, `info contains`, quick protocol chips, `SAAT` / `GÖRELİ` / `DELTA` timestamp modes, and `AKIŞI TAKİP ET` stream isolation.
- **3-pane view**: top live packet list (with `↑`/`↓`/`Esc` navigation and smooth auto-scroll), bottom-left expandable PDU layer tree, and bottom-right fixed-grid Hex/ASCII dump highlighting the exact `offset..offset+length` bytes of the selected PDU layer.

### 7.4 SONAR

- **Left configuration panel**: multi-target selection from discovered hosts plus extra IP/CIDR/range input; 11 scan modes (`TCP Connect`, `TCP SYN`, `TCP SYN + Frag`, `TCP FIN`, `TCP NULL`, `TCP XMAS`, `TCP ACK`, `TCP Window`, `TCP Maimon`, `UDP`, `IP Protokol (nmap -sO)`); port presets (`Top 100`, `1-1024`, `ÖZEL`, `Tümü`); timing templates (`T0`–`T5`); expandable advanced tuning (`min-rate`/`max-rate pps`, `jitter %`, `retry`, `TTL min/max`, `decoy`, `MAC spoof`, `Fragment`, `Adaptif RTT timeout`, `Sürüm tespiti (nmap -sV)`); and `PARALEL` / `SIRALI KUYRUK` execution mode.
- **Right results panels**: per-host progress cards at top (with CVE count, max CVSS, and `KRİTİK` badges plus a live `CVE YENİLE` reload button); port results table (`PORT`, `SERVİS`, `VERSİYON`, `CVE / CVSS`, `DURUM`, `YÖNTEM`, `RTT`, `TTL`, `BANNER / BİLGİ`) with a `Yalnız CVE'li` filter; and bottom port detail drawer showing `TLS`/`güven %` badges alongside a scrollable list of all matched offline CVEs (severity, CVSS, affected range, description, and remediation). Offline rules live in `assets/cve_db.tsv` (and optional `~/.config/ashwire/cve_db.tsv` user overlay) so new CVEs can be added and reloaded without recompiling.

### 7.5 ARBITER

Unified top sub-tab bar (`BLOCKLIST`, `RATE LIMITER`, `HISTORY`) backed by a shared left `ARBITER` engine/telemetry + `HEDEF IP` selector panel:

- **`BLOCKLIST`**: switch between `SİTELER` (domain-grouped) and `IP'LER` (host-grouped) views; `DNS`, `RST`, or `İkisi` mode; configurable sinkhole address; global engine toggle; exact, `*`, `*.example.com`, and glob domain rules with mode + hit badges, per-rule `ENGELİ AÇ`, and `TÜMÜNÜ TEMİZLE`.
- **`RATE LIMITER`**: per-IP `tc`/HTB download/upload shaping with explicit `Ön-ayar (İND/YÜK)` presets (`1/0.5` through `200/100 Mbit`), custom download/upload inputs, active shaper list, and clear-all control.
- **`HISTORY`**: observed sites per device with hit count, last-seen timestamp, blocked state (`BLOKLA` / `ENGELİ AÇ`), method filter chips (`DNS`, `TLS`, `HTTP`, `QUIC`), expandable event drawer, and `GEÇMİŞİ TEMİZLE`.

### 7.6 SENTINEL

Three sub-tabs: `CAMERAS`, `LIVE`, and `AUDIT`.

- **`CAMERAS`**: left `KAMERA KEŞFİ` list with filters + `KAMERA BUL` / `İPTAL` / `BOŞALT`; right 2-column `SEÇİLİ KAMERA` detail with `CAM_EV_*` evidence pills, confidence %, `OTONOM ERİŞ`, `ZAFİYET SONDASI`, `PARMAK İZİ+ONVIF`, custom wordlist loader, `ELLE DENE`, `CANLI İZLE →` shortcut, and bottom `KEŞİF LOGU`.
- **`LIVE`**: top control bar with `1×1` / `2×2` / `3×3` grid selector, `FFMPEG` status badge, and `TÜMÜNÜ BAŞLAT` / `TÜMÜNÜ DURDUR`; camera cards with `● CANLI` / `● REC` indicators, `ODAK 1×1` (`DUVARA DÖN`), `İZLE` / `DURDUR`, `ANLIK GÖRÜNTÜ` (`snapshots/cam_<ip>.png`), and segmented MP4 recording (`KAYDET` / `KAYDI DURDUR` → `snapshots/rec_<ip>_%03d.mp4`). Up to 8 concurrent streams.
- **`AUDIT`**: autonomous 9-phase camera security audit engine (`FAZLAR`, `CANLI LOG`, `BULGULAR`, aggressiveness, pivot, fuzz, cloud, firmware image path, time window, and Markdown report generation).

---

## 8. Camera workflow (SENTINEL tab)

### 8.1 Discovery

| Method | Detail |
|---|---|
| Camera-signature TCP ports | 554, 8554, 8555, 80, 8080, 81, 88, 8000, 8081, 37777, 34567, 8899, 9000, 443, 1024, 5000 |
| RTSP probe | `OPTIONS` / `DESCRIBE`; `Server` header and `401 realm` |
| HTTP interface | `Server` header and camera signature words |
| ONVIF WS-Discovery | UDP `239.255.255.250:3702` multicast `Probe` |
| SSDP/UPnP | UDP `239.255.255.250:1900` `ssdp:all` M-SEARCH |
| mDNS/Bonjour | UDP `224.0.0.251:5353` |
| MAC OUI | Known camera vendor database |
| DNS answers | Additional host discovery (self/gateway excluded) |
| TLS certificate | Vendor traces on 443/8443 |

Evidence bits: `CAM_EV_PORT`, `CAM_EV_RTSP`, `CAM_EV_RTSP_AUTH`, `CAM_EV_HTTP`, `CAM_EV_ONVIF`, `CAM_EV_OUI`, `CAM_EV_VPORT`, `CAM_EV_TLS`; confidence is 0–100.

Self IPs, gateway, network/broadcast, multicast and link-local addresses are excluded from every host-collection point. Limits: `CAM_MAX_HOSTS=1024`, `CAM_MAX_WORKERS=32`. Scans run asynchronously and can be cancelled with `İPTAL`.

### 8.2 Fingerprint and vulnerability probes

- Vendor device-info endpoints (model / firmware / serial).
- Hikvision ISAPI auth-token and user-list leaks.
- Dahua RPC2 login bypass attempt.
- Xiongmai default backdoor account and anonymous device-info.
- ONVIF `GetDeviceInformation`, `GetProfiles`, `GetStreamUri`; identity via WS-UsernameToken (PasswordDigest), HTTP Basic, HTTP Digest, and unauthenticated.

Results are stored as `CAM_VULN_*` flags and shown as `BULUNAN ZAFİYETLER` in the detail panel.

### 8.3 Access

1. RTSP path discovery.
2. Anonymous stream attempt.
3. Up to 96 default credential candidates.
4. Manual username/password via `ELLE DENE`.

All network work runs in one background worker thread; the GUI stays responsive. On success the working stream URL (`found_url`) is stored on the camera entry.

### 8.4 Live view, snapshot and recording

- Hidden `ffmpeg` subprocess per stream, decoded into a raylib texture on the render thread.
- Low-latency flags, fixed decode size, fps limit.
- Up to 8 streams (`VS_MAX_STREAMS=8`), `1×1` / `2×2` / `3×3` grid selector, `ODAK 1×1` focus mode, and automatic reconnect.
- `ANLIK GÖRÜNTÜ` tries the live stream first, then the HTTP snapshot endpoint; output `snapshots/cam_<ip>.png`.
- `KAYDET` / `KAYDI DURDUR` records segmented 60 s MP4 clips to `snapshots/rec_<ip>_%03d.mp4` (`● REC` indicator on the card).
- Decode mode used by the GUI is software decode (`VS_DECODE_SOFT`).

---

## 9. Project layout

Key files (not an exhaustive tree):

```text
ashwire/
├── CMakeLists.txt
├── README.md
├── assets/
│   ├── cve_db.tsv                   # SONAR offline CVE/CVSS matching table
│   └── fonts/Roboto-Regular.ttf
├── brand/                           # Ashwire vector/PNG logos and window icons
├── lib/raygui.h
├── include/
│   ├── gui.h
│   ├── core/{platform.h,utils.h}
│   ├── network/{arp_scanner,arp_block,siphon,warden,
│   │            filter_engine,raw_inject,quic_sni,arbiter,arbiter_ratelimit}.h
│   ├── sonar/{sonar,service_probe,cve_db}.h
│   └── sentinel/{sentinel,sentinel_net,sentinel_discovery,
│                 sentinel_vuln,sentinel_access,sentinel_video}.h
└── src/
    ├── main.c
    ├── core/{platform.c,utils.c}
    ├── gui/{gui_app,gui_dashboard,gui_warden,gui_siphon,gui_sonar,
    │        gui_arbiter,gui_sentinel,gui_scope,gui_widgets}.c
    ├── gui/gui_internal.h
    ├── network/{arp_scanner,arp_block,siphon,warden,
    │            filter_engine,raw_inject,quic_sni,arbiter,arbiter_ratelimit}.c
    ├── sonar/{sonar,service_probe,cve_db}.c
    └── sentinel/{sentinel_core,sentinel_net,sentinel_discovery,sentinel_vuln,
                  sentinel_access,sentinel_video,sentinel_fw,sentinel_proto,
                  sentinel_fuzz,sentinel_exploit}.c
```

Module dependency map (direct, file-level):

| Module | Responsibility | Main dependencies |
|---|---|---|
| `core/platform.c` | Threads, mutexes, interfaces, process helpers | libc, pthread |
| `core/utils.c` | Dynamic arrays, string/IP/time helpers | libc |
| `network/arp_scanner.c` | Discovery and classification | platform, utils |
| `network/siphon.c` | Capture, dissection, `PacketRecord`, pcap writer | platform, utils, quic_sni |
| `network/filter_engine.c` | Display-filter parser/evaluator | siphon |
| `network/warden.c` | Signatures, flow/host state, scoring | siphon, platform |
| `network/raw_inject.c` | Raw Ethernet/IP/UDP/TCP/ICMP frames | platform |
| `network/arp_block.c` | ARP black-hole | raw_inject, platform |
| `network/arbiter.c` | Rules, injection, iptables, observations | siphon, raw_inject, platform |
| `network/arbiter_ratelimit.c` | Per-IP bandwidth shaping (`tc`/HTB) | platform, iproute2 |
| `sonar/sonar.c` | Raw & connect port/protocol scanning, timing, evasion | platform, utils, service_probe, cve_db |
| `sonar/cve_db.c` | Offline TSV CVE/CVSS rule loader, semver range evaluator & matcher | platform |
| `gui/gui_widgets.c` | Shared UI components, global mouse text selection, clipboard & context menus | raylib, raygui |
| `gui/gui_*.c` | Rendering and UI actions for all 6 tabs | gui_widgets, gui_internal, all engines |
| `sentinel/sentinel_core.c` | Autonomous 9-phase `AUDIT` orchestrator | sentinel_* |
| `sentinel/sentinel_discovery.c` | Camera discovery and exclusion | sentinel_net, platform |
| `sentinel/sentinel_vuln.c` | Fingerprint, probes, credential DB | sentinel_net |
| `sentinel/sentinel_access.c` | RTSP/HTTP access worker | sentinel_net, sentinel_vuln |
| `sentinel/sentinel_video.c` | ffmpeg → RGB frames → texture & MP4 recording | platform, ffmpeg |
| `sentinel/sentinel_fw.c` | Firmware unpack/analysis | platform, sentinel_net |
| `sentinel/sentinel_{proto,fuzz,exploit}.c` | Protocol logic, fuzzing and exploit audit phases | sentinel_net, platform |

---

## 10. Limits and operational notes

- **Raw SONAR modes need root/`CAP_NET_RAW`.** `TCP SYN`, `FIN`, `NULL`, `XMAS`, `ACK`, `Window`, `Maimon`, `UDP`, and `IP Protokol (nmap -sO)` craft raw packets; without privileges, use `TCP Connect`.
- **ARBITER needs an in-path position.** Without the ARP spoof/MITM started by `İZLE` or `AĞI İZLE`, only the local host's own traffic can be enforced through `INPUT`/`OUTPUT`.
- **ARP black-hole is not a MITM.** It does not forward traffic; it only poisons ARP entries. Removal restores connectivity, and ARP entries also age out on their own.
- **IDS needs a non-empty watchlist.** This applies to both GUI and headless mode. Empty scope means zero processed packets.
- **Camera view & recording require ffmpeg and an access result.** Decode is software-only in the GUI (`VS_DECODE_SOFT`). Camera success depends on vendor, firmware, hardening, credentials and network segmentation.
- **Firmware analysis is not decryption.** Encrypted/high-entropy images are reported as encrypted; the tool does not break encryption.
- **Non-root mode is limited.** Capture falls back to `procfs`, and raw injection, raw SONAR modes, ARP black-hole, ARBITER and iptables are unavailable.
- **No automated test suite.** Build and runtime verification are manual (sections 5.3 and 6.4).
- **Warnings are expected.** The current GCC build emits warnings but is not built with `-Werror`.

---

## 11. Legal

Ashwire is intended for education and authorized security testing only. Using it against networks or devices you do not own, or do not have explicit permission to test, may be illegal. The user is solely responsible for compliance with applicable law and for any consequences of use.
