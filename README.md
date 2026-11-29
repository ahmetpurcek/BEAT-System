# BEAT System

**Linux LAN security console — discovery, capture, IDS, active response, and IP-camera assessment in one window.**

BEAT System is a C11 desktop application built on Raylib/raygui. It watches a LAN segment, turns one packet/device pipeline into several views (packet list, alerts, per-site observations), and can act on the network through raw packet injection and iptables.

The user interface is in Turkish. UI labels are quoted in this document exactly as they appear on screen.

> **Authorized use only.** Use BEAT only on networks and devices you own or have explicit permission to test. See [Legal](#11-legal).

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

BEAT is not a collection of unrelated scripts. The same `PacketRecord` produced by the capture layer feeds the packet viewer, the IDS and the site-blocking engine. Device discovery feeds the watchlist, which in turn bounds what the IDS and the capture session will process.

| Stage | Engine | Result |
|---|---|---|
| 1. Discovery | `arp_scanner` | Devices on the local segment, with vendor/hostname and device class |
| 2. Scope | `gui_scope` → `ids_scope_set()` / `site_block_set_scope()` | Watchlist (`İZLEME LİSTESİ`) used by capture and IDS |
| 3. Visibility | `network_monitor` + `filter_engine` | Dissected packets, PDU/hex view, display filter, `.pcap` export |
| 4. Detection | `network_ids` | Signature and behavioural alerts with severity, score, confidence and evidence bits |
| 5. Response | `arp_block`, `site_block` + `raw_inject` | ARP black-hole, DNS sinkhole / TCP RST / ICMP, iptables `BEAT_SB` |

A separate camera line runs beside the IDS pipeline:

```
arp_scanner ──► İZLEME LİSTESİ (scope) ──► network_monitor ──► filter_engine ──► Paket İzleme
                                              │
                                              ├──► network_ids ──► Alarm Merkezi / headless JSONL
                                              └──► site_block ──► raw_inject + iptables BEAT_SB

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
| Site blocking | The GUI mirrors the watchlist into the site-block scope. An empty scope means "all observed devices". |
| ARP black-hole | Independent; triggered per device with `KES` / `AÇ`. |
| Port scanner | Independent; target is selected manually. |
| Camera line | Independent; it does not read the watchlist. |

### 1.2 Enforcement position

BEAT is not an inline gateway. To act on another device's traffic it must first be in path:

- `İZLE` on a device starts two-way ARP spoofing and full-MITM partner poisoning, so traffic between that device and the rest of the LAN passes through the host.
- `AĞI İZLE` starts gateway-level spoofing for the devices in the watchlist.

Without that position, the reactive DNS/RST/ICMP engines cannot see the victim's packets. The iptables chain is also attached to `INPUT` and `OUTPUT`, so rules can always affect the local host's own traffic.

---

## 2. Features

| Area | What is available |
|---|---|
| **Device discovery** | Raw ARP sweep combined with `/proc/net/arp` and `ip neigh`; hostname/vendor lookup; device classification (router, computer, phone, IoT); automatic background scan every 15 s |
| **Watchlist** | `İZLEME LİSTESİ` panel; `TÜMÜNÜ EKLE`, per-device add/remove; drives IDS scope and mirrors into site blocking |
| **Live capture** | `libpcap` capture with a limited `procfs` fallback when permissions are missing; L2–L7 dissection; DNS qname, TLS SNI, HTTP `Host` and QUIC SNI written to `app_domain` |
| **Packet viewer** | Live packet list, Wireshark-style display filter, PDU layer tree, frame hex dump, own-ARP hiding, `.pcap` recording to `/tmp/beat_system.pcap` |
| **Display filter** | Subset of Wireshark syntax, e.g. `ip.addr == 192.168.1.10 && tcp.port == 443`, `dns`, `info contains GET` |
| **IDS** | 20 payload signatures plus stateful behavioural detectors: ARP spoof/MITM, fast and slow port scans, SSH brute force, floods, DNS tunnel/DGA, malware/exploit indicators. Alerts carry severity, score, confidence and evidence bits; duplicate alerts are suppressed |
| **ARP black-hole** | Two-way forged ARP replies cut a device's path to the gateway (`KES`); correct replies restore it (`AÇ`). This is not a MITM and does not forward traffic |
| **Site blocking** | Per `(device IP, domain)` rules with exact, subdomain, `*.domain`, glob and `*` forms; DNS sinkhole, TCP RST, or both; ICMP `port unreachable` for QUIC; deterministic iptables `BEAT_SB` chain in `FORWARD`, `INPUT` and `OUTPUT` |
| **Site observations** | `ZIYARETLER` ledger shows which device contacted which domain, hit count, last-seen time and whether an active rule matches |
| **QUIC SNI** | OpenSSL-based SNI extraction from QUIC Initial packets (UDP/443), used by the dissector and by site rules |
| **Port scanner** | Target from the discovered device list; `Top Portlar`, `1 - 1024`, `1 - 10000` and `Tam (65535)` ranges; TCP connect scans from the GUI; results show open/filtered, service, product/version, vulnerability count (expandable), TLS badge and RTT |
| **Headless IDS** | GUI-less IDS with stdout output, JSONL export, duration limit and FP-suppression counters (SIEM / FP measurement) |
| **Firmware analysis** | Offline image analysis: container/filesystem detection, extraction, SHA-256, `crypt(3)` hash checks, secret/unsafe-call/pre-auth scanning, findings with severity, CVSS, CWE and evidence |
| **Camera discovery** | ARP/UDP knock plus camera-signature TCP ports, RTSP `OPTIONS`/`DESCRIBE`, HTTP signatures, ONVIF WS-Discovery, SSDP/UPnP, mDNS, MAC OUI and TLS certificate probing; evidence bitmask and 0–100 confidence score |
| **Camera fingerprint / vulnerability probes** | Hikvision ISAPI, Dahua RPC2, Xiongmai backdoor and anonymous device-info probes; ONVIF `GetDeviceInformation` / `GetProfiles` / `GetStreamUri` with WS-UsernameToken, Basic and Digest fallback |
| **Camera access** | RTSP path discovery, anonymous stream attempt, 96-entry default credential set, manual username/password; runs in a single background worker thread |
| **In-app camera view** | Hidden `ffmpeg` subprocess decoded into a raylib texture; up to 8 streams, automatic reconnect, snapshot to `snapshots/cam_<ip>.png`; no external player or browser |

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
| `ffmpeg` | `ffmpeg` | Camera live view, snapshot | Discovery/access still work; `İZLE` reports that ffmpeg is unavailable |
| `iptables` | `iptables` | `BEAT_SB` kernel DROP layer | DNS/RST/ICMP injection still works; kernel layer is disabled |
| `ip` | `iproute2` | Default route and neighbour table | Interface/gateway autodetection may be incomplete |
| `xhost` | `x11-xserver-utils` | Giving root access to the X11 display | Only needed when launching the GUI with `sudo` |
| `binwalk`, `unsquashfs`, `debugfs` | `binwalk`, `squashfs-tools`, `e2fsprogs` | Firmware extraction layers | That layer is skipped and reported as such |

`tar`, `gzip` and `cpio` are used directly by the firmware path and are normally present in the base system.

### 3.3 Verified build environment

The commands in this README were verified with a clean out-of-tree build on:

| Item | Version |
|---|---|
| Distribution | Kali GNU/Linux Rolling |
| Kernel | `7.2.15+kali-amd64` |
| Compiler | GCC 16.2.0 |
| CMake | 4.3.4 |
| pkg-config | 2.5.1 |
| raylib | 6.2.0 (`libraylib-dev 6.2+ds-1`) |
| GLFW | 3.5.1 |
| libpcap | 1.11.0 |
| OpenSSL | 3.6.5 |
| libcrypt | 1:4.5.2 |

Other versions may work, but they are not verified by this document.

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
-- iptables bulundu: /usr/sbin/iptables (site karartma BEAT_SB zinciri)
-- ip bulundu: /usr/sbin/ip (ip route / ip neigh)
-- Platform: Linux
-- Derleyici: /usr/bin/cc
```

The build messages are Turkish because they come from the project's `CMakeLists.txt`.

The binary is written to:

```text
build/beat_system
```

### 5.3 Verify the build

```bash
test -x build/beat_system && echo "binary: OK"
file build/beat_system
ldd build/beat_system | grep -E 'raylib|glfw|pcap|ssl|crypto|crypt'
./build/beat_system --headless --help
```

The last command prints the headless/firmware usage and exits successfully. Note that `--help` is only handled in headless mode; `./build/beat_system --help` without `--headless` starts the GUI.

### 5.4 Clean and out-of-tree rebuild

A reproducible check that does not touch the existing `build/` directory:

```bash
rm -rf /tmp/beat-build
cmake -S . -B /tmp/beat-build -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/beat-build -j"$(nproc)"
file /tmp/beat-build/beat_system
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
./build/beat_system
```

Device discovery starts automatically (background scan every 15 seconds). The font is resolved relative to the executable directory and the project root, so running from `build/` works.

### 6.2 Root vs. non-root

The full feature set needs root:

| Capability | Needs root | Reason |
|---|---|---|
| Live capture | Yes (unless `CAP_NET_RAW` is granted) | `AF_PACKET` / libpcap |
| ARP black-hole | Yes | Raw ARP frame injection |
| Site blocking | Yes | Raw injection + `iptables` |
| Camera discovery | No | TCP/RTSP/HTTP/ONVIF/SSDP/mDNS; ARP phase uses a UDP knock and the neighbour table |
| Port scanner (GUI) | No | TCP connect |
| Camera live view | No | `ffmpeg` subprocess |

Run with root and X11 access:

```bash
xhost +local:root
sudo -E ./build/beat_system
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
sudo ./build/beat_system --headless [OPTIONS]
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
sudo ./build/beat_system --headless \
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
./build/beat_system --sentinel-fw /path/to/firmware.bin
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

The application has six top-level tabs.

### 7.1 Kontrol Paneli

- `AĞDAKİ CİHAZLAR`: discovered devices, gateway and local host.
- Per-device actions: `KES` / `AÇ` (ARP black-hole), `İZLE` (capture + MITM), `İzleme Listesine Ekle`.
- `CİHAZ DETAYI`: IP, MAC, hostname, vendor and `GÜVENLİK BAYRAKLARI`.
- `İZLEME LİSTESİ`: the IDS/capture scope; `TÜMÜNÜ EKLE`, remove, `BOŞALT`.
- `ENGELLENEN CİHAZLAR`: devices currently cut off by the ARP engine.
- `TARAMA KAYITLARI`: discovery log.

### 7.2 Alarm Merkezi

- Counters for rules, packets, flows and total alerts.
- Severity filters: `TÜMÜ`, `KRİTİK`, `YÜKSEK`, `ORTA`, `DÜŞÜK`; `TEMİZLE`.
- `TEHDİT ALARMLARI` list with score, rule and flow identifiers.
- When the IDS is idle, the panel shows `IDS pasif — 'Ağı İzle' ile ağ trafiğini analiz edin.`

### 7.3 Paket İzleme

- Live packet list, target selection, `AĞI İZLE` / `DURDUR`.
- ARP spoof state (`ARP SPOOF: AKTIF` / `KAPALI`) and the number of poisoned gateway peers.
- `Filtre:` display-filter box with validation feedback.
- PDU layer tree and `Frame Hex Dump`.
- `Kendi ARP trafiğini gizle`.
- `PCAP Kaydet` writes to `/tmp/beat_system.pcap`.

### 7.4 Port Tarayıcı

- Pick a discovered device as the target.
- Ranges: `Top Portlar`, `1 - 1024`, `1 - 10000`, `Tam (65535)`.
- `Tarama Başlat`.
- Result columns: `Port`, `Durum`, `Servis`, `Ürün/Versiyon`, `Vuln`, `SSL`, `RTT`. Clicking a row with a vulnerability count expands the notes.

The GUI launches TCP connect scans. The scanner core contains additional raw scan modes, but they are not exposed by the current interface (see [Limits](#10-limits-and-operational-notes)).

### 7.5 Site Karartma

- Two views: `KARARTMA` (rules) and `ZIYARETLER` (`ZIYARET EDILEN SITELER`).
- `Mod:` `DNS`, `RST` or `Ikisi`; `Sinkhole:` address field; global `ACIK` toggle.
- Rules are per device IP and domain, including `*`, `*.example.com` and glob forms.
- `ENGELI AC` removes a rule and its kernel drops.
- Observation rows show hit count, last-seen time and a blocked flag.

### 7.6 SENTINEL

Two sub-tabs: `Kameralar` and `İzleme`.

- `Kameralar`: left list, right detail panel. `KAMERA BUL`, `BOŞALT`.
- Detail actions: `OTONOM ERİŞ`, `ZAFİYET SONDASI`, `PARMAK İZİ+ONVIF`, `ELLE DENE`, `LİSTEDEN ÇIKAR`.
- Evidence/confidence is shown per camera (e.g. `güven: 72%`).
- `İzleme`: camera cards with `İZLE` / `DURDUR` and `ANLIK GÖRÜNTÜ`.
- `İZLE` requires an existing access result (`found_url`); run autonomous or manual access first. Up to 8 streams can be open. Snapshots are written to `snapshots/cam_<ip>.png`.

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

### 8.4 Live view and snapshot

- Hidden `ffmpeg` subprocess per stream, decoded into a raylib texture on the render thread.
- Low-latency flags, fixed decode size, fps limit.
- Up to 8 streams (`VS_MAX_STREAMS=8`), automatic reconnect.
- `ANLIK GÖRÜNTÜ` tries the live stream first, then the HTTP snapshot endpoint; output `snapshots/cam_<ip>.png`.
- Decode mode used by the GUI is software decode (`VS_DECODE_SOFT`).

---

## 9. Project layout

Key files (not an exhaustive tree):

```text
BEAT-System/
├── CMakeLists.txt
├── README.md
├── assets/fonts/Roboto-Regular.ttf
├── lib/raygui.h
├── include/
│   ├── gui.h
│   ├── core/{platform.h,utils.h}
│   ├── network/{arp_scanner,arp_block,network_monitor,network_ids,
│   │            filter_engine,raw_inject,quic_sni,site_block}.h
│   ├── portscan/port_scanner.h
│   └── sentinel/{sentinel,sentinel_net,sentinel_discovery,
│                 sentinel_vuln,sentinel_access,sentinel_video}.h
└── src/
    ├── main.c
    ├── core/{platform.c,utils.c}
    ├── gui/{gui_app,gui_dashboard,gui_alarms,gui_packets,gui_portscan,
    │        gui_siteblock,gui_sentinel,gui_scope,gui_widgets}.c
    ├── gui/gui_internal.h
    ├── network/{arp_scanner,arp_block,network_monitor,network_ids,
    │            filter_engine,raw_inject,quic_sni,site_block}.c
    ├── portscan/port_scanner.c
    └── sentinel/{sentinel_net,sentinel_discovery,sentinel_vuln,
                  sentinel_access,sentinel_video,sentinel_fw}.c
```

Module dependency map (direct, file-level):

| Module | Responsibility | Main dependencies |
|---|---|---|
| `core/platform.c` | Threads, mutexes, interfaces, process helpers | libc, pthread |
| `core/utils.c` | Dynamic arrays, string/IP/time helpers | libc |
| `network/arp_scanner.c` | Discovery and classification | platform, utils |
| `network/network_monitor.c` | Capture, dissection, `PacketRecord`, pcap writer | platform, utils, quic_sni |
| `network/filter_engine.c` | Display-filter parser/evaluator | network_monitor |
| `network/network_ids.c` | Signatures, flow/host state, scoring | network_monitor, platform |
| `network/raw_inject.c` | Raw Ethernet/IP/UDP/TCP/ICMP frames | platform |
| `network/arp_block.c` | ARP black-hole | raw_inject, platform |
| `network/site_block.c` | Rules, injection, iptables, observations | network_monitor, raw_inject, platform |
| `portscan/port_scanner.c` | Port/service/version probes | platform, utils |
| `gui/gui_*.c` | Rendering and UI actions | gui_widgets, gui_internal, all engines |
| `sentinel/sentinel_discovery.c` | Camera discovery and exclusion | sentinel_net, platform |
| `sentinel/sentinel_vuln.c` | Fingerprint, probes, credential DB | sentinel_net |
| `sentinel/sentinel_access.c` | RTSP/HTTP access worker | sentinel_net, sentinel_vuln |
| `sentinel/sentinel_video.c` | ffmpeg → RGB frames → texture | platform, ffmpeg |
| `sentinel/sentinel_fw.c` | Firmware unpack/analysis | platform, sentinel_net |

The file-level dependency map was cross-checked against the generated repository graph in `graphify-out/graph.json` (52 files, 1,115 nodes, 3,647 edges; graph built from commit `27f0f08d`).

---

## 10. Limits and operational notes

- **GUI port scanner is connect-only.** `port_scanner.c` contains raw scan modes, but the current GUI always calls the TCP connect path. Do not expect SYN/FIN/Xmas/UDP/idle scans from the interface.
- **Site blocking needs an in-path position.** Without the ARP spoof/MITM started by `İZLE` or `AĞI İZLE`, only the local host's own traffic can be enforced through `INPUT`/`OUTPUT`.
- **ARP black-hole is not a MITM.** It does not forward traffic; it only poisons ARP entries. Removal restores connectivity, and ARP entries also age out on their own.
- **IDS needs a non-empty watchlist.** This applies to both GUI and headless mode. Empty scope means zero processed packets.
- **Camera view requires ffmpeg and an access result.** The watch grid offers live view and snapshot only; recording code exists in the video module but is not exposed by the current UI. Decode is software-only in the GUI. Camera success depends on vendor, firmware, hardening, credentials and network segmentation.
- **Firmware analysis is not decryption.** Encrypted/high-entropy images are reported as encrypted; the tool does not break encryption.
- **Non-root mode is limited.** Capture falls back to `procfs`, and raw injection, ARP black-hole, site blocking and iptables are unavailable.
- **No automated test suite.** Build and runtime verification are manual (sections 5.3 and 6.4).
- **Warnings are expected.** The current GCC build emits warnings but is not built with `-Werror`.

---

## 11. Legal

BEAT System is intended for education and authorized security testing only. Using it against networks or devices you do not own, or do not have explicit permission to test, may be illegal. The user is solely responsible for compliance with applicable law and for any consequences of use.
