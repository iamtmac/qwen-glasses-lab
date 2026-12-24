# qwen-glasses-lab

[English](README.md) | [简体中文](README.zh-CN.md)

[![CI](https://github.com/iamtmac/qwen-glasses-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/iamtmac/qwen-glasses-lab/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Local read-only interoperability and sync toolkit for **Qwen AI Glasses G1** (macOS-first, MIT License).

`qwen-glasses-lab` lets you pull photos, videos, and 16 kHz mono recordings directly from your own glasses without rooting an Android phone, flashing device firmware, or routing data through cloud APIs. It combines a native macOS `CoreBluetooth` (`LE L2CAP CoC`, `PSM 130`) bridge, GCSP V1/V2 protocol codecs, read-only LAN WebDAV / BLE audio / ADB sync pipelines, and a deterministic client-side wake-word dispatcher.

---

## Architecture & Key Capabilities

### 1. Three Read-Only Local Sync Paths

- **BLE L2CAP + LAN STA WebDAV (`sta_sync_orchestrator.py`, `webfs_readonly_client.py`)**
  - Uses the native Swift bridge (`swift_bridge/GlassesBleBridge.swift`) to scan for AIS service `0000FEB3-0000-1000-8000-00805F9B34FB` (Alibaba manufacturer CID `0x01A8`) and open `LE L2CAP CoC` on fixed `PSM 130`.
  - Sends a whitelisted GCSP V1 `SET_WIFI` (`ns=6, cmd=0x02`) CBOR `WifiConnectRequest` so the glasses join your local Wi-Fi network and return their LAN IP and `genie_webfs` port.
  - Runs `WebFSReadOnlyClient` (`PROPFIND` + streaming `GET`) against `/DCIM/AliCamera` over plain HTTP (`dav`) or a local OpenSSL TLS-PSK tunnel (`davs:8443`), with SHA-256 + ETag incremental deduplication via `SyncCursorStore`.
  - Includes layered macOS Bluetooth/TCC diagnostics (`parse_sta_wake_events`), automatic signed `.app` bundle resolution (`resolve_ble_bridge_path`), and an opt-in isolated `0600` Wi-Fi credential store (`WifiCredentialStore`).
- **Phone-Free BLE Long-Recording Sync (`ble_record_sync.py`, `opus_decoder.py`)**
  - Connects directly to the glasses over L2CAP `PSM 130` (`--session` mode) without an Android phone or ADB.
  - Implements the `LONG_RECORD_PLUS` (`ns=42 / 0x2A`) and `LONG_RECORD` (`ns=22 / 0x16`) pull state machine (`IMPORT_INFO`, `QUERY_ALL`, `PULL_LOCAL`, `START`/`STOP` acknowledgements).
  - Reassembles out-of-order `ch=7` (`LISTEN_RECORD_RTP`) packets (`6B RTPData` + `16B RecordPlusRtpHeader`), splits bundled frames (`split_opus_packet`), decodes Opus via system `libopus` (`ctypes`), writes standard 16 kHz / 16-bit PCM `.wav` files, and tracks completed `taskLinkId` entries idempotently.
- **Wireless ADB Read-Only Archive (`adb_media_sync.py`)**
  - Companion CLI (`python -m qwen_glasses_lab.adb_media_sync`) for pulling photos, videos, and 16 kHz `final.wav` recordings from the Android app's external storage (`/sdcard/Android/data/com.alibaba.wow/files/{DCIM,ai_record}`).
  - Uses `SyncCursorStore` (`mtime` + `size` + SHA-256) with `--dry-run`, `--limit`, and `--json` reporting.

### 2. Protocol, Crypto & Packet Inspection

- **`gcsp_protocol.py`**: GCSP V1 (3-byte header with 12-bit PDU length) and GCSP V2 (7-byte `0x7F` header with XOR checksum and CRC16-CCITT), 5-byte `AISCommandHeader`, built-in RFC 8949 CBOR encoder/decoder (including indefinite-length arrays and maps), BLE manufacturer advertisement parser, HMAC-SHA256 local authentication (`0x14`–`0x17`), and HKDF-SHA256 key derivation (`"gma"` AES-128 and `"file_sync"` WebFS TLS-PSK).
- **`btsnoop_parser.py`**: RFC 1761 `btsnoop_hci.log` parser (plus extraction from `adb bugreport` zip archives) with HCI ACL and LE-CoC K-frame SDU reassembly for `PSM 130` verification.

### 3. Client-Side Custom Wake-Word Engine

- **`wake_word.py` & `config.py`**: Deterministic, zero-token wake-word detection (`detect_wake_word`, `filter_wake_word_commands`) over transcript streams with longest-match-first ordering and ASCII word-boundary checks.
- **`WakeWordDispatcher`**: Thread-safe runtime loop with configurable debounce/echo cooldown (`cooldown_seconds`, default `3.0` s), immediate ack-only reply when no command follows, pluggable `command_handler` routing with error isolation, and optional non-blocking macOS `/usr/bin/say` TTS playback (`speak_local_tts`).
- *Hardware boundary*: The glasses' on-chip DSP offline wake word is stored in read-only firmware and is not modified. Custom wake words operate on the host transcript stream.

---

## Fail-Closed Safety Guardrails

All outbound protocol and transfer paths default to deny unless explicitly whitelisted:

- **Dual-Layer BLE Command Whitelist (`safety_guard.py` + `GlassesBleBridge.swift`)**
  - Both Python frame builders and the Swift bridge enforce the same **28** whitelisted `(namespace, command_id)` pairs.
  - Explicitly blocks `OTA` (`ns=18`), `SHUTDOWN` (`ns=21`), `FACTORY_TEST` (`ns=28`), high-risk `GMA` OTA/system IDs (`0x22`–`0x26`, `0x2F`, `0x50`–`0x55`), and `DELETE_LOCAL` (`0x08`) on both `ns=22` and `ns=42`. Unlisted commands raise `UnsafeCommandBlockedError` / `BleGuardError`.
- **WebDAV Read-Only Lock (`webfs_readonly_client.py`)**
  - Permits only `PROPFIND`, `GET`, `HEAD`, and `OPTIONS`. Any mutating method (`PUT`, `DELETE`, `POST`, `MKCOL`, `MOVE`, `COPY`, `PROPPATCH`, etc.) raises `WriteOperationForbiddenError` before sending a request.
- **ADB Read-Only Lock (`adb_media_sync.py`)**
  - Restricts `adb shell` commands to `ls`, `stat`, `find`, `wc`, and `echo`, blocks destructive tokens (`rm`, `mv`, `cp`, `dd`, `mkdir`, `chmod`, `pm`, `reboot`, etc.) and output redirection (`>`, `>>`), and omits any `push` or write API on `AdbClient` (`AdbReadOnlyViolation`).
- **Credential Isolation (`config.py`, `wifi_credentials.py`)**
  - `GlassesKitConfig` forces `readonly_enforced = True` and never persists Wi-Fi passwords or `bleKey`.
  - Wi-Fi passwords are passed in memory per call by default. If you opt in to credential reuse via `WifiCredentialStore`, secrets are isolated in a separate `0600` JSON file and omitted from `summary()`.

---

## Repository Layout

```text
qwen-glasses-lab/
├── README.md                                  # English overview & quick start
├── README.zh-CN.md                            # Chinese overview (简体中文)
├── LICENSE                                    # MIT License
├── pyproject.toml                             # Python packaging metadata
├── .github/workflows/ci.yml                   # GitHub Actions CI (Ubuntu matrix + macOS Swift check)
├── docs/
│   ├── OPEN_SOURCE_USER_MANUAL.md             # User manual, config schema & troubleshooting (Chinese)
│   └── PRODUCT_BLUEPRINT.md                   # Architecture blueprint & roadmap (Chinese)
├── src/qwen_glasses_lab/
│   ├── __init__.py                            # Public API exports
│   ├── config.py                              # JSON + environment variable config model
│   ├── safety_guard.py                        # Fail-closed BLE whitelist & WebDAV read-only lock
│   ├── gcsp_protocol.py                       # GCSP V1/V2 framing, CRC16-CCITT, CBOR, HMAC/HKDF
│   ├── sta_sync_orchestrator.py               # BLE STA wake-up + WebDAV incremental sync
│   ├── webfs_readonly_client.py               # Read-only WebDAV client, TLS-PSK tunnel & cursor store
│   ├── ble_record_sync.py                     # Phone-free BLE long-recording sync (ns=0x2A / ch=7)
│   ├── opus_decoder.py                        # RTP/RecordPlus unpacker & native libopus ctypes decoder
│   ├── wifi_credentials.py                    # Opt-in 0600 multi-SSID Wi-Fi credential store
│   ├── adb_media_sync.py                      # Wireless ADB read-only archive CLI & client
│   ├── btsnoop_parser.py                      # Android btsnoop_hci.log & LE-CoC K-frame parser
│   └── wake_word.py                           # Client-side custom wake-word matcher & dispatcher
├── swift_bridge/
│   ├── GlassesBleBridge.swift                 # macOS CoreBluetooth + L2CAP PSM 130 bridge
│   └── Info.plist                             # macOS Bluetooth & Local Network usage descriptions
└── tests/
    ├── test_protocol_and_guards.py            # Protocol, crypto, safety guards, WebDAV/ADB & wake-word tests
    └── test_ble_record_sync.py                # BLE recording assembly, libopus, 0600 store & diagnostics tests
```

---

## Installation & Quick Start

### Requirements

- **Python**: `>= 3.10` (runtime dependencies: `cryptography>=41.0.0`, `httpx>=0.25.0`)
- **macOS host (for live BLE hardware sync)**: macOS 13+ with Xcode Command Line Tools (`xcrun swiftc`)
- **Optional**: `libopus` for BLE long-recording Opus decoding (`brew install opus` on macOS, `sudo apt-get install libopus0` on Debian/Ubuntu)
- **Optional**: Android Platform-Tools (`adb`) for the wireless ADB companion sync path

### 1. Install the Python Package

```bash
git clone https://github.com/iamtmac/qwen-glasses-lab.git
cd qwen-glasses-lab
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

### 2. Build the macOS Native BLE Bridge

```bash
cd swift_bridge
mkdir -p GlassesBLEBridge.app/Contents/MacOS
xcrun swiftc -O GlassesBleBridge.swift \
  -framework CoreBluetooth -framework CryptoKit -framework Security \
  -o GlassesBLEBridge.app/Contents/MacOS/glasses-ble-bridge
cp Info.plist GlassesBLEBridge.app/Contents/Info.plist
cp GlassesBLEBridge.app/Contents/MacOS/glasses-ble-bridge ./glasses-ble-bridge
codesign --force --deep --sign - --identifier com.open.qwen-glasses-lab.ble-bridge GlassesBLEBridge.app

# Offline whitelist self-check (does not scan Bluetooth)
./glasses-ble-bridge --check-spec
```

### 3. Sync Media or Recordings

> **Bluetooth tip**: Make sure the glasses are powered on near your Mac and temporarily toggle Bluetooth off on the paired phone for ~20 seconds (no need to unpair) so the glasses advertise over BLE.

**BLE STA + LAN WebDAV media sync:**

```python
import getpass
from pathlib import Path
from qwen_glasses_lab import GlassesKitConfig, sync_via_ble_sta

cfg = GlassesKitConfig.load(Path("glasses_config.json"))
wifi_password = getpass.getpass("LAN Wi-Fi password (used in memory only): ")

summary = sync_via_ble_sta(
    cfg,
    ssid=cfg.preferred_ssid or "Your-Office-5G",
    password=wifi_password,
)
print("ok:", summary.ok, "downloaded:", len(summary.downloaded), "skipped:", len(summary.skipped))
```

**Phone-free BLE 16 kHz long-recording sync (requires `libopus`):**

```python
from pathlib import Path
from qwen_glasses_lab import GlassesKitConfig, sync_records_via_ble

cfg = GlassesKitConfig.load(Path("glasses_config.json"))
summary = sync_records_via_ble(cfg, limit=20)
print("ok:", summary.ok, "wavs:", summary.downloaded, "skipped:", len(summary.skipped))
```

**Wireless ADB read-only sync (optional fallback):**

```bash
adb connect <phone-lan-ip>:<wireless-debug-port>
python -m qwen_glasses_lab.adb_media_sync --dry-run --limit 10
python -m qwen_glasses_lab.adb_media_sync --limit 20
```

**Client-side custom wake-word dispatcher:**

```python
from qwen_glasses_lab import WakeWordConfig, WakeWordDispatcher

cfg = WakeWordConfig(wake_words=["Jarvis", "Assistant"], cooldown_seconds=3.0)
dispatcher = WakeWordDispatcher(
    cfg,
    command_handler=lambda m: f"Handled: {m.command_text}",
)

print(dispatcher.handle_transcript("Jarvis"))
print(dispatcher.handle_transcript("Jarvis, summarize the whiteboard photo"))
```

---

## Running Tests

Install `pytest` into your environment and run the offline test suite (no physical glasses required):

```bash
pip install -e . pytest
pytest -v
```

- **24 offline unit tests** cover GCSP V1/V2 codecs, CBOR, HMAC/HKDF derivation, fail-closed BLE/WebDAV/ADB guards, `btsnoop` K-frame reassembly, BLE long-recording session assembly + `libopus` round-trip decoding, `0600` Wi-Fi credential isolation, layered macOS TCC diagnostics, and `WakeWordDispatcher`.
- **7 optional capture tests** in `tests/test_protocol_and_guards.py` run byte-exact checks against a private `captures/btsnoop_hci.log` (override path with `QWEN_GLASSES_BTSNOOP_LOG`) and skip cleanly when no capture file is present.
- If `libopus` is not installed, `test_real_libopus_roundtrip_and_ble_record_session_assembly` skips cleanly; install `opus` (`brew install opus` / `libopus0`) to run it.

---

## Documentation

- [User Manual & Configuration Reference (简体中文)](docs/OPEN_SOURCE_USER_MANUAL.md)
- [Product Blueprint & Roadmap (简体中文)](docs/PRODUCT_BLUEPRINT.md)
- [Chinese README (简体中文)](README.zh-CN.md)

---

## License & Disclaimer

Released under the [MIT License](LICENSE).

This project is intended solely for personal local backup and interoperability research on hardware you legally own. Respect the read-only boundaries and do not use this toolkit to access third-party devices without authorization.
