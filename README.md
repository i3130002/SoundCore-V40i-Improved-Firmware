# SoundCore V40i (`A3878`) — Improved Open Firmware

Open reverse-engineering toolkit, C-compiled firmware patches, modular feature builder, and dual-bank TWS OTA flasher for the **Anker Soundcore V40i (`A3878`)** open-ear earbuds (JieLi **AC701N / BR28 / PI32v2** SoC, base firmware **`V0.30`**).

> **Looking for stock firmwares for other Soundcore earbuds & headphones?**
> Browse the [**Soundcore Stock Firmware Archive (`firmware-archive` branch)**](https://github.com/i3130002/SoundCore-V40i-Improved-Firmware/tree/firmware-archive) — 88 models and 262 verified official firmwares across International (`global`, `eu`), China (`cn`), `beta`, and `ci` servers, plus a guide and script ([`tools/archive_soundcore_fw.py`](tools/archive_soundcore_fw.py)) to download new releases yourself.

> **Warning — Read Before Flashing**
> Modifying earbud firmware carries inherent hardware risk. While the V40i uses **dual-bank TWS OTA** with multi-layer CRC-16 verification on both earbuds before switching banks, a broken image that boots into a crash loop can prevent future OTA updates and require physical disassembly for UART recovery (`PB02`/`PP00`).
> **Only flash verified builds**, keep battery > 50%, turn off Bluetooth on other paired devices (phones/tablets) during OTA, and keep both earbuds out of the case and close to your computer.

---

## What's Working Today

| Feature | Channel / Status | Description |
|---|---|---|
| **AVDTP 1.3 Delay Reporting** | **Stable / Nightly** | Reports 250 ms for SBC or 340 ms for AAC so compatible players can compensate for Bluetooth audio delay. |
| **Custom Bluetooth Advertising Name** | **Stable (Verified)** | Customize the device's Bluetooth name (up to 31 bytes) in `cfg_tool.bin` with automatic CRC-8 and outer CRC-16 updates. |
| **Mute chimes during calls and media** | **Nightly** | Mutes connection and status chimes during playback and calls. Incoming call rings and FindMe alerts remain audible. |
| **Smart AVRCP Multipoint + Hard Call Shield** | **Nightly** | Filters brief interruptions, protects calls and keeps both earbuds on the same source. Pausing a video no longer tells the previous device to resume. [See the test checklist](#nightly-test-checklist). |
| **SBC Bitpool 53, Low-Latency, HFP Mic, Battery…** | **Researched / Planned** | Tracked in [FEATURES.md](FEATURES.md) & [features.json](features.json). |

All custom builds **keep the firmware version at `00.30`** so you can always re-flash stock `V0.30` or another custom build cleanly over OTA.

---

## What's new in the V0.30 nightly

When a second device tries to take over, the earbuds check that it reports `AVRCP PLAYING` and continues sending audible media for **at least 300 ms**. The detector checks every 80 ms, so a switch normally qualifies about **320 ms** after the first qualifying check. Silence, a pause, a call or a gap over 120 ms resets the timer.

Both earbuds register the competing stream. The primary earbud makes the decision, then coordinates the switch and pauses the previous device. The nightly also disables the stock seven-second media auto-resume timer.

**Hardware testing so far** — Both earbuds passed the update checks and reconnected. In one WhatsApp test, the notification stayed silent during laptop playback, including on the phone. Bluetooth audio rejection cannot force Android to play the sound through its speaker.

**Known limits** — A long notification that reports `PLAYING` can still trigger a switch. Quiet intros can delay switching. If a device requests audio before reporting `PLAYING`, it may need a second press of Play.

---

## Quick Start: Pick Features, Download, and Flash

### Option A — Download Ready-to-Flash Firmware (Fastest)
Choose a pre-built image from this repository.
- **Stable — AVDTP 1.3 Delay Reporting (Lip-Sync)**: [`firmware/releases/A3878_V0.30_avdtp-delay-reporting.ufw`](firmware/releases/A3878_V0.30_avdtp-delay-reporting.ufw) (tagged `stable` / `v0.30-avdtp-stable`)
- **Nightly — AVDTP + Silent Active Prompts + Smart AVRCP Multipoint**: [`firmware/releases/A3878_V0.30_nightly_avdtp_silent-prompts_smart-avrcp.ufw`](firmware/releases/A3878_V0.30_nightly_avdtp_silent-prompts_smart-avrcp.ufw) ([checksums](firmware/releases/SHA256SUMS.txt) · limited hardware testing)
- **Original Stock V0.30 (Recovery)**: [`firmware/stock/A3878_Soundcore-v40i_release_V0.30_20250425.ufw`](firmware/stock/A3878_Soundcore-v40i_release_V0.30_20250425.ufw)

### Option B — Choose Features on GitHub (No Local Compiler Needed)
1. Go to the **Actions** tab → **Build Custom V40i Firmware** → **Run workflow**.
2. Check any combination of Stable and Nightly features you want (plus optional custom Bluetooth name) and click **Run workflow**.
3. Download the `soundcore-v40i-custom-firmware` artifact (`.ufw`), already compiled with JieLi's official `pi32v2` toolchain and verified by the automated offline auditor.

### Option C — Interactive Local Builder (Linux)
```bash
# 1. Install JieLi's official PI32v2 C compiler (~26 MB, one-time)
./tools/setup_toolchain.sh

# 2. Choose features interactively (or via CLI flags)
python3 tools/build.py --list
python3 tools/build.py --interactive
# Or non-interactive:
python3 tools/build.py --all-verified --out build/my_v40i_stable.ufw
python3 tools/build.py --nightly --out build/my_v40i_nightly.ufw
```

### Flashing Over Bluetooth (Linux, Python 3 stdlib only — no extra pip packages!)
1. Connect your Soundcore V40i to your Linux laptop (turn **off** Bluetooth on your phone/other paired devices first).
2. Find your earbuds' Classic Bluetooth MAC address (`bluetoothctl devices`) and check status:
   ```bash
   python3 tools/jl_ota.py --mac XX:XX:XX:XX:XX:XX status
   python3 tools/jl_ota.py --mac XX:XX:XX:XX:XX:XX probe
   ```
3. Flash the chosen image. The example uses **stable**. For the multipoint changes, substitute the **nightly** file from Option A. Both earbuds verify the image before rebooting.
   ```bash
   python3 tools/jl_ota.py --mac XX:XX:XX:XX:XX:XX flash firmware/releases/A3878_V0.30_avdtp-delay-reporting.ufw --confirm
   ```
4. **Important for Lip-Sync**: **Forget (unpair) and re-pair** the V40i once on your laptop/phone so BlueZ/Android/iOS refreshes its cached A2DP endpoint capabilities and enables `DelayReporting = true`.
5. Verify live AVDTP 1.3 Delay Reporting:
   ```bash
   python3 tools/avdtp_probe.py XX:XX:XX:XX:XX:XX
   ```

See [docs/FLASHING_GUIDE.md](docs/FLASHING_GUIDE.md) for detailed instructions, troubleshooting, and stock recovery.

---

## Nightly test checklist

After the update and reboot, turn Bluetooth back on and connect **both a laptop and a phone** to the V40i. These are expected results for testing.

| Test | What to try | Expected result |
|---|---|---|
| Lip-sync | Watch a close-up of someone speaking in a compatible player. | Speech lines up with lip movement. |
| Short notifications | Play a laptop video and receive a WhatsApp message on the phone. Repeat with the devices reversed. | The video keeps playing without an audio switch. |
| Intentional switching | Start a video on the other device and let it play. Try both directions. | Both earbuds switch together and the previous player pauses. |
| Early stop | Stop the second clip before 300 ms. | The original audio continues in both ears. |
| No unwanted resume | After a switch, pause the new video and wait at least seven seconds. | The original player stays paused. |
| Call protection and recovery | Answer a phone call during laptop playback. Try playing laptop audio during the call, then hang up. | The call stays audible in both ears. Check that the original player follows its usual call-resume behavior. |
| Connection chimes | Reconnect the second device during media playback, during a call and while idle. | Chimes stay muted during playback and calls, then return when idle. |

---

## Repository Structure

```text
├── README.md                              # Project overview & quickstart
├── AGENTS.md                              # Operating manual & hard safety rules for AI agents
├── CLAUDE.md                              # Pointer to AGENTS.md
├── FEATURES.md                            # Human-readable feature matrix & research roadmap
├── features.json                          # Machine-readable feature catalog (used by build.py & CI)
├── .github/workflows/build-firmware.yml   # Push-button GitHub Actions custom firmware builder
├── firmware/
│   ├── stock/                             # Original Anker V0.30 & V0.22 .ufw images + SHA256SUMS
│   └── releases/                          # Pre-built, live-verified custom .ufw images + SHA256SUMS
├── patches/
│   ├── avdtp_delay_reporting/             # [Stable] AVDTP 1.3 Delay Reporting (C + PI32v2 ASM)
│   ├── silent_active_prompts/             # [Nightly] Mute status chimes during active calls & media
│   └── smart_avrcp_multipoint/            # [Nightly] Hard Call Shield + Pure Smart AVRCP multipoint
├── tools/
│   ├── build.py                           # Modular feature selector, compiler & offline auditor
│   ├── ufw_tool.py                        # Bit-exact AC701N .ufw v4 unpacker & repacker
│   ├── jl_ota.py                          # Dual-bank TWS OTA flasher (with Bluetooth E1/SAFER+ auth)
│   ├── avdtp_probe.py                     # Raw L2CAP PSM 25 AVDTP 1.3 live capability & delay tester
│   ├── archive_soundcore_fw.py            # Multi-region Soundcore OTA firmware downloader & archiver
│   └── setup_toolchain.sh                 # Downloads official JieLi Linux PI32v2 toolchain
└── docs/
    ├── FLASHING_GUIDE.md                  # Safe flashing, verification & stock recovery
    ├── REVERSE_ENGINEERING.md             # Full technical writeup of how everything was discovered
    └── ADDING_FEATURES.md                 # Guide for authoring & auditing new firmware patches
```

---

## Documentation & Guides

- **[docs/FLASHING_GUIDE.md](docs/FLASHING_GUIDE.md)** — Safe flashing steps, pre-flight checks, BlueZ/PipeWire verification, and stock recovery.
- **[docs/REVERSE_ENGINEERING.md](docs/REVERSE_ENGINEERING.md)** — Complete technical breakdown: `.ufw` v4 container, SFC scrambling (`0x05F4`), AC701N memory map, hardware `JL_C0_EMU->LIM_PC0_H` discovery, AVDTP 1.3 internals, RCSP E1 auth, and lessons from v1/v2 → v3.
- **[docs/ADDING_FEATURES.md](docs/ADDING_FEATURES.md)** — How to develop, compile, offline-audit, and register new firmware features.
- **[FEATURES.md](FEATURES.md)** & **[features.json](features.json)** — Feature status tracking and research notes.
- **[AGENTS.md](AGENTS.md)** — Strict safety rules and verified addresses for AI coding & reverse-engineering agents.
