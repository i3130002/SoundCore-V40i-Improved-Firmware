# Feature Tracker & Roadmap

Machine-readable source of truth: [`features.json`](features.json).

Status legend:
- **Verified** — Compiled with official JieLi toolchain, offline-audited, and live-tested on Anker Soundcore V40i (`A3878`, `V0.30`). Available in `tools/build.py` and GitHub Actions.
- **Researched** — Relevant V0.30 functions/flags located in `app.bin`; needs C/config patch implementation, offline xref audit, and live hardware validation.
- **Planned** — Desired improvement tracked for future reverse-engineering.

---

## Verified (Ready to Build & Flash)

### 1. `avdtp-delay-reporting` — AVDTP 1.3 Delay Reporting (Auto Lip-Sync)
- **Status**: **Verified** (default enabled)
- **What it fixes**: Stock V0.30 advertises AVDTP v1.3 in SDP (`0x0608bd29`) and even includes an internal `avdtp_send_delay_report` helper (`0x06034696`), but `GET_ALL_CAPABILITIES` (`FUN_0603480c`) omits category `0x08` (`DelayReporting`) and `SET_CONFIGURATION` (`FUN_06034882`) never triggers an initial `AVDTP_DELAY_REPORT`. As a result, YouTube/video players cannot compensate for the earbuds' 250–340 ms audio pipeline delay.
- **Implementation**: [`patches/avdtp_delay_reporting/`](patches/avdtp_delay_reporting/)
  - Hook 1 (`0x06034848..0x06034853`) appends `0x08 0x00` on `0x0C GET_ALL_CAPABILITIES` (leaves `0x02 GET_CAPABILITIES` untouched).
  - Hook 2 (`0x06034914..0x06034925`) preserves exact stock post-ACCEPT state updates (`sep[8] |= 2`, `sep[10] = (sep[10] & 0xF0) | 1`), scans incoming `SET_CONFIGURATION` TLVs for category `0x08`, and sends `AVDTP_DELAY_REPORT (0x0D)` via `FUN_060345ce` with JieLi's own calibrated constants (**`2500` = 250.0 ms SBC**, **`3400` = 340.0 ms AAC**).
  - Raises AC701N hardware `JL_C0_EMU->LIM_PC0_H` at `0x0602ef6a` and `0x060a65c0` from `0x060a43ac` → `0x060cb000`.
- **Live Verification**:
  - `avdtp_probe.py`: all 5 SEPs advertise `DelayReporting()` on `GET_ALL_CAPS`; `SET_CONFIG` returns `DELAY_REPORT delay=250.0 ms` (SBC) and `340.0 ms` (AAC).
  - Linux BlueZ / PipeWire (after forget & re-pair): `sep1..sep5` show `DelayReporting=true`, `MediaTransport1.Delay=2500` (SBC) / `3400` (AAC), clean SBC ↔ AAC switching, zero `bluetoothd` errors.

### 2. `custom-bt-name` — Custom Bluetooth Advertising Name
- **Status**: **Verified** (optional `--bt-name` flag)
- **What it does**: Patches record `0x65` in `cfg_tool.bin` (up to 31 UTF-8 bytes) and recomputes its CRC-8 (`crc16_ccitt(data, 0) & 0xFF`) and all outer CRC-16 layers.

---

## Researched (Next Candidates)

### 3. `sbc-bitpool-53` — SBC Max Bitpool Unlock (`38 → 53`)
- **Status**: **Researched**
- **Findings**: Stock SBC capability advertises max bitpool `0x26` (`38`), limiting SBC/SBC-XQ bitrate. At `0x0603626c`, a 1-byte flag `DAT_00146bc0` selects between `38` and `53` (`0x35`).
- **Next steps**: Audit all readers/writers of `DAT_00146bc0` and `0x0603626c`, verify TWS relay bandwidth stability at bitpool 53, build and test.

### 4. `low-latency-tuning` — Low-Latency / Jitter Buffer Tuning
- **Status**: **Researched**
- **Findings**: Built-in Game Mode (`FUN_0600b9e8`, `DAT_001472e5 = 1`) disables baseband pacing (`0x0603ef4a`), disables sniff (`FUN_06004f1a(0)`), and drains the A2DP jitter buffer (`FUN_060110e0`, stock normal 150–260 ms SBC / 100–250 ms AAC).
- **Next steps**: Measure real audio latency in normal vs game mode, check if Delay Reporting should dynamically report a lower delay when Game Mode is active.

---

## Planned Roadmap

| Feature ID | Goal | Current Notes |
|---|---|---|
| `multipoint-seamless-audio` | Ignore brief notifications from the inactive device during active media/calls, while seamlessly switching when intentional playback starts on either device (no fixed primary device). | Soundcore multipoint group `0x0b` mapped in `FUN_060238c8`; needs A2DP preemption timer / focus state-machine analysis. |
| `fast-hfp-mic-switch` | Reduce the ~5-second lag when opening the microphone on a computer (A2DP → HFP/mSBC switch). | Investigate SCO link setup, sniff exit timing, and A2DP suspend handshake. |
| `touch-power-on` | Allow powering earbuds back on by touch after auto-off without placing them back in the case. | Inspect `p11_code.bin` wake sources and soft-off vs power-down mode. |
| `idle-battery-optimization` | Lower battery drain when connected and idle. | Inspect `cfg_tool.bin` record `0x20`, sniff intervals, and idle clock scaling. |
| `charging-case-led` | Control or understand charging case LED behavior. | Earbud LED is `PB03` (`cfg_tool.bin` record `0x27`); case LED is controlled by the separate charging-case MCU over the 1-wire charge-box protocol. |
