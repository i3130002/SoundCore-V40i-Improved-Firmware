# Feature Tracker & Roadmap

Machine-readable source of truth: [`features.json`](features.json).

Status legend:
- **Verified (Stable)** — Compiled with official JieLi toolchain, offline-audited, and live-tested on Anker Soundcore V40i (`A3878`, `V0.30`). Included in the `stable` release.
- **Nightly** — Live-tested on V40i hardware and working well, while still under active refinement / edge-case tuning. Selectable in `tools/build.py` and GitHub Actions.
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

## Nightly (Live-Tested, Active Refinement)

### 3. `silent-active-prompts` — Mute Headphone Chimes During Calls & Media
- **Status**: **Nightly** (live-tested on V40i V0.30)
- **What it fixes**: Stock V0.30 plays earbud status chimes (`bt_conn.*`, `bt_dconn.*`, `pairing.*`, etc.) over active calls and videos, briefly ducking/muting your call or interrupting media.
- **Implementation**: [`patches/silent_active_prompts/`](patches/silent_active_prompts/)
  - Hooks `tws_play_tone_list_sync` (`0x06015f4e..0x06015f5d`, 16 bytes) via a `goto r0` dispatch trampoline.
  - Checks `APP_VAR[636]` (`esco_player_runing`, HFP call active) and `APP_VAR[632]` (`a2dp_player`) combined with the active device's live AVRCP status (`dev[14] >> 4` via `0x060114b6`), so pausing playback immediately re-enables chimes without waiting for Chrome/PipeWire's 15–20 s `AVDTP_SUSPEND` timeout.
  - Always allows incoming call ringtones (`tone_type == 96`) and `tone_en/FindMe.*`.
  - Cleanly exits via `0x060160ba` so caller timers/callbacks still clean up properly.

### 4. `smart-avrcp-multipoint` — Smart AVRCP Multipoint + Hard Call Shield
- **Status**: **Nightly** (live-tested on V40i V0.30)
- **What it fixes**: In stock V0.30 multipoint (`1t2`), any brief notification chime from the inactive device can trigger the raw A2DP energy detector (`0x060115ba`) and pause/hijack your active video or interrupt a call.
- **Implementation**: [`patches/smart_avrcp_multipoint/`](patches/smart_avrcp_multipoint/)
  - Hooks the shared SBC/AAC convergence point in the `1t2` energy detector (`0x060116a2..0x060116af`, 14 bytes).
  - **Hard Call Shield**: While `APP_VAR[636] != 0` (active HFP/SCO call), resets the preemption counter and drains incoming A2DP from the other device so nothing can interrupt a call.
  - **Pure Smart AVRCP**: Queries the interrupting device's live AVRCP playback state (`dev[14] >> 4`, populated by stock `0x06030ac0` on `EVENT_PLAYBACK_STATUS_CHANGED`). Only allows switching when `AVRCP == PLAYING (1)` with a fast ~300 ms (15-frame) debounce — symmetric across laptop ↔ phone.
  - **No Auto-Resume (`0x0601709e` → `rts`)**: Disables stock V0.30's 7-second interrupted-device auto-resume timer (`0x0601709e` → `0x0602f460` → `AVRCP PLAY`), while keeping `AVRCP PAUSE` (`0x06017018`) intact on switch. Stopping/pausing your active device to take a break will never cause the previously paused device to start playing on its own (phone call resume is untouched).
  - **No Silence-Tail Escape (`0x0601175e` → `nop; nop`)**: Closes a stock 34-silent-frame (~0.7 s) fallback in `0x060115ba` that otherwise bypassed the Smart AVRCP gate after a notification's trailing silence and released Device B (even sending `cmd 66` when `energy_cnt == 0`).
- **Known limitation / quirk**: Social apps such as Instagram Stories/Reels register a genuine OS MediaSession (`AVRCP PLAYING`) when unmuted, and V0.30's AVRCP controller does not implement AVRCP Browsing (app name metadata), so unmuted Stories can still trigger a switch. Muting Instagram Stories on the phone (or using OS per-app audio routing) avoids this.

---

## Researched (Next Candidates)

### 5. `sbc-bitpool-53` — SBC Max Bitpool Unlock (`38 → 53`)
- **Status**: **Researched**
- **Findings**: Stock SBC capability advertises max bitpool `0x26` (`38`), limiting SBC/SBC-XQ bitrate. At `0x0603626c`, a 1-byte flag `DAT_00146bc0` selects between `38` and `53` (`0x35`).
- **Next steps**: Audit all readers/writers of `DAT_00146bc0` and `0x0603626c`, verify TWS relay bandwidth stability at bitpool 53, build and test.

### 6. `low-latency-tuning` — Low-Latency / Jitter Buffer Tuning
- **Status**: **Researched**
- **Findings**: Built-in Game Mode (`FUN_0600b9e8`, `DAT_001472e5 = 1`) disables baseband pacing (`0x0603ef4a`), disables sniff (`FUN_06004f1a(0)`), and drains the A2DP jitter buffer (`FUN_060110e0`, stock normal 150–260 ms SBC / 100–250 ms AAC).
- **Next steps**: Measure real audio latency in normal vs game mode, check if Delay Reporting should dynamically report a lower delay when Game Mode is active.

---

## Planned Roadmap

| Feature ID | Goal | Current Notes |
|---|---|---|
| `fast-hfp-mic-switch` | Reduce the ~5-second lag when opening the microphone on a computer (A2DP → HFP/mSBC switch). | Investigate SCO link setup, sniff exit timing, and A2DP suspend handshake. |
| `touch-power-on` | Allow powering earbuds back on by touch after auto-off without placing them back in the case. | Inspect `p11_code.bin` wake sources and soft-off vs power-down mode. |
| `idle-battery-optimization` | Lower battery drain when connected and idle. | Inspect `cfg_tool.bin` record `0x20`, sniff intervals, and idle clock scaling. |
| `charging-case-led` | Control or understand charging case LED behavior. | Earbud LED is `PB03` (`cfg_tool.bin` record `0x27`); case LED is controlled by the separate charging-case MCU over the 1-wire charge-box protocol. |
