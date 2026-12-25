# Reverse Engineering Guide — Anker Soundcore V40i (`A3878`)

This document explains everything we discovered about the **Anker Soundcore V40i (`A3878`)** firmware (`V0.22` & `V0.30`), how we unpacked and analyzed it, how we unlocked **AVDTP 1.3 Delay Reporting**, and the hardware lessons learned along the way.

---

## 1. Platform & Hardware Summary

| Property | Value |
|---|---|
| **SoC** | **JieLi AC701N** (BR28 family, **PI32v2** 32-bit RISC/DSP core + **P11** sleep coprocessor) |
| **SDK** | `AC701N_V100-@20240708-$2180fbee` (`patch_06`, `40405`) |
| **Flash** | 2 MB NOR flash, **Dual-Bank TWS OTA** (`BR22_TWS_DB = YES`) |
| **Flash Banks** | Bank A `app_dir_head` @ `0x002000` (`app_dir` @ `0x002020`); Bank B `app_dir_head2` @ `0x0fd000` (`app_dir` @ `0x0fd020`); `VM` @ `0x1f8000` (24 KB); `BTIF` @ `0x1fe000` (4 KB); `key_mac` @ `0x1ff000` (4 KB) |
| **Debug UART / Pins** | `UTTX = PB02`, `UTRX = PP00` (`1,000,000` baud), `pilot_lamp_io = PB03`, `power_io = PC03_1` |
| **FW Version / Model** | `"00.30"`, model `"3878"`, default BT name `"soundcore V40i"` |

---

## 2. How `.ufw` v4 Firmware Packing & Scrambling Work

### 2.1 Outer `.ufw` Container (`1,079,872` bytes)
- **Header (`0x0000..0x003f`, 64 B)**: XOR-scrambled with JieLi's CRC-16/CCITT LFSR (`poly = 0x1021`, `seed = 0xFFFF`, implemented as `jl_xor()` in [`tools/ufw_tool.py`](../tools/ufw_tool.py)).
  - `hcrc`: CRC-16/CCITT of decrypted `hdr[2:0x40]`
  - `dcrc`: CRC-16/CCITT of raw encrypted file table (`0x0040..0x030f`, 9 entries × 80 B)
- **File Table (`9` entries)**: `flash.bin`, `info.log`, `uboot.version`, `isd_config.ini`, `v_ota.bin`, `ota.bin` (9 OTA loaders), `farg.cfg`, `blimit.bin`, `tail.bin`.

### 2.2 SFC Hardware Scrambling (`0x05F4`)
The AC701N SPI Flash Controller (SFC) scrambles 32-byte blocks on-the-fly using the same LFSR with an address-mixed seed:
```python
seed = (0x05F4 ^ ((base_addr + block_offset) >> 2)) & 0xFFFF
```
- Inside `flash.bin`, `app_dir` starts at `0x2020` and is scrambled with `base_addr = 0` (relative to `0x2020`).
- Inside `flash.bin` at `0x2000`, `app_dir_head` (32 B, `jl_xor(0xFFFF)`) stores:
  - `[0:2]`: `hcrc` = `crc16_ccitt(adh[2:32])`
  - `[2:4]`: `dec_crc` = `crc16_ccitt(app_dir_dec)`
  - `[4:6]`: `enc_crc` = `crc16_ccitt(app_dir_enc)`
  - `[8:12]`: `length` = `len(app_dir_dec)` (`0x0cadd4` in stock V0.30)

### 2.3 Why Custom Firmware Is Accepted (No Asymmetric Signature)
Comparing stock `V0.22` and `V0.30` byte-for-byte proved:
- `tail.bin` is **100% identical** between V0.22 and V0.30.
- `blimit.bin` decodes (`JLDGAUTH`) to build timestamp metadata only.
- Neither the bootloader nor the dual-bank OTA receiver verifies RSA/ECDSA/SHA-256 signatures — integrity is enforced purely by **layered CRC-16/CCITT checksums** (`app.bin` → `app_area_head` → `app_dir_head` dec/enc/hcrc → `flash.bin` → `.ufw` table & header).
- `python3 tools/ufw_tool.py verify-roundtrip firmware/stock/A3878_Soundcore-v40i_release_V0.30_20250425.ufw` reproduces stock V0.30 **100% bit-for-bit identically**.

---

## 3. Inside `flash.bin` (`app_dir` Layout in V0.30)

| Offset (`app_dir`) | XIP VA | Length | Component | Notes |
|---:|---:|---:|---|---|
| `0x000000` | `0x06000000` | `0x000020` | `app_area_head` | `dcrc = crc16(app_dir[0x20:0x0b262c])` |
| `0x000100` | `0x06000100` | `0x0b252a` | `app.bin` | Main PI32v2 firmware + RAM init images |
| `0x0b262c` | `0x060b262c` | `0x012100` | `tone_en` | 12 prompt tones (`key_tone.wav`, `FindMe.aac`, `.wts`) |
| `0x0c472c` | `0x060c472c` | `0x000020` | `ALIGN_DIR` | Alignment directory |
| `0x0c474c` | `0x060c474c` | `0x000126` | `cfg_tool.bin` | BT name (`0x65`), battery curve (`0x11`), LED (`0x27`), power (`0x20`), TX power (`0x59`) |
| `0x0c4872` | `0x060c4872` | `0x002ff8` | `p11_code.bin` | P11 low-power/sensor coprocessor firmware |
| `0x0c786a` | `0x060c786a` | `0x00024a` | `scene.bin` | Audio scene config |
| `0x0c7ab4` | `0x060c7ab4` | `0x0031a0` | `stream.bin` | JLStream DSP graph (40 volume-adaptive EQ curves, VirtualBass, Limiter, NoiseGate) |
| `0x0cac54` | `0x060cac54` | `0x000180` | `config.dat` | `JCRT` block including RCSP `link_key` (`06775f87918dd423005df1d8cf0c142b`) |
| `0x0cadd4` | `0x060cadd4` | `0x000204` | *(free `0xFF` padding)* | **516 bytes free** before the 8-byte `flash.bin` trailer (`0x0ccff8`). Our `patch.bin` places its 32-byte JLFS header at `0x0cadd4` and compiled C code at **`0x060cadf4`**. |

### `app.bin` Runtime Memory Map (Recovered from Entry `0x06000100`)
- Flash XIP `.text` + `.rodata`: `0x06000100 .. 0x060a43ac`
- SRAM `.data`: `0x00144840 .. 0x001451c0` (`2,432` B, copied from `0x060a43ac`)
- SRAM `.bss`: `0x001451c0 .. 0x0014a9ec` (`22,572` B, zeroed at boot)
- SRAM `.ram_code1`: `0x0014aa00 .. 0x0014ebcc` (`16,844` B, copied from `0x060a4d2c`)
- SRAM `.ram_code2`: `0x0014ebcc .. 0x001582fe` (`38,706` B, copied from `0x060a8ef8`)

---

## 4. Dual-Bank OTA & Bluetooth E1 (SAFER+) Auth (`tools/jl_ota.py`)

We discovered two RFCOMM channels exposed by the earbuds:
- **RFCOMM Channel 10**: Soundcore Control protocol (`08 EE 00 00 00 <grp> <cmd> <len_le16> <payload> <sum8>`). Used by `jl_ota.py status` (`01 05` for L/R FW versions & serial; `01 03` for L/R/case battery).
- **RFCOMM Channel 1**: JieLi RCSP OTA protocol (`FE DC BA <flags> <opcode> <len_be16> <payload> EF`).
  - Before accepting RCSP commands, the earbuds perform **mutual Bluetooth E1 (SAFER+)** challenge-response authentication using the 16-byte `link_key` stored in `config.dat` (`06775f87918dd423005df1d8cf0c142b`) and fixed address `11:22:33:33:22:11`.
  - Once authenticated, `0x03` (`GET_TARGET_INFO`), `0xE1`/`0xE2` (`CAN_UPDATE`), `0xE3` (`ENTER_UPDATE_MODE`), `0xE5` (device-pulled 512 B chunks), `0xE6` (dual-earbud CRC verification), and `0x0B` (`REBOOT`) perform a complete, safe dual-bank TWS update.

---

## 5. AVDTP 1.3 Delay Reporting Analysis

Disassembling `app.bin` with Ghidra (`quarkslab/ghidra-jieli`) and JieLi's official `pi32v2` `objdump` revealed:
1. **SDP (`0x0608bd29`)** already advertises **AVDTP v1.3 (`0x0103`)** and **A2DP v1.4 (`0x0104`)**.
2. **Stock helper functions already exist**:
   - `FUN_060345a6`: sends AVDTP signaling responses/commands.
   - `FUN_060345ce(avdtp, sig_id, buf, len)`: sends device-initiated AVDTP commands.
   - `0x06034696`: stock `avdtp_send_delay_report(avdtp, delay_0p1ms)` (gated by `avdtp[184] & 1`, which stock never sets).
   - `0x060351ce..0x060351ea`: contains JieLi's own measured pipeline latency constants: **`2500` (`250.0 ms`) for SBC (`sep[11] == 0`)** and **`3400` (`340.0 ms`) for AAC (`sep[11] == 2`)**.
   - Both SBC (`0x0603629e`) and AAC (`0x06035e34`) `SET_CONFIGURATION` parsers skip unknown category `0x08` cleanly without rejecting.
3. **What was missing**:
   - `FUN_0603480c` handled both `0x02 GET_CAPABILITIES` and `0x0C GET_ALL_CAPABILITIES`, returning identical capabilities without appending Delay Reporting (`0x08 0x00`).
   - `FUN_06034882` accepted `SET_CONFIGURATION` with category `0x08` but never sent the mandatory initial `AVDTP_DELAY_REPORT (0x0D)`.

---

## 6. Critical Hardware Lessons Learned (v1 → v2 → v3 Post-Mortem)

Documenting our failures is just as important as documenting the final fix:

1. **v1 Failure — Never guess "dead code"**:
   - v1 overwrote `0x06037200` assuming it was unused A2DP Source code. In reality, `0x0603721A` was a live shared AAC/SBC playback start handler, causing playback timeouts and earbud resets.
   - **Fix**: Never overwrite existing functions; place new compiled C code in verified unused flash (`patch.bin` @ `0x060cadf4`) and run a full-binary xref audit on every hooked range.

2. **v2 Failure — AC701N Hardware `PC_LIMIT` (`JL_C0_EMU->LIM_PC0_H`)**:
   - v2 moved compiled C code cleanly to `0x060cadf4`, passed `0xE6 = 0x00`, and booted cleanly — yet `GET_CAPS` and `SetConfiguration` immediately timed out on the very first jump to `0x060cadf4`.
   - Inspecting `0x0602eee4` (`debug_init`) and `0x060a63c2` (RAM `0x0014c096`) with JieLi's official `objdump` uncovered the exact hardware cause:
     - `JL_C0_EMU` (`0x00ffe200`, offset `+0x800` for CPU1) enables a hardware **PC boundary trap** (`EMU_CON |= 0x10`) restricting flash instruction fetch to `[LIM_PC0_L, LIM_PC0_H] = [0x06000100, 0x060a43ac]` (`_text_begin .. _text_end`).
     - `LIM_PC0_H = 0x060a43ac` is loaded at **exactly two sites**: `0x0602ef6a` (boot `debug_init`) and `0x060a65c0` (RAM `restore_flash_pc_limit`).
     - Meanwhile, `JL_SFCENC` (`0x00fe0220`, at `0x060a6476`) already decrypts flash XIP all the way to `0x07ffffff` (128 MB).
   - **v3 Fix**: Raising `LIM_PC0_H` at those two verified sites (`0x060a43ac` → `0x060cb000`) and compiling with JieLi's official `pi32v2` toolchain made AVDTP 1.3 Delay Reporting work **flawlessly on the very first boot** (`250.0 ms` SBC / `340.0 ms` AAC, zero timeouts, zero errors).
