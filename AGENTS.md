# AGENTS.md — AI Agent Operating Manual

This repository modifies real embedded firmware for **Anker Soundcore V40i (`A3878`)** earbuds (JieLi **AC701N / BR28 / PI32v2** SoC). Read every rule below before touching code, patches, or hardware.

---

## 1. Non-Negotiable Safety Rules

1. **NEVER flash, write to, or reboot the earbuds without explicit user confirmation** for the exact `.ufw` file and SHA-256 being flashed.
2. **NEVER bump the firmware version number** (`"00.30"` in `app.bin`). Keeping `00.30` guarantees the user can always re-flash stock V0.30 or newer builds without version lockouts.
3. **NEVER overwrite existing functions or guess "dead code" regions.** In an earlier v1 attempt, overwriting `0x06037200` smashed a live shared AAC/SBC start handler (`0x0603721A`) and caused audio timeouts and earbud resets. Always place new code in genuinely unused flash space (`patch.bin` appended to `app_dir` tail at `0x0cadd4` → VA `0x060cadf4`) and audit every modified byte.
4. **ALWAYS compile C/ASM patches with JieLi's official `pi32v2` toolchain** (`.toolchain/jieli-linux-toolchains-20260730.1/pi32v2/bin/{clang,ld,objdump}`, installed via `./tools/setup_toolchain.sh`). Never hand-assemble multi-instruction logic when C + official `clang` can generate verified machine code.
5. **ALWAYS account for AC701N hardware `PC_LIMIT` (`JL_C0_EMU->LIM_PC0_H`).**
   - Stock V0.30 sets `LIM_PC0_H = 0x060a43ac` (`_text_end`) at **exactly two sites** in `app.bin`:
     - `0x0602ef6a` (boot `debug_init`, executed by both CPU0 and CPU1)
     - `0x060a65c0` (RAM `0x0014c28a`, restores flash `PC_LIMIT` after ROM/flash operations)
   - Jumping to any flash address `>= LIM_PC0_H` immediately triggers a hardware EMU exception (which killed `GET_CAPS`/`SetConfiguration` in v2). `tools/build.py` automatically raises both sites to `pc_limit_hi` (`0x060cb000`).
6. **ALWAYS run a 100% offline audit before asking to flash:**
   - Full-binary xref check: confirm **0** incoming branch/call targets or 32-bit pointers land inside any hooked byte range.
   - Disassemble all patched sites and `.patch` using official JieLi `objdump` and confirm **0** `<unknown instruction>` entries.
   - Run `python3 tools/build.py ... --disasm` and verify:
     - `ufw_tool.py verify-roundtrip` passes 100% bit-exact on stock V0.30.
     - Only whitelisted bytes differ in `app.bin`.
     - All 7 stock JLFS resource partitions remain at their exact stock offsets (and bit-identical unless intentionally edited).
     - All CRC-16 layers (`app.bin`, `app_area_head`, `app_dir_head` dec/enc/hcrc, `flash.bin`, outer `.ufw`) pass.
     - Total `.ufw` size stays `1,079,872` bytes and the 8-byte `flash.bin` trailer is untouched.
7. **Before any user-approved flash**: remind the user to turn off Bluetooth on their phone / other paired devices, keep both earbuds out of the case and out of ears, and keep them close to the laptop.

---

## 2. Verified Hardware & V0.30 Memory Map

- **Base stock image**: `firmware/stock/A3878_Soundcore-v40i_release_V0.30_20250425.ufw` (`1,079,872` B, SHA-256 `b4f59f8e80b02a8956d75cd8db0dcdf251c586db90725825edc0cfa15268a5ed`).
- **SFC hardware scrambling**: 32-byte blocks, `jl_xor` LFSR (`poly=0x1021`), `seed = (0x05F4 ^ ((base_addr + block_offset) >> 2)) & 0xFFFF`.
- **Dual-bank flash layout (2 MB)**:
  - Bank A: `app_dir_head` @ `0x002000`, `app_dir` @ `0x002020`
  - Bank B: `app_dir_head2` @ `0x0fd000`, `app_dir` @ `0x0fd020`
  - `VM` @ `0x1f8000` (24 KB), `BTIF` @ `0x1fe000` (4 KB), `key_mac` @ `0x1ff000` (4 KB)
- **XIP & RAM segments (`app.bin`, entry `0x06000100`)**:
  - Flash XIP `.text` + `.rodata`: `0x06000100 .. 0x060a43ac` (stock `LIM_PC0_L .. LIM_PC0_H`)
  - Full `app.bin`: `0x06000100 .. 0x060b262a` (`0x0b252a` B)
  - `app_area_head`: `app_dir[0x00..0x20]`, `length = 0x0b262c`
  - Stock `app_dir` end: `0x0cadd4` (`516` B of `0xFF` padding before 8-byte trailer at `0x0ccff8` in `flash.bin`; `patch.bin` header @ `0x0cadd4`, code VA @ `0x060cadf4`, max safe payload `448` B)
  - SRAM `.data`: `0x00144840 .. 0x001451c0` (copied from `0x060a43ac`)
  - SRAM `.bss`: `0x001451c0 .. 0x0014a9ec`
  - SRAM `.ram_code1`: `0x0014aa00 .. 0x0014ebcc` (copied from `0x060a4d2c`)
  - SRAM `.ram_code2`: `0x0014ebcc .. 0x001582fe` (copied from `0x060a8ef8`)
- **Key verified V0.30 functions & data**:
  - `0x0602eee4`: `debug_init` (sets `LIM_PC0_H` at `0x0602ef6a`)
  - `0x060a63c2` (RAM `0x0014c096`): `pc_limit_set_flash(low, high)`
  - `0x060a65b6` (RAM `0x0014c28a`): `restore_flash_pc_limit` (sets `LIM_PC0_H` at `0x060a65c0`)
  - `0x060345a6`: `avdtp_send_sig(avdtp, buf, tl, msg_type, [sp]=sig_id, [sp+4]=len)`
  - `0x060345ce`: `avdtp_send_cmd(avdtp, sig_id, buf, len)`
  - `0x06034696`: stock `avdtp_send_delay_report(avdtp, delay_0p1ms)` (gated by `avdtp[184] & 1`)
  - `0x0603480c`: `GET_CAPABILITIES` / `GET_ALL_CAPABILITIES` handler (Hook 1 @ `0x06034848..0x06034853`)
  - `0x06034882`: incoming `SET_CONFIGURATION` handler (Hook 2 @ `0x06034914..0x06034925`)
  - `0x0603629e` / `0x06035e34`: SBC / AAC `SET_CONFIGURATION` parsers (both skip unknown cat `0x08`)
  - `0x0603626c`: SBC max bitpool cap check (`DAT_00146bc0` → 38 vs 53)
  - `0x0600b9e8`: Game / Low-Latency mode toggle (`DAT_001472e5`)
  - `0x060238c8`: Soundcore BLE/RFCOMM Ch 10 command dispatcher

---

## 3. Standard Commands for Agents

```bash
# Install official JieLi PI32v2 toolchain (if .toolchain/ missing)
./tools/setup_toolchain.sh

# Inspect features & statuses
python3 tools/build.py --list

# Unpack stock V0.30 for analysis
python3 tools/ufw_tool.py unpack firmware/stock/A3878_Soundcore-v40i_release_V0.30_20250425.ufw extracted/V0.30

# Build & run full offline audit (including official objdump output)
python3 tools/build.py --features avdtp-delay-reporting --out build/test.ufw --disasm

# Verify deterministic bit-exact match with released image
cmp build/test.ufw firmware/releases/A3878_V0.30_avdtp-delay-reporting.ufw

# Read-only hardware checks (safe, never writes flash)
python3 tools/jl_ota.py --mac <MAC> status
python3 tools/jl_ota.py --mac <MAC> probe
python3 tools/avdtp_probe.py <MAC>
```

---

## 4. Feature Tracking Workflow

- Always keep **`features.json`** (machine-readable) and **`FEATURES.md`** (human-readable) in sync.
- Status lifecycle: `planned` → `researched` (exact addresses & behavior documented) → `verified` (compiled, offline-audited, and live-tested on hardware).
- Never mark a feature `verified` or set `"default": true` until it has been live-tested on real V40i hardware with zero `bluetoothd` errors/timeouts.
- When adding a second simultaneous C patch, update `tools/build.py` to combine active patch `.o` files into a single shared `.patch` linker script at `0x060cadf4` (checking combined size ≤ `448` B, or extending `app_dir` carefully within flash limits).
