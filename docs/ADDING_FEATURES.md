# Adding New Features & Patches

This guide explains how contributors and AI agents can safely add new firmware features to this repository.

---

## 1. Three Patch Types (Ordered by Risk)

1. **Config / Resource Edits (Lowest Risk)**
   - Editing `cfg_tool.bin` (BT name, battery curve, LED/power settings), `tone_en/*` (muting/swapping prompt audio), or in-place floats in `stream.bin` (DSP EQ/limiter/volume curve).
   - Uses [`tools/ufw_tool.py`](../tools/ufw_tool.py) directly; zero PI32v2 machine-code risk.
2. **Surgical Single-Instruction / Flag Tweaks in `app.bin` (Medium Risk)**
   - Example: flipping a verified feature flag like `DAT_00146bc0` at `0x0603626c` (SBC bitpool 38 → 53).
   - Must verify every xref to the address and confirm zero unintended callers.
3. **Compiled C + ASM Trampoline Patches (Full Control)**
   - Write logic in clean freestanding C (`-Os -ffreestanding -fno-builtin -fno-stack-protector`), write minimal PI32v2 entry/exit trampolines in `.S`, link with JieLi's official `pi32v2/bin/ld`, and place code in unused `app_dir` tail (`0x060cadf4`, up to `448` B total across active C patches).

---

## 2. Mandatory Offline Audit Checklist

Before testing **any** code patch on hardware:

1. **Unpack stock V0.30 and disassemble around your target**:
   ```bash
   ./tools/setup_toolchain.sh
   python3 tools/ufw_tool.py unpack firmware/stock/A3878_Soundcore-v40i_release_V0.30_20250425.ufw extracted/V0.30
   ```
2. **Full-binary xref check on every hooked byte range**:
   - Confirm **0** branches (`goto`/`if`), `call`s, or 32-bit literal pointers anywhere in `app.bin` target the interior of your replaced bytes.
3. **ABI & register preservation check**:
   - PI32v2 caller-saved registers: `r0–r3`. Callee-saved: `r4–r15`. Arguments passed in `r0–r3`, then `[sp]`, `[sp+4]`, ... Return value in `r0`.
   - Always verify the exact instructions immediately before and after your trampoline with official JieLi `objdump`.
4. **Hardware `PC_LIMIT` check**:
   - Any code executed above `0x060a43ac` requires `LIM_PC0_H` at `0x0602ef6a` and `0x060a65c0` to be strictly greater than `patch_end_va` (`tools/build.py` handles this automatically via `pc_limit_hi` in `patch.json`).
5. **Run the automated build + audit**:
   ```bash
   python3 tools/build.py --features <your-feature-id> --out build/test.ufw --disasm
   ```
   Confirm zero `<unknown instruction>`, exact expected byte diff count, version `00.30`, and all CRC-16 checks passing.

---

## 3. Registering a New Feature

1. Create `patches/<feature_dir>/` containing your C/ASM sources, `link.ld`, and `patch.json` (see [`patches/avdtp_delay_reporting/patch.json`](../patches/avdtp_delay_reporting/patch.json) as template).
2. Add an entry in [`features.json`](../features.json) and document it in [`FEATURES.md`](../FEATURES.md).
3. If the feature is live-tested and promoted to `"status": "verified"`, add a checkbox input in [`.github/workflows/build-firmware.yml`](../.github/workflows/build-firmware.yml) so users can toggle it directly in GitHub Actions.
4. *(When adding a second simultaneous C patch)*: update `tools/build.py` to link all selected C patch object files into one shared `.patch` section starting at `0x060cadf4` so multiple C features compose seamlessly.
