#!/usr/bin/env python3
"""
Modular Feature-Selector & Offline-Audited Firmware Builder for
Anker Soundcore V40i (A3878, JieLi AC701N / PI32v2, base V0.30).

Supports composing ANY combination of C/ASM patches into one shared `.patch`
section at unused app_dir tail (0x060cadf4, up to 448 bytes total) with
automatic hardware LIM_PC0_H updates and full offline disassembly/CRC audits.

Examples:
  python3 tools/build.py --list
  python3 tools/build.py --interactive
  python3 tools/build.py --features avdtp-delay-reporting
  python3 tools/build.py --features avdtp-delay-reporting silent-active-prompts --allow-experimental --disasm

100% OFFLINE: Never connects to or flashes the earbuds.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from ufw_tool import (  # noqa: E402
    crc16_ccitt,
    parse_flash_bin,
    parse_ufw,
    patch_cfg_tool_bt_name,
    repack,
)

FEATURES_JSON = ROOT / "features.json"
TOOLCHAIN_ROOT = ROOT / ".toolchain/jieli-linux-toolchains-20260730.1"
JL_BIN = TOOLCHAIN_ROOT / "pi32v2/bin"
JL_COMMON = TOOLCHAIN_ROOT / "common/bin"

BASE_VA = 0x06000100
PATCH_BASE_VA = 0x060CADF4
PATCH_MAX_BYTES = 448
OLD_PC_LIMIT_H = 0x060A43AC
# Verified LIM_PC0_H immediate sites (`c1 ff ac 43 0a 06` before `call 0x0014c096`):
#   0x0602ef6a: boot debug_init (CPU0 & CPU1)
#   0x060a65c0: RAM restore_flash_pc_limit (0x0014c28a)
PC_LIMIT_SITES = (0x0602EF6A, 0x060A65C0)
PROTECTED_STOCK_RANGES = (
    (0x060371E6, 0x06037300),  # Shared AAC/SBC playback start handler (v1 regression guard)
    (0x0600013E, 0x06000142),  # Boot .data copy src (0x060a43ac)
    (0x06002030, 0x06002034),  # Init table end pointer (0x060a43ac)
    (0x06002142, 0x06002146),  # Init table end pointer (0x060a43ac)
    (0x0600E716, 0x0600E71A),  # Init table end pointer (0x060a43ac)
)


def run(cmd: list[str]) -> str:
    r = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return r.stdout


def load_catalog() -> dict:
    return json.loads(FEATURES_JSON.read_text(encoding="utf-8"))


def print_feature_list(catalog: dict) -> None:
    print(
        f"\nTarget: {catalog['target_device']['name']} ({catalog['target_device']['model']}) "
        f"— Base FW {catalog['target_device']['base_version']}\n"
    )
    groups = [
        ("verified", "READY TO BUILD — STABLE (Verified on Hardware)"),
        ("nightly", "READY TO BUILD — NIGHTLY (Live-Tested, Active Refinement)"),
        ("experimental", "EXPERIMENTAL (Offline-Audited Only, Pass --allow-experimental)"),
        ("researched", "RESEARCHED (Not Yet Packaged)"),
        ("planned", "PLANNED ROADMAP"),
    ]
    for status, heading in groups:
        items = [f for f in catalog["features"] if f["status"] == status]
        if not items:
            continue
        print(f"=== {heading} ===")
        for f in items:
            tag = "[default]" if f.get("default") else ""
            print(f"  - {f['id']:28s} {f['name']} {tag}")
            print(f"      {f['summary']}")
        print()


def ensure_toolchain() -> None:
    required = [JL_BIN / "clang", JL_BIN / "ld", JL_BIN / "objdump", JL_COMMON / "objcopy"]
    missing = [str(p) for p in required if not p.exists()]
    if missing:
        raise RuntimeError(
            "Official JieLi PI32v2 toolchain not found.\n"
            "Run: ./tools/setup_toolchain.sh\n"
            f"Missing: {', '.join(missing)}"
        )


def compile_and_link_c_patches(c_features: list[dict], build_dir: Path) -> dict:
    """Compile and link 1..N C/ASM patches together into one shared .patch block at 0x060cadf4."""
    ensure_toolchain()
    pbuild = build_dir / "combined_c"
    pbuild.mkdir(parents=True, exist_ok=True)

    objs: list[Path] = []
    all_hooks: list[dict] = []
    provides: dict[str, str] = {}
    pc_limit_hi = OLD_PC_LIMIT_H

    for feat in c_features:
        patch_dir = ROOT / feat["patch_dir"]
        manifest = json.loads((patch_dir / "patch.json").read_text(encoding="utf-8"))
        fdir = pbuild / manifest["id"]
        fdir.mkdir(parents=True, exist_ok=True)
        cflags = manifest.get("cflags", ["-Os", "-ffreestanding", "-fno-builtin", "-fno-stack-protector"])

        for src in manifest.get("sources_asm", []):
            obj = fdir / (Path(src).stem + ".o")
            run([str(JL_BIN / "clang"), "-target", "pi32v2", "-c", str(patch_dir / src), "-o", str(obj)])
            objs.append(obj)

        for src in manifest.get("sources_c", []):
            obj = fdir / (Path(src).stem + ".o")
            run([str(JL_BIN / "clang"), "-target", "pi32v2", *cflags, "-c", str(patch_dir / src), "-o", str(obj)])
            objs.append(obj)

        for sym, addr in manifest.get("provides", {}).items():
            if sym in provides and provides[sym] != addr:
                raise AssertionError(f"Conflicting PROVIDE symbol {sym}: {provides[sym]} vs {addr}")
            provides[sym] = addr

        for h in manifest["hooks"]:
            va = int(h["va"], 16)
            all_hooks.append({
                "feature": manifest["id"],
                "section": h["section"],
                "va": va,
                "size": h["size"],
                "description": h["description"],
            })

        pc_limit_hi = max(pc_limit_hi, int(manifest["pc_limit_hi"], 16))

    # Check for overlapping hook ranges across features!
    sorted_hooks = sorted(all_hooks, key=lambda x: x["va"])
    for a, b in zip(sorted_hooks, sorted_hooks[1:]):
        if a["va"] + a["size"] > b["va"]:
            raise AssertionError(
                f"Overlapping hooks! {a['feature']}:{a['section']} (0x{a['va']:08x}+{a['size']}) "
                f"overlaps {b['feature']}:{b['section']} (0x{b['va']:08x})"
            )

    # Generate combined linker script (preserving exact section layout!)
    ld_lines = []
    for sym, addr in sorted(provides.items()):
        ld_lines.append(f"PROVIDE({sym} = {addr});")
    ld_lines.append("SECTIONS")
    ld_lines.append("{")
    for h in all_hooks:
        ld_lines.append(f"    {h['section']} 0x{h['va']:08x} : {{ *({h['section']}) }}")
    ld_lines.append(f"    .patch 0x{PATCH_BASE_VA:08x} : {{")
    ld_lines.append("        *(.text.patch)")
    ld_lines.append("        *(.text*)")
    ld_lines.append("        *(.rodata*)")
    ld_lines.append("    }")
    ld_lines.append("    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }")
    ld_lines.append("}")
    ld_path = pbuild / "combined.ld"
    ld_path.write_text("\n".join(ld_lines) + "\n", encoding="utf-8")

    elf = pbuild / "combined.elf"
    run([str(JL_BIN / "ld"), "-T", str(ld_path), *[str(o) for o in objs], "-o", str(elf)])

    # Official JieLi objdump audit: ZERO <unknown instruction> allowed!
    disasm = run([str(JL_BIN / "objdump"), "-d", str(elf)])
    if "<unknown instruction>" in disasm:
        raise AssertionError(f"Official objdump reported <unknown instruction> in {elf}!\n{disasm}")

    hooks_out = []
    for h in all_hooks:
        sec_bin = pbuild / f"{h['section'].lstrip('.')}.bin"
        run([str(JL_COMMON / "objcopy"), "-O", "binary", "-j", h["section"], str(elf), str(sec_bin)])
        raw = sec_bin.read_bytes()
        if len(raw) != h["size"]:
            raise AssertionError(
                f"Hook {h['feature']}:{h['section']} size mismatch: got {len(raw)} B, expected {h['size']} B\n{disasm}"
            )
        hooks_out.append({**h, "bytes": raw})

    patch_bin = pbuild / "patch_code.bin"
    run([str(JL_COMMON / "objcopy"), "-O", "binary", "-j", ".patch", str(elf), str(patch_bin)])
    patch_bytes = patch_bin.read_bytes()
    if len(patch_bytes) > PATCH_MAX_BYTES:
        raise AssertionError(
            f"Combined .patch size ({len(patch_bytes)} B) exceeds safe app_dir tail budget ({PATCH_MAX_BYTES} B)!"
        )
    if PATCH_BASE_VA + len(patch_bytes) >= pc_limit_hi:
        raise AssertionError(
            f"Combined .patch end 0x{PATCH_BASE_VA + len(patch_bytes):08x} >= pc_limit_hi 0x{pc_limit_hi:08x}"
        )

    return {
        "elf": elf,
        "disasm": disasm,
        "hooks": hooks_out,
        "patch_va": PATCH_BASE_VA,
        "patch_bytes": patch_bytes,
        "jlfs_name": "patch.bin",
        "pc_limit_hi": pc_limit_hi,
    }


def build_firmware(
    catalog: dict,
    selected_ids: list[str],
    bt_name: str | None,
    out_path: Path,
    allow_experimental: bool = False,
    verbose_disasm: bool = False,
) -> Path:
    stock_ufw = ROOT / catalog["target_device"]["base_firmware"]
    if not stock_ufw.exists():
        raise FileNotFoundError(f"Stock base firmware missing: {stock_ufw}")

    stock_bytes = stock_ufw.read_bytes()
    stock_sha = hashlib.sha256(stock_bytes).hexdigest()
    expected_sha = catalog["target_device"]["base_sha256"]
    if stock_sha != expected_sha:
        raise AssertionError(f"Stock V0.30 SHA-256 mismatch! got={stock_sha} expected={expected_sha}")

    feature_map = {f["id"]: f for f in catalog["features"]}
    allowed_statuses = {"verified", "nightly", "experimental"} if allow_experimental else {"verified", "nightly"}
    selected_features = []
    for fid in selected_ids:
        if fid not in feature_map:
            raise ValueError(f"Unknown feature id: {fid!r}. Run with --list to see available features.")
        feat = feature_map[fid]
        if feat["status"] not in allowed_statuses:
            hint = " (pass --allow-experimental to build it)" if feat["status"] == "experimental" else ""
            raise ValueError(f"Feature {fid!r} has status={feat['status']!r}{hint}.")
        selected_features.append(feat)

    print("[1/5] Verifying bit-exact stock V0.30 round-trip via ufw_tool.py...")
    rt_out = run([sys.executable, str(ROOT / "tools/ufw_tool.py"), "verify-roundtrip", str(stock_ufw)]).strip()
    print(" ", rt_out.splitlines()[-1])

    stock_ufw_parsed = parse_ufw(stock_bytes)
    stock_fl_raw = next(e["dec_bytes"] for e in stock_ufw_parsed["entries"] if e["name"] == "flash.bin")
    stock_fl = parse_flash_bin(stock_fl_raw)
    orig_app = stock_fl["app_bin"]
    new_app = bytearray(orig_app)

    edits: dict[str, bytes] = {}
    append_files: dict[str, bytes] = {}
    allowed_app_ranges: list[tuple[int, int]] = []
    compiled = None

    build_dir = ROOT / "build"
    build_dir.mkdir(parents=True, exist_ok=True)

    print("[2/5] Compiling & preparing selected features...")
    c_patch_features = [f for f in selected_features if f["type"] == "c_patch"]
    if c_patch_features:
        print("  + Compiling & linking C features:", ", ".join(f["id"] for f in c_patch_features))
        compiled = compile_and_link_c_patches(c_patch_features, build_dir)
        for h in compiled["hooks"]:
            lo = h["va"]
            hi = lo + len(h["bytes"])
            new_app[lo - BASE_VA : hi - BASE_VA] = h["bytes"]
            allowed_app_ranges.append((lo, hi))
            print(f"      hook {h['feature']}:{h['section']} @ 0x{lo:08x} ({len(h['bytes'])} B): {h['bytes'].hex(' ')}")
        append_files[compiled["jlfs_name"]] = compiled["patch_bytes"]
        print(
            f"      code {compiled['jlfs_name']} @ 0x{compiled['patch_va']:08x}.."
            f"0x{compiled['patch_va'] + len(compiled['patch_bytes']):08x} "
            f"({len(compiled['patch_bytes'])} / {PATCH_MAX_BYTES} B)"
        )

        # Update hardware LIM_PC0_H at both verified sites
        old_bytes = struct.pack("<I", OLD_PC_LIMIT_H)
        new_bytes = struct.pack("<I", compiled["pc_limit_hi"])
        for va in PC_LIMIT_SITES:
            off = va - BASE_VA
            assert orig_app[off - 2 : off] == b"\xc1\xff", f"Expected `r1 = imm32` at 0x{va-2:08x}"
            assert orig_app[off : off + 4] == old_bytes, f"Expected 0x{OLD_PC_LIMIT_H:08x} at 0x{va:08x}"
            new_app[off : off + 4] = new_bytes
            allowed_app_ranges.append((va, va + 4))
            print(f"      PC_LIMIT @ 0x{va:08x}: 0x{OLD_PC_LIMIT_H:08x} -> 0x{compiled['pc_limit_hi']:08x}")

    if new_app != orig_app:
        edits["app.bin"] = bytes(new_app)

    if bt_name is not None:
        print(f"  + Applying custom Bluetooth name: {bt_name!r}")
        cfg_orig = next(p["payload"] for p in stock_fl["partitions"] if p["name"] == "cfg_tool.bin")
        edits["cfg_tool.bin"] = patch_cfg_tool_bt_name(cfg_orig, bt_name)

    print("[3/5] Auditing exact app.bin byte diff...")
    changed_vas = [BASE_VA + i for i, (a, b) in enumerate(zip(orig_app, new_app)) if a != b]
    for va in changed_vas:
        if not any(lo <= va < hi for lo, hi in allowed_app_ranges):
            raise AssertionError(f"UNEXPECTED MODIFIED BYTE AT 0x{va:08x}!")
    for lo, hi in PROTECTED_STOCK_RANGES:
        assert orig_app[lo - BASE_VA : hi - BASE_VA] == new_app[lo - BASE_VA : hi - BASE_VA], (
            f"Protected range 0x{lo:08x}..0x{hi:08x} was modified!"
        )
    print(f"  Verified: strictly {len(changed_vas)} bytes changed in app.bin (all inside audited hooks/PC_LIMIT).")

    print(f"[4/5] Packing {out_path} with multi-layer CRC-16 recomputation...")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    repack(stock_ufw, edits, out_path, append_files=append_files or None)

    print("[5/5] Running full post-pack structural, version, partition, and CRC-16 audit...")
    out_bytes = out_path.read_bytes()
    assert len(out_bytes) == len(stock_bytes), "Output UFW size differs from stock!"
    out_ufw = parse_ufw(out_bytes)
    out_fl_raw = next(e["dec_bytes"] for e in out_ufw["entries"] if e["name"] == "flash.bin")
    out_fl = parse_flash_bin(out_fl_raw)

    assert b"00.30" in out_fl["app_bin"], "Version 00.30 missing!"
    adh = out_fl["adh_dec"]
    hcrc, dec_crc, enc_crc, _, adh_len = struct.unpack_from("<HHHHI", adh, 0)
    assert hcrc == crc16_ccitt(adh[2:]), "app_dir_head hcrc mismatch!"
    assert dec_crc == crc16_ccitt(out_fl["app_dir_dec"]), "app_dir_head dec_crc mismatch!"
    assert enc_crc == crc16_ccitt(out_fl_raw[0x2020 : 0x2020 + adh_len]), "app_dir_head enc_crc mismatch!"
    area_len = out_fl["app_dir_entries"][0]["length"]
    assert struct.unpack_from("<H", out_fl["app_dir_dec"], 2)[0] == crc16_ccitt(out_fl["app_dir_dec"][0x20:area_len])
    assert struct.unpack_from("<H", out_fl["app_dir_dec"], 0)[0] == crc16_ccitt(out_fl["app_dir_dec"][2:0x20])
    assert out_fl_raw[-8:] == stock_fl_raw[-8:], "flash.bin 8-byte trailer modified!"

    for p_orig, p_new in zip(stock_fl["partitions"], out_fl["partitions"]):
        assert p_orig["name"] == p_new["name"]
        assert p_orig["offset"] == p_new["offset"], f"Partition {p_orig['name']} moved!"
        if p_orig["name"] not in edits:
            assert p_orig["raw"] == p_new["raw"], f"Unmodified partition {p_orig['name']} changed!"

    if compiled is not None:
        p_patch = next(p for p in out_fl["partitions"] if p["name"] == compiled["jlfs_name"])
        code_va = 0x06000000 + p_patch["offset"] + p_patch["addr"]
        assert code_va == compiled["patch_va"], f"Code VA mismatch: 0x{code_va:08x} != 0x{compiled['patch_va']:08x}"
        assert p_patch["payload"][: len(compiled["patch_bytes"])] == compiled["patch_bytes"]
        if verbose_disasm:
            print("\n--- OFFICIAL JIELI OBJDUMP (COMBINED PATCH ELF) ---")
            print(compiled["disasm"])

    out_sha = hashlib.sha256(out_bytes).hexdigest()
    free_before_trailer = (len(out_fl_raw) - 8) - (0x2020 + adh_len)
    print("\n=== OFFLINE AUDIT PASSED 100% ===")
    print(f"  Output UFW : {out_path}")
    print(f"  Size       : {len(out_bytes):,} bytes (identical to stock)")
    print(f"  SHA-256    : {out_sha}")
    print(f"  Version    : 00.30 (unchanged)")
    print(
        f"  Features   : {', '.join(selected_ids) if selected_ids else 'stock (none)'}"
        + (f" + bt-name={bt_name!r}" if bt_name else "")
    )
    print(f"  Free tail  : {free_before_trailer} B remaining before flash.bin trailer")
    print("\nNext step (when ready to flash):")
    print(f"  python3 tools/jl_ota.py status")
    print(f"  python3 tools/jl_ota.py flash {out_path} --confirm")
    return out_path


def interactive_wizard(catalog: dict, allow_experimental: bool) -> tuple[list[str], str | None, Path]:
    print("\n=== Soundcore V40i (A3878) Custom Firmware Builder ===\n")
    statuses = {"verified", "nightly", "experimental"} if allow_experimental else {"verified", "nightly"}
    code_feats = [f for f in catalog["features"] if f["status"] in statuses and f["type"] != "cfg_tool"]
    selected: list[str] = []

    for f in code_feats:
        badge = f" [{f['status'].upper()}]" if f["status"] != "verified" else ""
        default_str = "Y/n" if f.get("default") else "y/N"
        ans = input(f"Enable '{f['name']}'{badge}? [{default_str}]\n  {f['summary']}\n> ").strip().lower()
        if (ans == "" and f.get("default")) or ans in ("y", "yes"):
            selected.append(f["id"])

    bt_ans = input("\nCustom Bluetooth name (leave blank to keep 'soundcore V40i'): ").strip()
    bt_name = bt_ans if bt_ans else None

    slug = "_".join(selected) if selected else "stock"
    if bt_name:
        safe = re.sub(r"[^A-Za-z0-9_-]+", "-", bt_name).strip("-") or "custom"
        slug += f"_name-{safe}"
    out_path = ROOT / "build" / f"A3878_V0.30_{slug}.ufw"
    return selected, bt_name, out_path


def main() -> None:
    ap = argparse.ArgumentParser(description="Soundcore V40i (A3878) Modular Firmware Builder")
    ap.add_argument("--list", action="store_true", help="List all available, experimental, researched, and planned features")
    ap.add_argument("--interactive", "-i", action="store_true", help="Interactive feature selection wizard")
    ap.add_argument("--features", nargs="*", default=None, help="Feature IDs to enable")
    ap.add_argument("--all-verified", action="store_true", help="Enable all verified (stable) code features")
    ap.add_argument("--nightly", action="store_true", help="Enable all verified + nightly code features")
    ap.add_argument("--allow-experimental", action="store_true", help="Allow building experimental (unflashed) features")
    ap.add_argument("--bt-name", default=None, help="Optional custom Bluetooth advertising name (<= 31 bytes)")
    ap.add_argument("--out", type=Path, default=None, help="Output .ufw path")
    ap.add_argument("--disasm", action="store_true", help="Print official JieLi objdump disassembly of compiled patches")
    args = ap.parse_args()

    catalog = load_catalog()

    if args.list:
        print_feature_list(catalog)
        return

    if args.interactive:
        selected, bt_name, out_path = interactive_wizard(catalog, args.allow_experimental)
        if args.out:
            out_path = args.out
    else:
        if args.all_verified:
            selected = [f["id"] for f in catalog["features"] if f["status"] == "verified" and f["type"] != "cfg_tool"]
        elif args.nightly:
            selected = [
                f["id"]
                for f in catalog["features"]
                if f["status"] in ("verified", "nightly") and f["type"] != "cfg_tool"
            ]
        elif args.features is not None:
            selected = args.features
        else:
            ap.print_help()
            print("\nTip: run `python3 tools/build.py --list` or `python3 tools/build.py --interactive`")
            sys.exit(0)
        bt_name = args.bt_name
        slug = "_".join(selected) if selected else "stock"
        out_path = args.out or (ROOT / "build" / f"A3878_V0.30_{slug}.ufw")

    build_firmware(
        catalog,
        selected,
        bt_name,
        out_path,
        allow_experimental=args.allow_experimental,
        verbose_disasm=args.disasm,
    )


if __name__ == "__main__":
    main()
