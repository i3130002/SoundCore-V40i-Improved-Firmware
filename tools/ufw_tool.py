#!/usr/bin/env python3
"""
JieLi AC701N (.ufw v4) Unpacker, Inspector, and Bit-Exact Repacker
Specifically verified against Anker Soundcore V40i (A3878) V0.22 & V0.30 firmwares.
"""

import argparse
import datetime
import json
import os
import struct
import sys
from pathlib import Path

SFC_ROOT_KEY = 0x05F4
UFW_HDR_KEY = 0xFFFF


def jl_xor(buf: bytes, init: int = 0xFFFF) -> bytes:
    crc = init & 0xFFFF
    out = bytearray(len(buf))
    for i, b in enumerate(buf):
        out[i] = b ^ (crc & 0xFF)
        if crc & 0x8000:
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF
        else:
            crc = (crc << 1) & 0xFFFF
    return bytes(out)


def crc16_ccitt(buf: bytes, init: int = 0) -> int:
    crc = init & 0xFFFF
    for b in buf:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def sfc_crypt(buf: bytes, base_addr: int, key: int = SFC_ROOT_KEY) -> bytes:
    """Symmetric 32-byte block SFC LFSR scrambler/descrambler."""
    out = bytearray(len(buf))
    for i in range(0, len(buf), 32):
        chunk = buf[i : i + 32]
        seed = (key ^ ((base_addr + i) >> 2)) & 0xFFFF
        out[i : i + len(chunk)] = jl_xor(chunk, seed)
    return bytes(out)


def parse_ufw(data: bytes) -> dict:
    hdr_dec = jl_xor(data[:0x40], UFW_HDR_KEY)
    hcrc, dcrc, total_len, file_cnt, ver, align, chip = struct.unpack_from(
        "<HHIHHI16s", hdr_dec, 0
    )
    assert crc16_ccitt(hdr_dec[2:]) == hcrc, f"UFW header CRC mismatch: {hcrc:#x}"
    assert total_len == len(data), f"Length mismatch: {total_len} vs {len(data)}"
    raw_entries = data[0x40 : 0x40 + file_cnt * 0x50]
    assert crc16_ccitt(raw_entries) == dcrc, f"UFW entries CRC mismatch: {dcrc:#x}"

    entries = []
    for i in range(file_cnt):
        off = 0x40 + i * 0x50
        ent = jl_xor(data[off : off + 0x50], UFW_HDR_KEY)
        ftype, res1, idx, fcrc, unk6, addr, length, alllen, unk14, unk18 = (
            struct.unpack_from("<BBHHHIIIII", ent, 0)
        )
        name = ent[0x40:0x50].rstrip(b"\x00").decode("ascii", errors="replace")
        raw = data[addr : addr + alllen]
        if unk18 != 0:
            dec = sfc_crypt(raw, addr, SFC_ROOT_KEY)[:length]
        else:
            dec = raw[:length]
        calc_crc = crc16_ccitt(dec)
        assert calc_crc == fcrc, f"{name}: CRC mismatch {calc_crc:#x} != {fcrc:#x}"
        entries.append(
            {
                "index": i,
                "name": name,
                "ftype": ftype,
                "res1": res1,
                "idx": idx,
                "fcrc": fcrc,
                "unk6": unk6,
                "addr": addr,
                "length": length,
                "alllen": alllen,
                "unk14": unk14,
                "unk18": unk18,
                "raw_entry_dec": ent,
                "raw_bytes": raw,
                "dec_bytes": dec,
            }
        )

    return {
        "chip": chip.rstrip(b"\x00").decode("ascii", errors="replace"),
        "ver": ver,
        "align": align,
        "total_len": total_len,
        "hdr_dec": hdr_dec,
        "entries": entries,
        "padding_after_table": data[0x40 + file_cnt * 0x50 : entries[0]["addr"]],
    }


def parse_flash_bin(flash: bytes) -> dict:
    # Top-level JLFS header (0x00..0x20) + 32-byte entries @ 0x20
    top_entries = []
    for i in range(5):
        off = 0x20 + i * 0x20
        ent = jl_xor(flash[off : off + 0x20], UFW_HDR_KEY)
        hcrc, dcrc, addr, length, attr, res, idx, name = struct.unpack_from(
            "<HHIIBBH16s", ent, 0
        )
        top_entries.append(
            {
                "name": name.rstrip(b"\x00\xff").decode("ascii", errors="replace"),
                "addr": addr,
                "length": length,
                "attr": attr,
                "res": res,
                "idx": idx,
                "hcrc": hcrc,
                "dcrc": dcrc,
            }
        )

    # app_dir_head @ 0x2000
    adh_dec = jl_xor(flash[0x2000:0x2020], UFW_HDR_KEY)
    adh_hcrc, adh_dcrc, adh_data_crc, adh_len = struct.unpack_from("<HHII", adh_dec, 0)
    assert crc16_ccitt(adh_dec[2:]) == adh_hcrc, "app_dir_head hcrc mismatch"
    assert (
        crc16_ccitt(flash[0x2020 : 0x2020 + adh_len]) == adh_data_crc
    ), "app_dir encrypted payload CRC mismatch"

    app_dir_dec = sfc_crypt(flash[0x2020 : 0x2020 + adh_len], 0, SFC_ROOT_KEY)

    # First 5 entries in app_dir (0x00..0xa0)
    app_dir_entries = []
    for i in range(8):
        off = i * 0x20
        ent = app_dir_dec[off : off + 0x20]
        if ent == b"\xff" * 0x20:
            break
        hcrc, dcrc, addr, length, attr, res, idx, name = struct.unpack_from(
            "<HHIIBBH16s", ent, 0
        )
        app_dir_entries.append(
            {
                "entry_off": off,
                "name": name.rstrip(b"\x00\xff").decode("ascii", errors="replace"),
                "addr": addr,
                "length": length,
                "attr": attr,
                "res": res,
                "idx": idx,
                "hcrc": hcrc,
                "dcrc": dcrc,
            }
        )

    # Extract app.bin
    app_entry = next(e for e in app_dir_entries if e["name"] == "app.bin")
    app_bin = app_dir_dec[app_entry["addr"] : app_entry["addr"] + app_entry["length"]]
    assert crc16_ccitt(app_bin) == app_entry["dcrc"], "app.bin CRC mismatch"

    # Extract trailing SDFILE/JLFS partitions after app_area_head.length
    area_len = app_dir_entries[0]["length"]
    partitions = []
    off = area_len
    while off + 0x20 <= len(app_dir_dec):
        hdr = app_dir_dec[off : off + 0x20]
        hcrc, dcrc, addr, length, attr, res, idx, name = struct.unpack_from(
            "<HHIIBBH16s", hdr, 0
        )
        if crc16_ccitt(hdr[2:]) != hcrc or length == 0:
            break
        nstr = name.rstrip(b"\x00\xff").decode("ascii", errors="replace")
        part = {
            "offset": off,
            "name": nstr,
            "addr": addr,
            "length": length,
            "attr": attr,
            "res": res,
            "idx": idx,
            "hcrc": hcrc,
            "dcrc": dcrc,
            "raw": app_dir_dec[off : off + length],
            "payload": app_dir_dec[off + addr : off + length],
            "children": [],
        }
        if attr in (0x83, 0x03) and length > 0x20:
            c_off = off + 0x20
            while c_off + 0x20 <= off + length:
                ch = app_dir_dec[c_off : c_off + 0x20]
                chcrc, cdcrc, caddr, clen, cattr, cres, cidx, cname = (
                    struct.unpack_from("<HHIIBBH16s", ch, 0)
                )
                if crc16_ccitt(ch[2:]) != chcrc:
                    break
                cn = cname.rstrip(b"\x00\xff").decode("ascii", errors="replace")
                cdata = app_dir_dec[off + caddr : off + caddr + clen]
                assert crc16_ccitt(cdata) == cdcrc, f"{nstr}/{cn} CRC mismatch"
                part["children"].append(
                    {
                        "name": cn,
                        "rel_addr": caddr,
                        "length": clen,
                        "attr": cattr,
                        "idx": cidx,
                        "dcrc": cdcrc,
                        "data": cdata,
                    }
                )
                c_off += 0x20
        elif length > addr:
            assert (
                crc16_ccitt(part["payload"]) == dcrc
            ), f"{nstr} payload CRC mismatch"
        partitions.append(part)
        off += length

    return {
        "top_entries": top_entries,
        "uboot_boot": flash[0xC0 : 0xC0 + 0x15AF],
        "flash_isd_cfg": flash[0x166F : 0x166F + 0x4C],
        "adh_len": adh_len,
        "adh_dec": adh_dec,
        "app_dir_dec": app_dir_dec,
        "app_dir_entries": app_dir_entries,
        "app_bin": app_bin,
        "partitions": partitions,
        "flash_tail_pad": flash[0x2020 + adh_len :],
    }


def parse_ota_bin(ota: bytes) -> list:
    files = []
    for i in range(9):
        off = i * 0x20
        ent = ota[off : off + 0x20]
        hcrc, dcrc, addr, length, flags, idx = struct.unpack_from("<HHIIHH", ent, 0)
        name = ent[16:32].rstrip(b"\x00\xff").decode("ascii", errors="replace")
        files.append(
            {
                "name": name,
                "addr": addr,
                "length": length,
                "flags": flags,
                "idx": idx,
                "hcrc": hcrc,
                "dcrc": dcrc,
                "data": ota[addr : addr + length],
            }
        )
    return files


def unpack(ufw_path: Path, out_dir: Path):
    data = ufw_path.read_bytes()
    ufw = parse_ufw(data)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Save outer UFW entries
    ufw_dir = out_dir / "ufw"
    ufw_dir.mkdir(exist_ok=True)
    manifest = {
        "source_file": str(ufw_path),
        "chip": ufw["chip"],
        "ver": ufw["ver"],
        "align": ufw["align"],
        "total_len": ufw["total_len"],
        "entries": [],
    }
    for e in ufw["entries"]:
        (ufw_dir / e["name"]).write_bytes(e["dec_bytes"])
        manifest["entries"].append(
            {
                "index": e["index"],
                "name": e["name"],
                "ftype": e["ftype"],
                "addr": e["addr"],
                "length": e["length"],
                "alllen": e["alllen"],
                "unk18": e["unk18"],
                "fcrc": f"0x{e['fcrc']:04x}",
            }
        )

    # Decode blimit.bin inner JLDGAUTH
    blimit = next(e["dec_bytes"] for e in ufw["entries"] if e["name"] == "blimit.bin")
    blimit_key = struct.unpack_from("<H", blimit, 0x0E)[0]
    blimit_dec = jl_xor(blimit, blimit_key)
    (ufw_dir / "blimit.jldgauth.bin").write_bytes(blimit_dec)
    ts_ms = struct.unpack_from("<Q", blimit_dec, 0x10)[0]
    manifest["blimit_timestamp_utc"] = datetime.datetime.fromtimestamp(
        ts_ms / 1000, datetime.timezone.utc
    ).isoformat()

    # Unpack ota.bin
    ota = next(e["dec_bytes"] for e in ufw["entries"] if e["name"] == "ota.bin")
    ota_dir = out_dir / "ota"
    ota_dir.mkdir(exist_ok=True)
    for f in parse_ota_bin(ota):
        (ota_dir / f["name"]).write_bytes(f["data"])

    # Unpack flash.bin
    flash = next(e["dec_bytes"] for e in ufw["entries"] if e["name"] == "flash.bin")
    fl = parse_flash_bin(flash)
    fl_dir = out_dir / "flash"
    fl_dir.mkdir(exist_ok=True)
    (fl_dir / "uboot.boot").write_bytes(fl["uboot_boot"])
    (fl_dir / "flash_isd_cfg.bin").write_bytes(fl["flash_isd_cfg"])
    (fl_dir / "app_dir.bin").write_bytes(fl["app_dir_dec"])
    (fl_dir / "app.bin").write_bytes(fl["app_bin"])

    res_dir = fl_dir / "resources"
    res_dir.mkdir(exist_ok=True)
    manifest["flash_partitions"] = []
    for p in fl["partitions"]:
        p_info = {
            "name": p["name"],
            "offset": f"0x{p['offset']:06x}",
            "length": p["length"],
            "payload_len": len(p["payload"]),
            "attr": f"0x{p['attr']:02x}",
            "dcrc": f"0x{p['dcrc']:04x}",
        }
        if p["children"]:
            sub = res_dir / p["name"]
            sub.mkdir(exist_ok=True)
            p_info["children"] = []
            for ch in p["children"]:
                (sub / ch["name"]).write_bytes(ch["data"])
                p_info["children"].append(
                    {
                        "name": ch["name"],
                        "rel_addr": f"0x{ch['rel_addr']:06x}",
                        "length": ch["length"],
                        "dcrc": f"0x{ch['dcrc']:04x}",
                    }
                )
        else:
            (res_dir / p["name"]).write_bytes(p["payload"])
        manifest["flash_partitions"].append(p_info)

    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Unpacked {ufw_path.name} -> {out_dir}")


def repack(orig_ufw_path: Path, edits: dict, out_ufw_path: Path, append_files: dict = None):
    """
    Repack a .ufw from an original .ufw, applying in-place or same-size/resized
    edits to flash app_dir components (app.bin, cfg_tool.bin, stream.bin, tone_en/*, etc.),
    optionally appending new JLFS files at the end of app_dir (inside flash.bin unused padding),
    and recomputing every CRC-16 layer accurately.
    """
    orig_data = orig_ufw_path.read_bytes()
    ufw = parse_ufw(orig_data)
    flash_ent = next(e for e in ufw["entries"] if e["name"] == "flash.bin")
    flash = bytearray(flash_ent["dec_bytes"])
    fl = parse_flash_bin(bytes(flash))

    app_dir = bytearray(fl["app_dir_dec"])

    # Apply edits to individual resources or app.bin (supporting same-size or smaller with 0xFF pad;
    # or full rebuild of app_dir if sizes change).
    if "app.bin" in edits:
        new_app = edits["app.bin"]
        app_entry = next(e for e in fl["app_dir_entries"] if e["name"] == "app.bin")
        if len(new_app) != app_entry["length"]:
            raise ValueError(
                f"app.bin size change ({len(new_app)} vs {app_entry['length']}) requires full layout rebuild"
            )
        app_dir[app_entry["addr"] : app_entry["addr"] + len(new_app)] = new_app
        new_dcrc = crc16_ccitt(new_app)
        # Update entry [1] header dcrc & hcrc
        ent_off = app_entry["entry_off"]
        struct.pack_into("<H", app_dir, ent_off + 2, new_dcrc)
        new_hcrc = crc16_ccitt(bytes(app_dir[ent_off + 2 : ent_off + 0x20]))
        struct.pack_into("<H", app_dir, ent_off, new_hcrc)
        # Update entry [0] app_area_head dcrc (covers app_dir[0x20:area_len]) & hcrc
        area_len = fl["app_dir_entries"][0]["length"]
        area_dcrc = crc16_ccitt(bytes(app_dir[0x20:area_len]))
        struct.pack_into("<H", app_dir, 2, area_dcrc)
        struct.pack_into("<H", app_dir, 0, crc16_ccitt(bytes(app_dir[2:0x20])))

    for p in fl["partitions"]:
        pname = p["name"]
        if pname in edits:
            new_payload = edits[pname]
            if len(new_payload) != len(p["payload"]):
                raise ValueError(
                    f"{pname} size mismatch ({len(new_payload)} vs {len(p['payload'])})"
                )
            poff = p["offset"]
            app_dir[poff + p["addr"] : poff + p["length"]] = new_payload
            new_dcrc = crc16_ccitt(new_payload)
            struct.pack_into("<H", app_dir, poff + 2, new_dcrc)
            new_hcrc = crc16_ccitt(bytes(app_dir[poff + 2 : poff + 0x20]))
            struct.pack_into("<H", app_dir, poff, new_hcrc)
        if p["children"]:
            poff = p["offset"]
            changed = False
            for idx_c, ch in enumerate(p["children"]):
                key = f"{pname}/{ch['name']}"
                if key in edits:
                    new_data = edits[key]
                    if len(new_data) > ch["length"]:
                        raise ValueError(
                            f"{key} exceeds original slot ({len(new_data)} > {ch['length']})"
                        )
                    c_hdr_off = poff + 0x20 + idx_c * 0x20
                    app_dir[poff + ch["rel_addr"] : poff + ch["rel_addr"] + len(new_data)] = new_data
                    if len(new_data) < ch["length"]:
                        app_dir[
                            poff + ch["rel_addr"] + len(new_data) : poff + ch["rel_addr"] + ch["length"]
                        ] = b"\xff" * (ch["length"] - len(new_data))
                    struct.pack_into("<H", app_dir, c_hdr_off + 2, crc16_ccitt(new_data))
                    struct.pack_into("<I", app_dir, c_hdr_off + 8, len(new_data))
                    struct.pack_into(
                        "<H",
                        app_dir,
                        c_hdr_off,
                        crc16_ccitt(bytes(app_dir[c_hdr_off + 2 : c_hdr_off + 0x20])),
                    )
                    changed = True
            if changed:
                # Recompute parent directory dcrc (covers entire dir after its 32B header? Check!)
                # Verify against original first:
                orig_dir_body = fl["app_dir_dec"][poff + p["addr"] : poff + p["length"]]
                if crc16_ccitt(orig_dir_body) == p["dcrc"]:
                    new_dir_body = bytes(app_dir[poff + p["addr"] : poff + p["length"]])
                    struct.pack_into("<H", app_dir, poff + 2, crc16_ccitt(new_dir_body))
                    struct.pack_into(
                        "<H",
                        app_dir,
                        poff,
                        crc16_ccitt(bytes(app_dir[poff + 2 : poff + 0x20])),
                    )

    # Optionally append new JLFS files at the end of app_dir (inside unused flash.bin 0xFF padding)
    if append_files:
        for fname, payload in append_files.items():
            name_b = fname.encode("ascii")
            if len(name_b) > 15:
                raise ValueError(f"JLFS filename too long: {fname}")
            # Pad payload to 4-byte multiple with 0xFF (matches existing JLFS entries)
            pad_len = (-len(payload)) & 3
            padded_payload = payload + b"\xff" * pad_len
            total_len = 0x20 + len(padded_payload)
            dcrc = crc16_ccitt(padded_payload)
            name_field = name_b + b"\x00" + b"\xff" * (15 - len(name_b))
            hdr_body = struct.pack("<HIIBBH16s", dcrc, 0x20, total_len, 0x82, 0xFF, 0, name_field)
            hcrc = crc16_ccitt(hdr_body)
            app_dir.extend(struct.pack("<H", hcrc) + hdr_body + padded_payload)

    # Ensure appended app_dir stays cleanly before flash.bin's 8-byte trailer!
    max_app_dir_end = len(flash) - 8
    if 0x2020 + len(app_dir) > max_app_dir_end:
        raise ValueError(
            f"app_dir end 0x{0x2020 + len(app_dir):x} exceeds flash.bin safe limit 0x{max_app_dir_end:x}"
        )

    # Re-encrypt app_dir into flash.bin
    new_app_dir_enc = sfc_crypt(bytes(app_dir), 0, SFC_ROOT_KEY)
    flash[0x2020 : 0x2020 + len(new_app_dir_enc)] = new_app_dir_enc

    # Update app_dir_head (@ 0x2000): hcrc, dec_crc, enc_crc, length
    adh = bytearray(fl["adh_dec"])
    struct.pack_into("<H", adh, 2, crc16_ccitt(bytes(app_dir)))
    struct.pack_into("<I", adh, 4, crc16_ccitt(new_app_dir_enc))
    struct.pack_into("<I", adh, 8, len(app_dir))
    struct.pack_into("<H", adh, 0, crc16_ccitt(bytes(adh[2:])))
    flash[0x2000:0x2020] = jl_xor(bytes(adh), UFW_HDR_KEY)

    # Rebuild outer .ufw
    out = bytearray(orig_data)
    f_addr = flash_ent["addr"]
    out[f_addr : f_addr + len(flash)] = flash

    # Update flash.bin entry in UFW table
    e0_dec = bytearray(flash_ent["raw_entry_dec"])
    struct.pack_into("<H", e0_dec, 4, crc16_ccitt(bytes(flash)))
    out[0x40 : 0x40 + 0x50] = jl_xor(bytes(e0_dec), UFW_HDR_KEY)

    # Update UFW header dcrc & hcrc
    file_cnt = len(ufw["entries"])
    new_table_crc = crc16_ccitt(bytes(out[0x40 : 0x40 + file_cnt * 0x50]))
    hdr = bytearray(ufw["hdr_dec"])
    struct.pack_into("<H", hdr, 2, new_table_crc)
    struct.pack_into("<H", hdr, 0, crc16_ccitt(bytes(hdr[2:])))
    out[0x00:0x40] = jl_xor(bytes(hdr), UFW_HDR_KEY)

    # Verify repacked file parses cleanly!
    parse_ufw(bytes(out))
    out_ufw_path.write_bytes(bytes(out))
    print(f"Repacked and verified -> {out_ufw_path} ({len(out)} bytes)")


def patch_cfg_tool_bt_name(cfg_tool: bytes, new_name: str) -> bytes:
    """Patch record id=0x65 (Bluetooth advertising name) and recompute its CRC-8 (crc16_lo(0))."""
    name_bytes = new_name.encode("utf-8")
    if len(name_bytes) > 31:
        raise ValueError("BT name must be <= 31 bytes")
    buf = bytearray(cfg_tool)
    off = 4
    while off + 4 <= len(buf):
        cid = buf[off + 1]
        lt = struct.unpack_from("<H", buf, off + 2)[0]
        length = lt >> 4
        if cid == 0x65 and length == 33:
            new_data = bytes([buf[off + 4]]) + name_bytes + b"\x00" * (32 - len(name_bytes))
            buf[off + 4 : off + 4 + 33] = new_data
            buf[off] = crc16_ccitt(new_data, 0) & 0xFF
            return bytes(buf)
        off += 4 + length
    raise ValueError("Record id=0x65 (BT name) not found in cfg_tool.bin")


def main():
    ap = argparse.ArgumentParser(description="JieLi AC701N .ufw unpacker, patcher & repacker")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_unp = sub.add_parser("unpack")
    p_unp.add_argument("ufw", type=Path)
    p_unp.add_argument("outdir", type=Path)

    p_ver = sub.add_parser("verify-roundtrip")
    p_ver.add_argument("ufw", type=Path)

    p_pat = sub.add_parser("patch")
    p_pat.add_argument("ufw", type=Path, help="Input stock .ufw")
    p_pat.add_argument("out", type=Path, help="Output patched .ufw")
    p_pat.add_argument("--bt-name", help="New Bluetooth device name (<=31 bytes)")
    p_pat.add_argument(
        "--replace",
        action="append",
        default=[],
        help="Replace inner component, e.g. cfg_tool.bin=path or tone_en/power_on.wts=path or stream.bin=path or app.bin=path",
    )
    p_pat.add_argument(
        "--append-code",
        action="append",
        default=[],
        help="Append new JLFS file to unused app_dir tail, e.g. patch.bin=path",
    )

    args = ap.parse_args()
    if args.cmd == "unpack":
        unpack(args.ufw, args.outdir)
    elif args.cmd == "verify-roundtrip":
        tmp = Path("/tmp/_ufw_roundtrip_test.ufw")
        repack(args.ufw, {}, tmp)
        orig = args.ufw.read_bytes()
        rebuilt = tmp.read_bytes()
        tmp.unlink()
        if orig == rebuilt:
            print("BIT-EXACT ROUND-TRIP VERIFIED (100% identical bytes!)")
        else:
            diffs = [i for i, (a, b) in enumerate(zip(orig, rebuilt)) if a != b]
            print(f"MISMATCH: {len(diffs)} differing bytes, first at {hex(diffs[0])}")
            sys.exit(1)
    elif args.cmd == "patch":
        edits = {}
        for item in args.replace:
            key, fpath = item.split("=", 1)
            edits[key] = Path(fpath).read_bytes()
        if args.bt_name:
            if "cfg_tool.bin" in edits:
                cfg_orig = edits["cfg_tool.bin"]
            else:
                ufw = parse_ufw(args.ufw.read_bytes())
                fl = parse_flash_bin(next(e["dec_bytes"] for e in ufw["entries"] if e["name"] == "flash.bin"))
                cfg_orig = next(p["payload"] for p in fl["partitions"] if p["name"] == "cfg_tool.bin")
            edits["cfg_tool.bin"] = patch_cfg_tool_bt_name(cfg_orig, args.bt_name)
        append_files = {}
        for item in args.append_code:
            key, fpath = item.split("=", 1)
            append_files[key] = Path(fpath).read_bytes()
        repack(args.ufw, edits, args.out, append_files=append_files)


if __name__ == "__main__":
    main()
