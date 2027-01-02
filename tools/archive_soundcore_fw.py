#!/usr/bin/env python3
"""
Soundcore OTA Firmware Archiver

Queries Anker / Soundcore's OTA check_update API across international (global, EU),
China (CN), beta, and CI environments, deduplicates binaries by MD5, verifies
checksums, and generates a clean, shareable archive with index.json, INDEX.md,
SHA256SUMS.txt, and MD5SUMS.txt.

Uses Python 3 stdlib only (no external pip packages required).

Examples:
  # Archive specific models across all 7 environments (global, eu, cn, beta, cn-beta, ci, cn-ci)
  python3 tools/archive_soundcore_fw.py --models A3878 A3959 --out build/fw_archive

  # Archive built-in list of known Soundcore models (metadata-only dry run first)
  python3 tools/archive_soundcore_fw.py --known --out build/fw_archive --metadata-only

  # Discover & archive ALL models across A3000-A3999 + D1200-D1299 (resumable)
  python3 tools/archive_soundcore_fw.py --discover --out build/fw_archive

  # Discover including letter suffixes (e.g. D1202C) and multi-version sweep
  python3 tools/archive_soundcore_fw.py --discover --probe-suffixes --sweep-versions --out build/fw_archive
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

HOSTS: dict[str, str] = {
    "global": "https://speaker.eufylife.com",
    "eu": "https://speaker-eu.eufylife.com",
    "cn": "https://speaker-api.anker-in.com",
    "beta": "https://speaker-beta.eufylife.com",
    "cn-beta": "https://speaker-api-beta.anker-in.com",
    "ci": "https://speaker-ci.eufylife.com",
    "cn-ci": "https://speaker-api-ci.anker-in.com",
}

API_SECRET = "FA77F824B"
API_PATH = "/v1/speaker/check_update"

DEFAULT_DISCOVER_RANGES = "A3000-A3099,A3300-A3399,A3500-A3599,A3800-A3999,A6600-A6699,D1100-D1499"
DEFAULT_SUFFIXES = "ABCDEFGHLMNPRSWZ"
DEFAULT_SWEEP_VERSIONS = [
    "0.00",
    "01.00",
    "02.00",
    "03.00",
    "04.00",
    "05.00",
    "06.00",
    "07.00",
    "08.00",
    "09.00",
]

# Curated starter list of known Soundcore headphones, earbuds, and speakers
KNOWN_MODELS: list[str] = [
    # Over-ear / On-ear Headphones (Q / Life / Space / H / PowerConf)
    "A3004", "A3012", "A3023", "A3025", "A3026", "A3027", "A3028", "A3029",
    "A3030", "A3031", "A3032", "A3033", "A3035", "A3040", "A3045", "A3050",
    "A3051", "A3062", "A3511",
    # Open-ear / Clip / Gaming / Sport
    "A3330", "A3331", "A3388", "A3811", "A3830", "A3850",
    "A3871", "A3872", "A3873", "A3874", "A3875", "A3876", "A3878", "A3879",
    "A3961", "A3965", "A3968",
    # Sleep series
    "A6610", "A6611",
    # TWS Earbuds (Liberty / Life / Space / P-series / R-series / Spirit)
    "A3902", "A3904", "A3908", "A3909", "A3910", "A3912", "A3913", "A3916",
    "A3918", "A3919", "A3922", "A3926", "A3927", "A3928", "A3930", "A3931",
    "A3933", "A3935", "A3936", "A3937", "A3939", "A3940", "A3941", "A3943",
    "A3944", "A3945", "A3947", "A3948", "A3949", "A3951", "A3952", "A3953",
    "A3954", "A3955", "A3956", "A3957", "A3958", "A3959", "A3960",
    "A3981", "A3982", "A3983", "A3991", "A3992", "A3993", "A3994", "A3995",
    # 2025/2026 D1-series (C50i, AeroClip 2, P31i/R60i NC, Liberty 5 Pro/Max, P42i, Liberty Buds 2, Sleep A30, Space 2/Pro, Q31i)
    "D1101", "D1105", "D1202", "D1202C", "D1203", "D1204", "D1205", "D1206",
    "D1301", "D1402", "D1404", "D1406",
]


def _sign_headers() -> dict[str, str]:
    ts = str(int(time.time()))
    token = hashlib.md5((ts + API_SECRET).encode("utf-8")).hexdigest()
    return {
        "Content-Type": "application/json",
        "timestamp": ts,
        "token": token,
        "AnkerBG": "SPEAKER",
        "X-App-Key": "soundcore",
        "User-Agent": "Soundcore-Firmware-Archiver/1.0",
    }


def check_update(
    env: str,
    product_code: str,
    version: str = "0.00",
    timeout: float = 12.0,
    retries: int = 3,
) -> dict[str, Any] | None:
    host = HOSTS[env]
    payload = json.dumps({"product_code": product_code, "version": version}).encode("utf-8")

    for attempt in range(retries):
        req = urllib.request.Request(
            f"{host}{API_PATH}",
            data=payload,
            headers=_sign_headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw)
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt + 1 < retries:
                time.sleep(1.5 * (2**attempt))
                continue
            return None
        except Exception:
            if attempt + 1 < retries:
                time.sleep(1.0 * (2**attempt))
                continue
            return None
    return None


def extract_packages(resp: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not resp or not isinstance(resp, dict):
        return []
    pkgs: list[dict[str, Any]] = []
    for key in ("lastPackage", "otherPackage"):
        val = resp.get(key)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, dict) and item.get("url"):
                    pkgs.append(item)
        elif isinstance(val, dict) and val.get("url"):
            pkgs.append(val)
    return pkgs


def sanitize_filename(name: str) -> str:
    name = os.path.basename(name.strip())
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name)
    name = name.strip("._")
    return name or "firmware.bin"


def filename_from_pkg(pkg: dict[str, Any]) -> str:
    ext = pkg.get("ext") if isinstance(pkg.get("ext"), dict) else {}
    raw_name = ext.get("file_name") or ""
    if not raw_name:
        parsed = urllib.parse.urlparse(pkg.get("url", ""))
        raw_name = os.path.basename(parsed.path)
    # Strip leading millisecond timestamp prefix like 1737108477247078_
    raw_name = re.sub(r"^\d{13,18}_", "", raw_name)
    return sanitize_filename(raw_name)


def expand_ranges(spec: str) -> list[str]:
    codes: list[str] = []
    for part in spec.split(","):
        part = part.strip().upper()
        if not part:
            continue
        if "-" not in part:
            codes.append(part)
            continue
        lo, hi = part.split("-", 1)
        m1 = re.match(r"^([A-Z]+)(\d+)$", lo.strip())
        m2 = re.match(r"^([A-Z]+)(\d+)$", hi.strip())
        if not m1 or not m2 or m1.group(1) != m2.group(1):
            raise ValueError(f"Invalid range segment: {part!r} (expected e.g. A3000-A3999)")
        prefix = m1.group(1)
        width = len(m1.group(2))
        start, end = int(m1.group(2)), int(m2.group(2))
        if start > end:
            raise ValueError(f"Range start > end: {part!r}")
        for n in range(start, end + 1):
            codes.append(f"{prefix}{n:0{width}d}")
    return codes


def hash_file(path: Path) -> tuple[str, str, int]:
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha256.update(chunk)
            size += len(chunk)
    return md5.hexdigest(), sha256.hexdigest(), size


def encode_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    path = urllib.parse.quote(parts.path, safe="/:@!$&'()*+,;=-._~%")
    query = urllib.parse.quote(parts.query, safe="=&/:@!$'()*+,;?-._~%")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, query, parts.fragment))


def download_verified(
    urls: list[str],
    dest: Path,
    expected_md5: str,
    timeout: float = 60.0,
    retries: int = 3,
) -> tuple[str, str, int, str]:
    """Download from the first working mirror URL, verifying MD5 atomically."""
    if dest.exists():
        actual_md5, actual_sha256, size = hash_file(dest)
        if not expected_md5 or actual_md5 == expected_md5.lower():
            return actual_md5, actual_sha256, size, "cached"

    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    last_err: Exception | None = None

    for url in urls:
        safe_url = encode_url(url)
        for attempt in range(retries):
            try:
                req = urllib.request.Request(
                    safe_url,
                    headers={"User-Agent": "Soundcore-Firmware-Archiver/1.0"},
                )
                md5 = hashlib.md5()
                sha256 = hashlib.sha256()
                size = 0
                with urllib.request.urlopen(req, timeout=timeout) as resp, tmp.open("wb") as out:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        out.write(chunk)
                        md5.update(chunk)
                        sha256.update(chunk)
                        size += len(chunk)
                actual_md5 = md5.hexdigest()
                if expected_md5 and actual_md5 != expected_md5.lower():
                    raise ValueError(
                        f"MD5 mismatch for {url}: expected {expected_md5}, got {actual_md5}"
                    )
                tmp.replace(dest)
                return actual_md5, sha256.hexdigest(), size, url
            except Exception as e:
                last_err = e
                if tmp.exists():
                    try:
                        tmp.unlink()
                    except OSError:
                        pass
                if attempt + 1 < retries:
                    time.sleep(1.5 * (2**attempt))

    raise RuntimeError(f"Failed downloading {dest.name}: {last_err}")


def format_ts(ts: int | None) -> str:
    if not ts:
        return ""
    try:
        return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return ""


def load_json(path: Path, default: Any) -> Any:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return default
    return default


def save_json_atomic(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def choose_rel_path(code: str, version: str, md5_hex: str, orig_name: str, existing_names: set[str]) -> str:
    safe_ver = re.sub(r"[^A-Za-z0-9._-]+", "_", (version or "unknown").strip()) or "unknown"
    candidate = f"{code}/{orig_name}"
    if candidate not in existing_names:
        existing_names.add(candidate)
        return candidate
    short_md5 = (md5_hex or "nomd5")[:8]
    candidate = f"{code}/v{safe_ver}_{short_md5}_{orig_name}"
    existing_names.add(candidate)
    return candidate


# Friendly display names for product codes whose API metadata is generic or shares regional aliases
DISPLAY_NAMES: dict[str, str] = {
    "A3004": "Q20i",
    "A3005": "Q11i",
    "A3012": "H30i",
    "A3025": "Life Q20",
    "A3027": "Life Q35",
    "A3028": "Life Q30",
    "A3029": "Life Tune",
    "A3035": "Space One",
    "A3040": "Space Q45",
    "A3045": "Life Q20+",
    "A3062": "Space One Pro",
    "A3330": "C30i / C20i",
    "A3331": "C40i",
    "A3388": "AeroClip",
    "A3395": "Rave Neo (A3395)",
    "A3850": "VR P10",
    "A3871": "AeroFit Pro",
    "A3872": "AeroFit",
    "A3873": "V30i",
    "A3874": "AeroFit 2",
    "A3875": "AeroFit 2 Pro",
    "A3876": "V20i",
    "A3878": "V40i",
    "A3909": "Liberty 2 Pro",
    "A3910": "Liberty Air 2",
    "A3913": "Liberty 2",
    "A3918": "Spirit X2",
    "A3919": "Life P2",
    "A3926": "Liberty Neo 2",
    "A3927": "Life A1",
    "A3930": "Liberty 2 Pro+",
    "A3931": "Life Dot 2 NC",
    "A3933": "Life Note 3",
    "A3935": "Life A2 NC",
    "A3935W": "Life A2 NC+",
    "A3936": "Space A40",
    "A3937": "P41i",
    "A3939": "Life P3",
    "A3943": "Life Note C",
    "A3944": "Life P2 Mini",
    "A3945": "Life Note 3S",
    "A3947": "Liberty 4 NC",
    "A3948": "A20i",
    "A3949": "P20i / P25i / R50i",
    "A3951": "Liberty Air 2 Pro",
    "A3952": "Liberty 3 Pro",
    "A3953": "Liberty 4",
    "A3954": "Liberty 4 Pro",
    "A3955": "P40i",
    "A3956": "Liberty 5 Pro (A3956)",
    "A3957": "Liberty 5",
    "A3958": "A30i",
    "A3959": "P30i / R50i NC",
    "A3961": "Sport X10 / Spirit X10",
    "A3968": "Sport X20",
    "A3982": "Life Dot 3i",
    "A3983": "Life Note 3i",
    "A3992": "Life A3i",
    "A3993": "Life P3i",
    "A3994": "K20i",
    "A6610": "Sleep A10",
    "A6611": "Sleep A20",
    "D1101": "C50i",
    "D1102": "AeroClip 2 Pro",
    "D1105": "AeroClip 2",
    "D1200": "Liberty Buds",
    "D1202": "P31i",
    "D1202C": "R60i NC",
    "D1203": "Liberty 5 Pro",
    "D1204": "Liberty 5 Pro Max",
    "D1205": "P42i",
    "D1206": "Liberty Buds 2",
    "D1301": "Sleep A30",
    "D1301S": "Sleep A30 Special",
    "D1302": "Sleep Earbuds 4 Pro (Sleep A40 Pro)",
    "D1303": "Sleep Earbuds 4 (Sleep A40)",
    "D1402": "Space 2",
    "D1404": "Q31i",
    "D1406": "Space 2 Pro",
    "D1407": "Space 2 Pro Max",
}


def resolve_display_name(code: str, api_names: list[str]) -> str:
    if code in DISPLAY_NAMES:
        return DISPLAY_NAMES[code]
    cleaned = [n.strip() for n in api_names if n and n.strip().upper() != code.upper()]
    if cleaned:
        return sorted(cleaned, key=lambda s: (len(s), s))[0]
    return code


def format_size(size_b: int) -> str:
    if size_b >= 1024 * 1024:
        return f"{size_b / (1024 * 1024):.2f} MB"
    return f"{size_b / 1024:.1f} KB"


def write_archive_reports(out_dir: Path, catalog: dict[str, Any]) -> None:
    """Write index.json, README.md, per-model README.md, SHA256SUMS.txt, and MD5SUMS.txt."""
    entries = catalog["entries"]
    sorted_keys = sorted(
        entries.keys(),
        key=lambda k: (
            entries[k]["product_code"],
            entries[k].get("primary_version", ""),
            entries[k].get("file_name", ""),
            k,
        ),
    )

    catalog["updated_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    catalog["total_unique_files"] = len(sorted_keys)
    catalog["total_models"] = len({entries[k]["product_code"] for k in sorted_keys})
    save_json_atomic(out_dir / "index.json", catalog)

    sha_lines: list[str] = []
    md5_lines: list[str] = []
    by_model: dict[str, list[dict[str, Any]]] = {}
    for k in sorted_keys:
        e = entries[k]
        by_model.setdefault(e["product_code"], []).append(e)
        rel = e.get("rel_path", "")
        local_path = out_dir / rel if rel else None
        if local_path and local_path.exists():
            if e.get("sha256"):
                sha_lines.append(f"{e['sha256']}  {rel}")
            if e.get("md5"):
                md5_lines.append(f"{e['md5']}  {rel}")

    total_bytes = sum(e.get("size", 0) for e in entries.values())
    date_only = catalog["updated_utc"][:10]

    # Build per-model summary rows + per-model README.md inside each product folder
    model_rows: list[str] = []
    for code in sorted(by_model.keys()):
        items = by_model[code]
        all_names = [n for it in items for n in it.get("product_names", [])]
        display = resolve_display_name(code, all_names)
        vers = sorted({v for it in items for v in it.get("versions_seen", []) if v})
        envs = sorted({env for it in items for env in it.get("envs_seen", []) if env})
        exts = sorted({Path(it.get("file_name", "")).suffix.lower() or ".bin" for it in items})
        m_bytes = sum(it.get("size", 0) for it in items)
        dir_path = out_dir / code
        dir_link = f"[`{code}/`]({code}/)" if dir_path.exists() else f"`{code}/`"
        model_rows.append(
            f"| **{display}** | `{code}` | {dir_link} | {len(items)} | `{', '.join(vers)}` | {', '.join(envs)} | `{', '.join(exts)}` | {format_size(m_bytes)} |"
        )

        # Write <CODE>/README.md when model directory exists
        if dir_path.exists():
            m_lines = [
                f"# Soundcore {display} (`{code}`)",
                "",
                f"[← Back to full archive](../README.md)",
                "",
                "| File | Versions Seen | Envs | Size | Date | MD5 | SHA-256 |",
                "|---|---|---|---:|---|---|---|",
            ]
            for it in items:
                rel = it.get("rel_path", "")
                fname = Path(rel).name if rel else it.get("file_name", "")
                f_link = f"[`{fname}`]({urllib.parse.quote(fname)})" if (dir_path / fname).exists() else f"`{fname}`"
                v_str = ", ".join(sorted(it.get("versions_seen", [])))
                e_str = ", ".join(sorted(it.get("envs_seen", [])))
                d_str = format_ts(it.get("latest_update_time"))
                m_lines.append(
                    f"| {f_link} | `{v_str}` | {e_str} | {format_size(it.get('size', 0))} | {d_str} | `{it.get('md5', '')}` | `{(it.get('sha256') or '')[:16]}…` |"
                )
            changelogs = sorted(
                {
                    (s.get("version", ""), s.get("env", ""), (s.get("change_log") or "").strip().replace("\n", " "))
                    for it in items
                    for s in it.get("sources", [])
                    if (s.get("change_log") or "").strip()
                }
            )
            if changelogs:
                m_lines += ["", "## Changelogs", ""]
                for ver, env, log in changelogs:
                    m_lines.append(f"- **`v{ver}` ({env})**: {log}")
            (dir_path / "README.md").write_text("\n".join(m_lines) + "\n", encoding="utf-8")

    # Build root README.md for the firmware-archive branch
    readme_lines: list[str] = [
        "# Soundcore Stock Firmware Archive",
        "",
        "Verified archive of official Anker / Soundcore OTA firmware images across **international (`global`, `eu`), China (`cn`), `beta`, `cn-beta`, `ci`, and `cn-ci`** servers.",
        "",
        "> **Looking for the V40i (`A3878`) custom firmware project, patches, and OTA flasher?** Switch back to the [`main`](https://github.com/i3130002/SoundCore-V40i-Improved-Firmware/tree/main) branch.",
        "",
        "## Archive Stats",
        "",
        f"- **Last updated**: `{date_only}` (`{catalog['updated_utc']}`)",
        f"- **Models archived**: **{catalog['total_models']}**",
        f"- **Unique verified binaries**: **{catalog['total_unique_files']}** ({format_size(total_bytes)} total)",
        "- **Checksums**: [`SHA256SUMS.txt`](SHA256SUMS.txt) · [`MD5SUMS.txt`](MD5SUMS.txt) · [`index.json`](index.json)",
        "",
        "> **Warning**: Always verify your exact hardware model code and checksums before flashing. Beta/CI builds are preserved here for research and diffing — do not flash beta/CI binaries blindly onto daily-driver hardware.",
        "",
        "---",
        "",
        "## Browse by Product",
        "",
        "Click any folder in the **Directory** column to view all versions, changelogs, checksums, and direct downloads for that model.",
        "",
        "| Product | Model | Directory | Files | Versions Seen | Envs | Formats | Total Size |",
        "|---|---|---|---:|---|---|---|---:|",
    ]
    readme_lines.extend(model_rows)

    readme_lines += [
        "",
        "---",
        "",
        "## How to Download New Firmwares & Replicate This Archive",
        "",
        "This archive was generated with [`archive_soundcore_fw.py`](archive_soundcore_fw.py) (Python 3 stdlib only — no external `pip` packages needed).",
        "",
        "### 1. How the Soundcore OTA API Works",
        "",
        "Soundcore's OTA servers accept unauthenticated signed `POST` requests to `/v1/speaker/check_update` across 7 live environments:",
        "",
        "| Environment | Base URL |",
        "|---|---|",
        "| `global` | `https://speaker.eufylife.com` |",
        "| `eu` | `https://speaker-eu.eufylife.com` |",
        "| `cn` | `https://speaker-api.anker-in.com` |",
        "| `beta` | `https://speaker-beta.eufylife.com` |",
        "| `cn-beta` | `https://speaker-api-beta.anker-in.com` |",
        "| `ci` | `https://speaker-ci.eufylife.com` |",
        "| `cn-ci` | `https://speaker-api-ci.anker-in.com` |",
        "",
        "Required headers & body:",
        "- `Content-Type: application/json`",
        "- `AnkerBG: SPEAKER`",
        "- `X-App-Key: soundcore`",
        "- `timestamp: <unix_seconds>`",
        "- `token: md5(timestamp + \"FA77F824B\")`",
        "- JSON body: `{\"product_code\": \"A3959\", \"version\": \"0.00\"}`",
        "",
        "### 2. Commands to Download or Refresh",
        "",
        "```bash",
        "# Download all available versions for specific model(s) across all 7 servers",
        "python3 archive_soundcore_fw.py --models A3878 A3959 --out ./soundcore_archive",
        "",
        "# Download the full curated catalog of known Soundcore earbuds & headphones",
        "python3 archive_soundcore_fw.py --known --probe-suffixes --out ./soundcore_archive",
        "",
        "# Discover & download ALL models across full product-code ranges (A3xxx, A66xx, D1xxx)",
        "python3 archive_soundcore_fw.py --discover --out ./soundcore_archive",
        "",
        "# Preview what's available without downloading binaries",
        "python3 archive_soundcore_fw.py --discover --metadata-only --out ./soundcore_archive",
        "",
        "# Refresh an existing archive (skips already-verified files, only fetches new MD5s)",
        "python3 archive_soundcore_fw.py --known --discover --rescan --out ./soundcore_archive",
        "",
        "# Filter to production servers only or JieLi .ufw files only",
        "python3 archive_soundcore_fw.py --known --envs global,eu,cn --ext .ufw --out ./soundcore_archive",
        "```",
        "",
        "### 3. Verify Downloaded Files",
        "",
        "```bash",
        "sha256sum -c SHA256SUMS.txt",
        "md5sum -c MD5SUMS.txt",
        "```",
        "",
        "---",
        "",
        "<details>",
        f"<summary><strong>Complete File Index ({len(sorted_keys)} unique binaries)</strong></summary>",
        "",
        "| Product | Model | Versions Seen | Envs | Size | Date | File | MD5 |",
        "|---|---|---|---|---:|---|---|---|",
    ]

    for k in sorted_keys:
        e = entries[k]
        rel = e.get("rel_path", "")
        local_path = out_dir / rel if rel else None
        versions_str = ", ".join(sorted(e.get("versions_seen", [])))
        envs_str = ", ".join(sorted(e.get("envs_seen", [])))
        pname = resolve_display_name(e["product_code"], e.get("product_names", []))
        date_str = format_ts(e.get("latest_update_time"))
        fname = Path(rel).name if rel else e.get("file_name", "")
        link = f"[`{fname}`]({urllib.parse.quote(rel)})" if (local_path and local_path.exists()) else f"`{fname}`"
        readme_lines.append(
            f"| {pname} | `{e['product_code']}` | `{versions_str}` | {envs_str} | {format_size(e.get('size', 0))} | {date_str} | {link} | `{e.get('md5', '')[:12]}` |"
        )

    readme_lines += ["", "</details>", ""]

    (out_dir / "README.md").write_text("\n".join(readme_lines), encoding="utf-8")
    if sha_lines:
        (out_dir / "SHA256SUMS.txt").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    if md5_lines:
        (out_dir / "MD5SUMS.txt").write_text("\n".join(md5_lines) + "\n", encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Archive Soundcore OTA firmwares across international, CN, beta, and CI servers."
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=Path("build/soundcore_archive"),
        help="Archive output directory (default: build/soundcore_archive)",
    )
    ap.add_argument(
        "--envs",
        default="all",
        help=f"Comma-separated environments or 'all' ({','.join(HOSTS.keys())})",
    )
    ap.add_argument("--models", nargs="*", default=[], help="Explicit product codes, e.g. A3878 A3959")
    ap.add_argument("--models-file", type=Path, help="Text file with one product code per line")
    ap.add_argument("--known", action="store_true", help="Include built-in list of known Soundcore product codes")
    ap.add_argument(
        "--discover",
        action="store_true",
        help=f"Scan product code ranges (see --ranges, default: {DEFAULT_DISCOVER_RANGES})",
    )
    ap.add_argument(
        "--ranges",
        default=DEFAULT_DISCOVER_RANGES,
        help=f"Comma-separated product code ranges for --discover (default: {DEFAULT_DISCOVER_RANGES})",
    )
    ap.add_argument(
        "--probe-suffixes",
        action="store_true",
        help="For every discovered/listed base product code that returns a hit, also probe letter suffixes (e.g. A..Z)",
    )
    ap.add_argument(
        "--suffixes",
        default=DEFAULT_SUFFIXES,
        help=f"Letters to try with --probe-suffixes (default: {DEFAULT_SUFFIXES})",
    )
    ap.add_argument(
        "--versions",
        default="0.00",
        help="Comma-separated version strings to query (default: 0.00)",
    )
    ap.add_argument(
        "--sweep-versions",
        action="store_true",
        help="Sweep major version branches (0.00, 01.00 .. 09.00) on models that return hits",
    )
    ap.add_argument(
        "--ext",
        default="",
        help="Optional comma-separated file extension filter, e.g. .ufw or .ufw,.bin (default: all)",
    )
    ap.add_argument("--metadata-only", action="store_true", help="Query API and build index without downloading binaries")
    ap.add_argument("--rescan", action="store_true", help="Ignore .scan_state.json cache and re-query API")
    ap.add_argument("--workers", type=int, default=6, help="Concurrent HTTP workers (default: 6)")
    ap.add_argument("--delay", type=float, default=0.0, help="Optional per-request delay in seconds (default: 0)")
    args = ap.parse_args()

    # Resolve environments
    if args.envs.strip().lower() == "all":
        envs = list(HOSTS.keys())
    else:
        envs = [e.strip() for e in args.envs.split(",") if e.strip()]
        bad = [e for e in envs if e not in HOSTS]
        if bad:
            ap.error(f"Unknown environment(s): {bad}. Valid: {', '.join(HOSTS.keys())}")

    # Collect target product codes
    codes: list[str] = []
    seen_codes: set[str] = set()

    def add_code(c: str) -> None:
        c = c.strip().upper()
        if c and c not in seen_codes:
            seen_codes.add(c)
            codes.append(c)

    for m in args.models:
        add_code(m)
    if args.models_file:
        for line in args.models_file.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                add_code(line)
    if args.known:
        for m in KNOWN_MODELS:
            add_code(m)
    if args.discover:
        for m in expand_ranges(args.ranges):
            add_code(m)

    if not codes:
        print(
            "No product codes selected. Use one or more of:\n"
            "  --models A3878 A3959\n"
            "  --known\n"
            "  --discover [--ranges A3000-A3999,D1200-D1299]\n"
            "  --models-file models.txt",
            file=sys.stderr,
        )
        sys.exit(2)

    base_versions = [v.strip() for v in args.versions.split(",") if v.strip()]
    ext_filter = tuple(e.strip().lower() for e in args.ext.split(",") if e.strip())

    out_dir: Path = args.out
    out_dir.mkdir(parents=True, exist_ok=True)

    catalog_path = out_dir / "index.json"
    state_path = out_dir / ".scan_state.json"
    catalog = load_json(catalog_path, {"entries": {}, "envs_queried": []})
    entries: dict[str, dict[str, Any]] = catalog.setdefault("entries", {})
    scan_state = {} if args.rescan else load_json(state_path, {"queried": []})
    queried_set: set[str] = set(scan_state.get("queried", []))

    existing_rel_paths: set[str] = {
        e["rel_path"] for e in entries.values() if e.get("rel_path")
    }
    lock = threading.Lock()
    hit_codes: set[str] = set()
    new_pkgs_found = 0

    def record_packages(env: str, queried_code: str, queried_ver: str, pkgs: list[dict[str, Any]]) -> None:
        nonlocal new_pkgs_found
        with lock:
            for pkg in pkgs:
                pcode = (pkg.get("product_code") or queried_code).strip().upper()
                hit_codes.add(pcode)
                fname = filename_from_pkg(pkg)
                if ext_filter and not fname.lower().endswith(ext_filter):
                    continue
                md5_hex = (pkg.get("md5") or "").strip().lower()
                url = pkg.get("url", "").strip()
                ver = str(pkg.get("version") or "").strip()
                key = f"{pcode}:{md5_hex}" if md5_hex else f"{pcode}:{url}"

                if key not in entries:
                    rel_path = choose_rel_path(pcode, ver, md5_hex, fname, existing_rel_paths)
                    entries[key] = {
                        "product_code": pcode,
                        "product_names": [],
                        "product_component": pkg.get("product_component", ""),
                        "file_name": fname,
                        "rel_path": rel_path,
                        "primary_version": ver,
                        "versions_seen": [],
                        "envs_seen": [],
                        "md5": md5_hex,
                        "sha256": "",
                        "size": int(pkg.get("size") or 0),
                        "latest_update_time": int(pkg.get("update_time") or 0),
                        "urls": [],
                        "sources": [],
                    }
                    new_pkgs_found += 1

                rec = entries[key]
                pname = (pkg.get("product_name") or "").strip()
                if pname and pname not in rec["product_names"]:
                    rec["product_names"].append(pname)
                if ver and ver not in rec["versions_seen"]:
                    rec["versions_seen"].append(ver)
                if env not in rec["envs_seen"]:
                    rec["envs_seen"].append(env)
                if url and url not in rec["urls"]:
                    rec["urls"].append(url)
                ut = int(pkg.get("update_time") or 0)
                if ut > rec.get("latest_update_time", 0):
                    rec["latest_update_time"] = ut

                src_sig = (env, ver, url)
                existing_sigs = {(s["env"], s["version"], s["url"]) for s in rec["sources"]}
                if src_sig not in existing_sigs:
                    rec["sources"].append(
                        {
                            "env": env,
                            "host": HOSTS[env],
                            "queried_version": queried_ver,
                            "version": ver,
                            "url": url,
                            "change_log": pkg.get("change_log", ""),
                            "is_forced": bool(pkg.get("is_forced", False)),
                            "update_time": ut,
                            "ext": pkg.get("ext", {}),
                        }
                    )

    def run_queries(query_jobs: list[tuple[str, str, str]], label: str) -> None:
        todo = [j for j in query_jobs if f"{j[0]}|{j[1]}|{j[2]}" not in queried_set]
        if not todo:
            print(f"[{label}] All {len(query_jobs)} queries already cached in {state_path.name} (use --rescan to force).")
            return
        print(f"[{label}] Running {len(todo)} API queries across {len(envs)} env(s) (workers={args.workers})...")
        done = 0
        t0 = time.time()

        def worker(job: tuple[str, str, str]) -> tuple[tuple[str, str, str], list[dict[str, Any]]]:
            env, code, ver = job
            if args.delay > 0:
                time.sleep(args.delay)
            resp = check_update(env, code, ver)
            return job, extract_packages(resp)

        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = [ex.submit(worker, j) for j in todo]
            for fut in as_completed(futs):
                job, pkgs = fut.result()
                env, code, ver = job
                if pkgs:
                    record_packages(env, code, ver, pkgs)
                queried_set.add(f"{env}|{code}|{ver}")
                done += 1
                if done % 100 == 0 or done == len(todo):
                    elapsed = max(time.time() - t0, 0.01)
                    print(
                        f"  [{label}] {done}/{len(todo)} ({done / elapsed:.1f} req/s) | "
                        f"models={len(hit_codes)} | unique_bins={len(entries)}",
                        flush=True,
                    )
                    save_json_atomic(state_path, {"queried": sorted(queried_set)})
                    write_archive_reports(out_dir, catalog)

    # Pass 1: Base product codes x envs x base_versions
    # When --discover scans large ranges, probe (global, cn, beta) first, then expand hits to all envs.
    if args.discover and len(codes) > 150 and len(envs) > 3:
        probe_envs = [e for e in ("global", "cn", "beta") if e in envs] or envs[:3]
        jobs_p1a = [(env, code, ver) for code in codes for env in probe_envs for ver in base_versions]
        run_queries(jobs_p1a, "Pass 1a: Discover probe")
        for rec in entries.values():
            if rec["product_code"] in seen_codes:
                hit_codes.add(rec["product_code"])
        rem_envs = [e for e in envs if e not in probe_envs]
        if hit_codes and rem_envs:
            jobs_p1b = [(env, code, ver) for code in sorted(hit_codes) for env in rem_envs for ver in base_versions]
            run_queries(jobs_p1b, "Pass 1b: Discover expand")
    else:
        jobs_pass1 = [(env, code, ver) for code in codes for env in envs for ver in base_versions]
        run_queries(jobs_pass1, "Pass 1: Query")

    # Seed hit_codes from any previously indexed entries matching requested codes
    for rec in entries.values():
        if rec["product_code"] in seen_codes:
            hit_codes.add(rec["product_code"])

    # Pass 2 (optional): Probe letter suffixes for every model that returned a hit.
    # Probe fast on (global, cn, beta) first, then expand any suffix hits to all requested envs.
    if args.probe_suffixes and hit_codes:
        suffix_codes = []
        for base in sorted(hit_codes):
            if re.match(r"^[A-Z]+\d+$", base):
                for ch in args.suffixes.upper():
                    cand = f"{base}{ch}"
                    if cand not in seen_codes:
                        suffix_codes.append(cand)
        if suffix_codes:
            probe_envs = [e for e in ("global", "cn", "beta") if e in envs] or envs[:2]
            before_hits = set(hit_codes)
            jobs_pass2 = [(env, code, ver) for code in suffix_codes for env in probe_envs for ver in base_versions]
            run_queries(jobs_pass2, "Pass 2a: Suffix probe")
            new_suffix_hits = sorted(hit_codes - before_hits)
            if new_suffix_hits:
                rem_envs = [e for e in envs if e not in probe_envs]
                if rem_envs:
                    jobs_pass2b = [(env, code, ver) for code in new_suffix_hits for env in rem_envs for ver in base_versions]
                    run_queries(jobs_pass2b, "Pass 2b: Suffix expand")

    # Pass 3 (optional): Sweep major version lines on models that returned hits
    if args.sweep_versions and hit_codes:
        extra_vers = [v for v in DEFAULT_SWEEP_VERSIONS if v not in base_versions]
        if extra_vers:
            jobs_pass3 = [(env, code, ver) for code in sorted(hit_codes) for env in envs for ver in extra_vers]
            run_queries(jobs_pass3, "Pass 3: Versions")

    # Finalize metadata before downloads
    write_archive_reports(out_dir, catalog)
    total_bytes = sum(e.get("size", 0) for e in entries.values())
    print(
        f"\n[INDEX] {len(entries)} unique firmware binaries across "
        f"{len({e['product_code'] for e in entries.values()})} models "
        f"(total ~{total_bytes / (1024 * 1024):.1f} MB)."
    )

    if args.metadata_only:
        print(f"[DONE] Metadata-only mode complete. See {out_dir / 'README.md'} and {out_dir / 'index.json'}.")
        return

    # Download & verify all unique binaries
    dl_targets = sorted(entries.items(), key=lambda kv: (kv[1]["product_code"], kv[1]["file_name"]))
    print(f"[DOWNLOAD] Downloading & verifying {len(dl_targets)} unique binaries into {out_dir}...")
    ok_count = 0
    cached_count = 0
    fail_count = 0

    def dl_worker(item: tuple[str, dict[str, Any]]) -> tuple[str, str, str, int, str]:
        key, rec = item
        dest = out_dir / rec["rel_path"]
        # Prefer CloudFront/global URLs first if available, then CN OSS mirrors
        urls = sorted(rec["urls"], key=lambda u: (0 if "cloudfront" in u else 1, u))
        md5_hex, sha256_hex, size, src = download_verified(urls, dest, rec.get("md5", ""))
        # Write sidecar JSON metadata next to firmware file
        save_json_atomic(dest.with_name(dest.name + ".json"), rec)
        return key, md5_hex, sha256_hex, size, src

    with ThreadPoolExecutor(max_workers=min(args.workers, 6)) as ex:
        futs = {ex.submit(dl_worker, item): item[0] for item in dl_targets}
        for i, fut in enumerate(as_completed(futs), 1):
            key = futs[fut]
            rec = entries[key]
            try:
                _, md5_hex, sha256_hex, size, src = fut.result()
                rec["md5"] = md5_hex
                rec["sha256"] = sha256_hex
                rec["size"] = size
                if src == "cached":
                    cached_count += 1
                else:
                    ok_count += 1
                    print(
                        f"  [{i}/{len(dl_targets)}] OK {rec['rel_path']} "
                        f"({size:,} B, md5={md5_hex[:10]})",
                        flush=True,
                    )
            except Exception as e:
                fail_count += 1
                print(f"  [{i}/{len(dl_targets)}] FAIL {rec['rel_path']}: {e}", file=sys.stderr, flush=True)

    write_archive_reports(out_dir, catalog)
    print(
        f"\n[DONE] Downloaded={ok_count}, Cached={cached_count}, Failed={fail_count}. "
        f"Archive ready at {out_dir}/ (see README.md, index.json, SHA256SUMS.txt)."
    )


if __name__ == "__main__":
    main()
