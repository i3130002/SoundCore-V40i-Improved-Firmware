#!/usr/bin/env python3
"""Raw AVDTP probe: DISCOVER + GET_CAPABILITIES + GET_ALL_CAPABILITIES + SET_CONFIG DelayReporting check."""
import re, socket, subprocess, sys, time


def detect_v40i_mac():
    try:
        out = subprocess.check_output(["bluetoothctl", "devices"], text=True, timeout=5)
    except Exception:
        return None
    for line in out.splitlines():
        if "v40i" in line.lower() or "soundcore" in line.lower():
            m = re.search(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", line)
            if m:
                return m.group(1).upper()
    return None


MAC = sys.argv[1] if len(sys.argv) > 1 else detect_v40i_mac()
if not MAC:
    sys.exit("Usage: python3 tools/avdtp_probe.py <MAC> (or pair Soundcore V40i for auto-detect)")
print(f"Probing AVDTP on {MAC} (L2CAP PSM 25)...")
CAT = {1: "MediaTransport", 2: "Reporting", 3: "Recovery", 4: "ContentProtection",
       5: "HeaderCompression", 6: "Multiplexing", 7: "MediaCodec", 8: "DelayReporting"}

s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_SEQPACKET, socket.BTPROTO_L2CAP)
s.settimeout(5)
s.connect((MAC, 25))
label = 0


def req(sig, payload=b""):
    global label
    label = (label + 1) & 0xF
    s.send(bytes([(label << 4) | 0x00, sig]) + payload)
    while True:
        r = s.recv(1024)
        if (r[0] >> 4) == label and (r[0] & 3) in (2, 3) and r[1] & 0x3F == sig:
            return r[0] & 3, r[2:]
        # answer stray device-initiated commands with general reject
        if (r[0] & 3) == 0:
            s.send(bytes([(r[0] & 0xF0) | 0x01, r[1] & 0x3F]))


def caps(data):
    out, i = [], 0
    while i + 1 < len(data):
        c, l = data[i], data[i + 1]
        out.append(f"{CAT.get(c, hex(c))}({data[i+2:i+2+l].hex()})")
        i += 2 + l
    return out


mt, d = req(0x01)
print("DISCOVER", "ACCEPT" if mt == 2 else f"REJECT {d.hex()}")
seids = [d[i] >> 2 for i in range(0, len(d), 2)]
for i, seid in enumerate(seids):
    tsep = "SNK" if d[2 * i + 1] & 0x08 else "SRC"
    for sig, name in ((0x02, "GET_CAPS"), (0x0C, "GET_ALL_CAPS")):
        mt, c = req(sig, bytes([seid << 2]))
        res = caps(c) if mt == 2 else f"REJECT {c.hex()}"
        print(f"  SEID {seid} {tsep} {name:13s}: {res}")
s.close()

# SET_CONFIGURATION with DelayReporting -> expect device-initiated DELAY_REPORT (0x0D)
TESTS = [(1, "SBC", bytes.fromhex("0100" "0706" "00002115" "0226" "0800")),
         (2, "AAC", bytes.fromhex("0100" "0708" "0002" "800104820000" "0800"))]
for seid, codec, cfg in TESTS:
    time.sleep(1.5)
    s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_SEQPACKET, socket.BTPROTO_L2CAP)
    s.settimeout(3)
    s.connect((MAC, 25))
    req(0x01)
    mt, d = req(0x03, bytes([seid << 2, 1 << 2]) + cfg)
    line = f"SET_CONFIG {codec}: {'ACCEPT' if mt == 2 else 'REJECT ' + d.hex()}"
    try:
        while True:
            r = s.recv(1024)
            if (r[0] & 3) == 0 and (r[1] & 0x3F) == 0x0D:
                ms = int.from_bytes(r[3:5], "big") / 10
                line += f" | DELAY_REPORT seid={r[2] >> 2} delay={ms} ms"
                s.send(bytes([(r[0] & 0xF0) | 0x02, 0x0D]))
                break
    except socket.timeout:
        line += " | no DELAY_REPORT"
    print(line)
    s.close()
