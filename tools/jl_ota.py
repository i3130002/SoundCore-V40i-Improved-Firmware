#!/usr/bin/env python3
"""
JieLi RCSP Dual-Bank TWS OTA & Soundcore Control tool for Anker Soundcore V40i (A3878).

Subcommands:
  status  - Read-only Soundcore Control (RFCOMM Ch 10) version & battery check
  probe   - Read-only JieLi RCSP (RFCOMM Ch 1) mutual E1 auth + 0x03 / 0xE1 / 0xE2 check
  flash   - Dual-bank TWS OTA flash of a .ufw file over RFCOMM Ch 1 (requires --confirm)
"""

import argparse
import hashlib
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time

SOUNDCORE_CH = 10
JL_RCSP_CH = 1


def detect_v40i_mac() -> str | None:
    """Auto-detect paired Soundcore V40i Classic BT MAC via bluetoothctl."""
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

# Link key from V0.30/V0.22 config.dat (JieLi default RCSP auth key)
JL_LINK_KEY = bytes.fromhex("06775f87918dd423005df1d8cf0c142b")
JL_AUTH_ADDR = bytes.fromhex("112233332211")

# --- Bluetooth E1 (SAFER+) ---
EXP = [0] * 256
LOG = [0] * 256
_x = 1
for _i in range(256):
    EXP[_i] = _x & 0xFF
    LOG[_x & 0xFF] = _i
    _x = (_x * 45) % 257
EXP[128] = 0
LOG[0] = 128

PERM_FWD = [8, 11, 12, 15, 2, 1, 6, 5, 10, 9, 14, 13, 0, 7, 4, 3]
ADD_MASK = [0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0]


def _arm_layer(s: list[int]) -> list[int]:
    a = list(s)
    for st in range(4):
        b = [0] * 16
        for i in range(0, 16, 2):
            b[i] = (2 * a[i] + a[i + 1]) & 0xFF
            b[i + 1] = (a[i] + a[i + 1]) & 0xFF
        if st < 3:
            a = [b[PERM_FWD[i]] for i in range(16)]
        else:
            a = b
    return a


def _safer_key_schedule(key: bytes) -> list[list[int]]:
    k = list(key) + [0]
    for i in range(16):
        k[16] ^= k[i]
    subkeys = [list(k[:16])]
    for r in range(2, 18):
        k = [((x << 3) | (x >> 5)) & 0xFF for x in k]
        bias = [EXP[EXP[(17 * r + j) & 0xFF]] for j in range(1, 17)]
        sk = [(k[(r - 1 + j) % 17] + bias[j]) & 0xFF for j in range(16)]
        subkeys.append(sk)
    return subkeys


def _ar(key: bytes, data: bytes, modified: bool = False) -> bytes:
    sk = _safer_key_schedule(key)
    s = list(data)
    for r in range(8):
        if modified and r == 2:
            s = [((s[i] + data[i]) & 0xFF) if ADD_MASK[i] else (s[i] ^ data[i]) for i in range(16)]
        ka, kb = sk[2 * r], sk[2 * r + 1]
        s = [((s[i] + ka[i]) & 0xFF) if ADD_MASK[i] else (s[i] ^ ka[i]) for i in range(16)]
        s = [LOG[s[i]] if ADD_MASK[i] else EXP[s[i]] for i in range(16)]
        s = [(s[i] ^ kb[i]) if ADD_MASK[i] else ((s[i] + kb[i]) & 0xFF) for i in range(16)]
        s = _arm_layer(s)
    kf = sk[16]
    s = [((s[i] + kf[i]) & 0xFF) if ADD_MASK[i] else (s[i] ^ kf[i]) for i in range(16)]
    return bytes(s)


def _offset_key(key: bytes) -> bytes:
    k = list(key)
    offsets = [
        233, 229, 223, 193, 179, 167, 149, 131,
        233, 229, 223, 193, 179, 167, 149, 131,
    ]
    out = [0] * 16
    out[0] = (k[0] + 233) & 0xFF
    out[1] = k[1] ^ 229
    out[2] = (k[2] + 223) & 0xFF
    out[3] = k[3] ^ 193
    out[4] = (k[4] + 179) & 0xFF
    out[5] = k[5] ^ 167
    out[6] = (k[6] + 149) & 0xFF
    out[7] = k[7] ^ 131
    out[8] = k[8] ^ 233
    out[9] = (k[9] + 229) & 0xFF
    out[10] = k[10] ^ 223
    out[11] = (k[11] + 193) & 0xFF
    out[12] = k[12] ^ 179
    out[13] = (k[13] + 167) & 0xFF
    out[14] = k[14] ^ 149
    out[15] = (k[15] + 131) & 0xFF
    return bytes(out)


def bt_e1(key: bytes, rand16: bytes, bd_addr6: bytes = JL_AUTH_ADDR) -> bytes:
    """Bluetooth Core Spec E1 authentication function (verified live against V40i)."""
    h1 = _ar(key, rand16, modified=False)
    e_addr = bytes(bd_addr6[i % 6] for i in range(16))
    x = bytes(((h1[i] ^ rand16[i]) + e_addr[i]) & 0xFF for i in range(16))
    return _ar(_offset_key(key), x, modified=True)


# Self-test against live-captured V40i response
assert (
    bt_e1(
        JL_LINK_KEY,
        bytes.fromhex("0102030405060708090a0b0c0d0e0f10"),
        JL_AUTH_ADDR,
    ).hex()
    == "655d48686e418cf71f25fbc5cbeffa77"
), "E1 self-test failed!"


# --- Soundcore Control (RFCOMM Ch 10) ---
def sc_checksum(pkt: bytes) -> int:
    return sum(pkt) & 0xFF


def sc_build(cmd_group: int, cmd_id: int, payload: bytes = b"") -> bytes:
    length = 10 + len(payload)
    body = bytes([0x08, 0xEE, 0x00, 0x00, 0x00, cmd_group, cmd_id]) + struct.pack("<H", length) + payload
    return body + bytes([sc_checksum(body)])


def cmd_status(mac: str) -> None:
    s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
    s.settimeout(5.0)
    try:
        s.connect((mac, SOUNDCORE_CH))
        # Query firmware version & SN (01 05)
        s.sendall(sc_build(0x01, 0x05))
        resp_ver = s.recv(256)
        # Query battery (01 03)
        s.sendall(sc_build(0x01, 0x03))
        resp_bat = s.recv(256)
    finally:
        s.close()

    print(f"[SC Ch10] 01 05 raw: {resp_ver.hex()}")
    if len(resp_ver) >= 35 and resp_ver[:2] == b"\x09\xff":
        ver_l = resp_ver[9:14].decode("ascii", errors="replace")
        ver_r = resp_ver[14:19].decode("ascii", errors="replace")
        model = resp_ver[19:23].decode("ascii", errors="replace")
        sn = resp_ver[23:35].decode("ascii", errors="replace")
        print(f"  Left FW : {ver_l}")
        print(f"  Right FW: {ver_r}")
        print(f"  Model   : A{model}")
        print(f"  Serial  : {sn}")

    print(f"[SC Ch10] 01 03 raw: {resp_bat.hex()}")
    if len(resp_bat) >= 12 and resp_bat[:2] == b"\x09\xff":
        bat_l = resp_bat[9]
        bat_r = resp_bat[10]
        bat_c = resp_bat[11]
        print(f"  Battery : L={bat_l * 10 if bat_l <= 10 else bat_l}% (raw {bat_l}), "
              f"R={bat_r * 10 if bat_r <= 10 else bat_r}% (raw {bat_r}), "
              f"Case={bat_c:#x}")


# --- JieLi RCSP Protocol (RFCOMM Ch 1) ---
class RcspClient:
    def __init__(self, mac: str, channel: int = JL_RCSP_CH, timeout: float = 10.0, verbose: bool = False):
        self.mac = mac
        self.channel = channel
        self.timeout = timeout
        self.verbose = verbose
        self.sock = None
        self.rx_buf = bytearray()
        self.sn = 0

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
        self.sock.settimeout(self.timeout)
        self.sock.connect((self.mac, self.channel))

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

    def _next_sn(self) -> int:
        self.sn = (self.sn + 1) & 0xFF
        return self.sn

    def _recv_raw(self, timeout: float = 5.0) -> bytes:
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            return b""
        data = self.sock.recv(4096)
        if self.verbose and data:
            print(f"  << RAW ({len(data)}): {data.hex()}")
        return data

    def authenticate(self) -> None:
        """Perform JieLi mutual E1 (SAFER+) authentication on RFCOMM Ch 1."""
        rand_host = os.urandom(16)
        expected_dev_resp = bt_e1(JL_LINK_KEY, rand_host, JL_AUTH_ADDR)

        # Send our challenge: [0x00][16-byte rand]
        pkt = b"\x00" + rand_host
        if self.verbose:
            print(f"  >> AUTH CHAL: {pkt.hex()}")
        self.sock.sendall(pkt)

        host_verified_dev = False
        dev_verified_host = False
        buf = bytearray()
        deadline = time.time() + 8.0

        while not (host_verified_dev and dev_verified_host):
            rem = deadline - time.time()
            if rem <= 0:
                raise TimeoutError(
                    f"Auth timeout (host_verified_dev={host_verified_dev}, dev_verified_host={dev_verified_host}, buf={buf.hex()})"
                )
            chunk = self._recv_raw(timeout=min(rem, 1.0))
            if not chunk:
                continue
            buf.extend(chunk)

            # Parse auth packets from buf:
            # 0x00 + 16B = device challenge to host
            # 0x01 + 16B = device response to host challenge
            # 0x02 + 4B ("pass" or "fail") = auth result
            while len(buf) > 0:
                tag = buf[0]
                if tag == 0x01:
                    if len(buf) < 17:
                        break
                    dev_resp = bytes(buf[1:17])
                    del buf[:17]
                    if dev_resp != expected_dev_resp:
                        raise RuntimeError(
                            f"Device E1 response mismatch! got={dev_resp.hex()} expected={expected_dev_resp.hex()}"
                        )
                    host_verified_dev = True
                    # Confirm to device: 02 "pass"
                    pass_pkt = b"\x02pass"
                    if self.verbose:
                        print(f"  >> AUTH PASS: {pass_pkt.hex()}")
                    self.sock.sendall(pass_pkt)
                elif tag == 0x00:
                    if len(buf) < 17:
                        break
                    dev_rand = bytes(buf[1:17])
                    del buf[:17]
                    our_resp = b"\x01" + bt_e1(JL_LINK_KEY, dev_rand, JL_AUTH_ADDR)
                    if self.verbose:
                        print(f"  >> AUTH RESP: {our_resp.hex()}")
                    self.sock.sendall(our_resp)
                elif tag == 0x02:
                    if len(buf) < 5:
                        break
                    res = bytes(buf[1:5])
                    del buf[:5]
                    if res == b"pass":
                        dev_verified_host = True
                    else:
                        raise RuntimeError(f"Device rejected auth: {res!r}")
                elif buf[:3] == b"\xfe\xdc\xba":
                    # Remaining bytes are already RCSP frames!
                    self.rx_buf.extend(buf)
                    buf.clear()
                    break
                else:
                    raise RuntimeError(f"Unexpected byte in auth stream: {buf.hex()}")

        if buf:
            self.rx_buf.extend(buf)
        print("[RCSP] Mutual E1 authentication PASSED!")

    @staticmethod
    def build_frame(flags: int, opcode: int, payload: bytes) -> bytes:
        return b"\xfe\xdc\xba" + struct.pack(">BBH", flags, opcode, len(payload)) + payload + b"\xef"

    def send_cmd(self, opcode: int, data: bytes = b"", need_resp: bool = True) -> int:
        sn = self._next_sn()
        flags = 0xC0 if need_resp else 0x80
        payload = bytes([sn]) + data if need_resp else data
        frame = self.build_frame(flags, opcode, payload)
        if self.verbose:
            print(f"  >> CMD op=0x{opcode:02x} sn={sn} len={len(payload)}: {frame.hex()}")
        self.sock.sendall(frame)
        return sn

    def send_resp(self, opcode: int, status: int, sn: int, data: bytes = b"") -> None:
        payload = bytes([status, sn]) + data
        frame = self.build_frame(0x00, opcode, payload)
        if self.verbose:
            print(f"  >> RSP op=0x{opcode:02x} st={status} sn={sn} data_len={len(data)}")
        self.sock.sendall(frame)

    def recv_frame(self, timeout: float = 5.0):
        """Returns (flags, opcode, payload) or None on timeout."""
        deadline = time.time() + timeout
        while True:
            # Try to parse a complete frame from rx_buf
            idx = self.rx_buf.find(b"\xfe\xdc\xba")
            if idx > 0:
                if self.verbose:
                    print(f"  [!] Skipping {idx} junk bytes: {self.rx_buf[:idx].hex()}")
                del self.rx_buf[:idx]
            elif idx == -1 and len(self.rx_buf) > 2:
                del self.rx_buf[:-2]

            if len(self.rx_buf) >= 8 and self.rx_buf[:3] == b"\xfe\xdc\xba":
                flags = self.rx_buf[3]
                opcode = self.rx_buf[4]
                plen = struct.unpack(">H", self.rx_buf[5:7])[0]
                total = 7 + plen + 1
                if len(self.rx_buf) >= total:
                    payload = bytes(self.rx_buf[7:7 + plen])
                    tail = self.rx_buf[7 + plen]
                    del self.rx_buf[:total]
                    if tail != 0xEF:
                        print(f"  [!] Bad RCSP tail 0x{tail:02x} for op=0x{opcode:02x} len={plen}")
                        continue
                    if self.verbose:
                        preview = payload[:32].hex() + ("..." if len(payload) > 32 else "")
                        print(f"  << FRM fl=0x{flags:02x} op=0x{opcode:02x} len={plen}: {preview}")
                    return flags, opcode, payload

            rem = deadline - time.time()
            if rem <= 0:
                return None
            chunk = self._recv_raw(timeout=min(rem, 0.5))
            if chunk == b"":
                continue
            self.rx_buf.extend(chunk)

    def request(self, opcode: int, data: bytes = b"", timeout: float = 5.0):
        """Send command and wait for matching response (status, data)."""
        sn = self.send_cmd(opcode, data, need_resp=True)
        deadline = time.time() + timeout
        while True:
            rem = deadline - time.time()
            if rem <= 0:
                raise TimeoutError(f"Timeout waiting for response to opcode 0x{opcode:02x} (sn={sn})")
            frm = self.recv_frame(timeout=rem)
            if frm is None:
                continue
            flags, op, payload = frm
            if (flags & 0x80) == 0 and op == opcode and len(payload) >= 2 and payload[1] == sn:
                return payload[0], payload[2:]
            else:
                print(f"  [i] Async frame while waiting for 0x{opcode:02x}: fl=0x{flags:02x} op=0x{op:02x} payload={payload.hex()}")


TLV_NAMES = {
    0x00: "protocol_version",
    0x01: "powerup_sys_info",
    0x02: "edr_addr",
    0x03: "platform_info",
    0x04: "function_info",
    0x05: "firmware_version",
    0x06: "sdk_type",
    0x07: "uboot_version",
    0x08: "double_backup_info",
    0x09: "mandatory_upgrade_flag",
    0x0A: "vid_pid",
    0x0B: "auth_key",
    0x0C: "project_code",
    0x0D: "mtu",
    0x0E: "ble_only",
    0x0F: "bt_name",
    0x10: "ext_function",
    0x11: "custom_ver",
    0x13: "ota_expand",
}


def decode_tlvs(data: bytes) -> None:
    i = 0
    while i + 2 <= len(data):
        tlen = data[i]
        if tlen == 0 or i + 1 + tlen > len(data):
            print(f"  [TLV parse stop at offset {i}: rem={data[i:].hex()}]")
            break
        ttype = data[i + 1]
        tval = data[i + 2 : i + 1 + tlen]
        name = TLV_NAMES.get(ttype, f"type_0x{ttype:02x}")
        extra = ""
        if ttype in (0x05, 0x07, 0x0B, 0x0C, 0x0F, 0x11):
            try:
                extra = f" ({tval.decode('utf-8', errors='replace')!r})"
            except Exception:
                pass
        elif ttype == 0x08 and len(tval) >= 1:
            # Byte 0: dual_bank (1=yes), Byte 1: need_boot_loader (0=no), Byte 2: special
            extra = f" (dual_bank={tval[0]}, extra={tval[1:].hex()})"
        elif ttype == 0x0D and len(tval) == 2:
            mtu = struct.unpack(">H", tval)[0]
            extra = f" (mtu={mtu})"
        elif ttype == 0x0A and len(tval) >= 4:
            vid, pid = struct.unpack(">HH", tval[:4])
            extra = f" (VID=0x{vid:04x}, PID=0x{pid:04x})"
        print(f"  TLV 0x{ttype:02x} ({name:22s}): {tval.hex()}{extra}")
        i += 1 + tlen


E2_ERRORS = {
    0x00: "CAN UPDATE",
    0x01: "LOW_POWER",
    0x02: "FW_INFO_ERR",
    0x03: "SAME_VERSION",
    0x04: "TWS_DISCONNECTED",
    0x05: "HEADSET_NOT_IN_PAIR",
    0x06: "UPDATING",
    0x07: "LOW_BATTERY",
}

E6_STATUS = {
    0x00: "SUCCESS (verified on both earbuds!)",
    0x01: "VERIFY_CRC_FAILED",
    0x02: "WRITE_FLASH_FAILED",
    0x03: "LENGTH_MISMATCH",
    0x04: "FLASH_ERASE_FAILED",
    0x05: "KEY_MISMATCH",
    0x06: "FILE_ERR",
    0x07: "SAME_FILE",
    0x08: "TWS_DISCONNECTED_DURING_OTA",
    0x80: "DOWNLOAD_COMPLETE_PENDING",
}


def cmd_probe(mac: str, verbose: bool) -> None:
    c = RcspClient(mac, verbose=verbose)
    c.connect()
    try:
        c.authenticate()
        # 0x03 GET_TARGET_INFO: mask=0xFFFFFFFF, platform=0x00
        st, info = c.request(0x03, struct.pack(">IB", 0xFFFFFFFF, 0x00))
        print(f"\n[0x03 GET_TARGET_INFO] status=0x{st:02x}, {len(info)} bytes:")
        decode_tlvs(info)

        # 0xE1 GET_DEVICE_UPDATE_FILE_INFO_OFFSET (no data bytes!)
        st, off_data = c.request(0xE1, b"")
        print(f"\n[0xE1 GET_UPDATE_OFFSET] status=0x{st:02x}, raw={off_data.hex()}")
        if len(off_data) >= 6:
            off, ln = struct.unpack(">IH", off_data[:6])
            print(f"  file_info offset={off}, len={ln}")

        # 0xE2 INQUIRE_DEVICE_IF_CAN_UPDATE (1 byte: 0x00 = normal update)
        st, can_data = c.request(0xE2, b"\x00")
        code = can_data[0] if can_data else -1
        desc = E2_ERRORS.get(code, f"UNKNOWN(0x{code:02x})")
        print(f"\n[0xE2 INQUIRE_CAN_UPDATE] status=0x{st:02x}, raw={can_data.hex()} -> {desc}")
    finally:
        c.close()


def cmd_flash(mac: str, ufw_path: str, confirm: bool, no_reboot: bool, verbose: bool) -> None:
    with open(ufw_path, "rb") as f:
        ufw = f.read()
    sha256 = hashlib.sha256(ufw).hexdigest()
    print(f"[FLASH] Image : {ufw_path}")
    print(f"[FLASH] Size  : {len(ufw):,} bytes")
    print(f"[FLASH] SHA256: {sha256}")

    if not confirm:
        print("\n[ABORT] Dry run only. Pass --confirm to actually flash the earbuds.")
        sys.exit(1)

    c = RcspClient(mac, timeout=15.0, verbose=verbose)
    c.connect()
    try:
        c.authenticate()

        # 1. GET_TARGET_INFO
        st, info = c.request(0x03, struct.pack(">IB", 0xFFFFFFFF, 0x00))
        print(f"[0x03] status=0x{st:02x}")
        decode_tlvs(info)

        # 2. 0xE1 GET_UPDATE_OFFSET
        st, off_data = c.request(0xE1, b"")
        print(f"[0xE1] status=0x{st:02x} raw={off_data.hex()}")
        if st != 0:
            raise RuntimeError(f"0xE1 failed with status 0x{st:02x}")

        # 3. 0xE2 INQUIRE_CAN_UPDATE
        file_info = b"\x00"
        if len(off_data) >= 6:
            off, ln = struct.unpack(">IH", off_data[:6])
            if ln > 0 and off + ln <= len(ufw):
                file_info = ufw[off : off + ln]
        st, can_data = c.request(0xE2, file_info)
        code = can_data[0] if can_data else -1
        print(f"[0xE2] status=0x{st:02x} result=0x{code:02x} ({E2_ERRORS.get(code, 'UNKNOWN')})")
        if st != 0 or code != 0:
            raise RuntimeError(f"Device refused update: st=0x{st:02x} code=0x{code:02x}")

        # 4. 0xE3 ENTER_UPDATE_MODE
        print("\n[0xE3] Entering dual-bank TWS update mode...")
        st, enter_data = c.request(0xE3, b"")
        print(f"[0xE3] status=0x{st:02x} raw={enter_data.hex()}")
        if st != 0 or (enter_data and enter_data[0] != 0):
            raise RuntimeError(f"0xE3 ENTER_UPDATE_MODE failed: st=0x{st:02x} data={enter_data.hex()}")

        # 5. Serve 0xE5 block pull requests until (offset=0, len=0)
        t0 = time.time()
        blocks = 0
        total_sent = 0
        max_offset = 0
        last_print = 0.0

        while True:
            frm = c.recv_frame(timeout=20.0)
            if frm is None:
                raise TimeoutError("Timed out waiting for 0xE5 block request from earbuds!")
            flags, op, payload = frm

            if op == 0xE5 and (flags & 0x80) != 0:
                if len(payload) < 7:
                    raise RuntimeError(f"Short 0xE5 request: {payload.hex()}")
                req_sn = payload[0]
                offset, length = struct.unpack(">IH", payload[1:7])

                if offset == 0 and length == 0:
                    elapsed = time.time() - t0
                    print(
                        f"\n[0xE5] EOF received (offset=0, len=0)! "
                        f"Served {blocks} blocks ({total_sent:,} bytes) in {elapsed:.1f}s "
                        f"({total_sent / max(elapsed, 0.01) / 1024:.1f} KB/s)"
                    )
                    # Acknowledge EOF 0xE5 request
                    c.send_resp(0xE5, 0x00, req_sn, b"")
                    break

                if offset + length > len(ufw):
                    chunk = ufw[offset:] if offset < len(ufw) else b""
                    print(f"\n[!] Clamped 0xE5 request off=0x{offset:x} len={length} -> {len(chunk)}")
                else:
                    chunk = ufw[offset : offset + length]

                c.send_resp(0xE5, 0x00, req_sn, chunk)
                blocks += 1
                total_sent += len(chunk)
                if offset + length > max_offset:
                    max_offset = offset + length

                now = time.time()
                if now - last_print >= 3.0 or blocks <= 3:
                    pct = min(100.0, max_offset * 100.0 / len(ufw))
                    rate = total_sent / max(now - t0, 0.01) / 1024.0
                    print(
                        f"  [OTA] {pct:5.1f}% | off=0x{offset:06x} len={length:3d} | "
                        f"blocks={blocks:4d} | sent={total_sent:,} B | {rate:5.1f} KB/s",
                        flush=True,
                    )
                    last_print = now

            elif op == 0xE8 and (flags & 0x80) != 0:
                # Device status/file size notification
                req_sn = payload[0]
                print(f"\n[0xE8] Device notify: {payload[1:].hex()}")
                if flags & 0x40:
                    c.send_resp(0xE8, 0x00, req_sn, b"")
            else:
                print(f"\n[i] Other frame during OTA: fl=0x{flags:02x} op=0x{op:02x} payload={payload.hex()}")

        # 6. 0xE6 GET_DEVICE_REFRESH_FIRMWARE_STATUS
        print("[0xE6] Checking firmware verification & flash status on both earbuds...")
        st, e6_data = c.request(0xE6, b"", timeout=30.0)
        res = e6_data[0] if e6_data else -1
        print(f"[0xE6] status=0x{st:02x} result=0x{res:02x} ({E6_STATUS.get(res, 'UNKNOWN')})")
        if st != 0 or res != 0:
            raise RuntimeError(f"0xE6 verification did NOT succeed! st=0x{st:02x} res=0x{res:02x}")

        # 7. 0x0B REBOOT
        if no_reboot:
            print("[DONE] Skipping 0x0B reboot because --no-reboot was passed.")
        else:
            print("[0x0B] Sending reboot command to switch both earbuds to the freshly written bank...")
            st, reb_data = c.request(0x0B, b"\x00", timeout=5.0)
            print(f"[0x0B] status=0x{st:02x} raw={reb_data.hex()}")
            print("[SUCCESS] Firmware flashed, CRC-verified on both earbuds, and reboot triggered!")
    finally:
        c.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="Soundcore V40i (A3878) JieLi RCSP OTA Tool")
    ap.add_argument("--mac", default=None, help="Earbuds Classic BT MAC (auto-detected via bluetoothctl if omitted)")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose packet logging")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Read-only version & battery check via Soundcore Control Ch 10")
    sub.add_parser("probe", help="Read-only RCSP auth + 0x03/0xE1/0xE2 check via Ch 1")

    pf = sub.add_parser("flash", help="Flash a .ufw firmware via dual-bank TWS RCSP OTA")
    pf.add_argument("ufw", help="Path to .ufw firmware file")
    pf.add_argument("--confirm", action="store_true", help="Actually execute flash (required)")
    pf.add_argument("--no-reboot", action="store_true", help="Do not send 0x0B reboot after 0xE6 success")

    args = ap.parse_args()
    mac = args.mac or detect_v40i_mac()
    if not mac:
        ap.error("Could not auto-detect Soundcore V40i MAC via `bluetoothctl devices`. Pass --mac XX:XX:XX:XX:XX:XX.")
    if not args.mac:
        print(f"[AUTO] Detected Soundcore V40i MAC: {mac}")
    if args.cmd == "status":
        cmd_status(mac)
    elif args.cmd == "probe":
        cmd_probe(mac, args.verbose)
    elif args.cmd == "flash":
        cmd_flash(mac, args.ufw, args.confirm, args.no_reboot, args.verbose)


if __name__ == "__main__":
    main()
