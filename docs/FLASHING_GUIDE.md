# Flashing & Verification Guide

This guide walks through safely flashing custom (or stock recovery) `.ufw` firmware to your **Anker Soundcore V40i (`A3878`)** over Classic Bluetooth RFCOMM using [`tools/jl_ota.py`](../tools/jl_ota.py).

---

## Prerequisites

- **OS**: Linux with BlueZ (`bluetoothctl`) and Python 3.10+ (uses Python stdlib sockets only — **no pip packages required**).
- **Pre-Flight Checklist**:
  1. **Turn OFF Bluetooth on your phone / tablet / other paired devices** so multipoint cannot interrupt the OTA stream.
  2. Take **both earbuds out of the charging case** and keep them close to your laptop (not in your ears).
  3. Confirm both earbuds are connected to your laptop and battery is **≥ 40%**.

---

## Step 1 — Find Your Earbuds' MAC Address & Run Read-Only Checks

```bash
bluetoothctl devices | grep -i soundcore
# Example output: Device AA:BB:CC:DD:EE:FF soundcore V40i
```

Verify both earbuds report `00.30` and are ready for dual-bank OTA (`jl_ota.py` auto-detects `soundcore V40i`, or you can pass `--mac`):

```bash
MAC=AA:BB:CC:DD:EE:FF   # Replace with your earbuds' MAC (or omit --mac to auto-detect)

python3 tools/jl_ota.py --mac "$MAC" status
python3 tools/jl_ota.py --mac "$MAC" probe
```

Expected output:
- `status`: `Left FW : 00.30`, `Right FW: 00.30`, `Model : A3878`, and battery levels for both buds.
- `probe`: `[RCSP] Mutual E1 authentication PASSED!`, `dual_bank=1`, and `[0xE2 INQUIRE_CAN_UPDATE] ... -> CAN UPDATE`.

> If `0xE2` returns `TWS_DISCONNECTED`, make sure **both** earbuds are out of the case and paired to each other.

---

## Step 2 — Flash the Firmware

Flash the pre-built verified AVDTP Delay Reporting image (or your own `build/*.ufw`):

```bash
python3 tools/jl_ota.py --mac "$MAC" flash firmware/releases/A3878_V0.30_avdtp-delay-reporting.ufw --confirm
```

What happens during flashing (~2.5 minutes at ~5 KB/s):
1. `jl_ota.py` completes JieLi mutual **Bluetooth E1 (SAFER+)** authentication on RFCOMM Channel 1.
2. Both earbuds enter dual-bank TWS OTA mode (`0xE3`) and pull `flash.bin` chunks (`0xE5`) into the **inactive flash bank** (`Bank A` or `Bank B`).
3. Both earbuds independently verify all CRC-16 checksums (`0xE6`). Only if **both** report `0x00 SUCCESS` does `jl_ota.py` send the reboot command (`0x0B`).
4. Both earbuds reboot into the new bank and reconnect automatically (~5 seconds).

---

## Step 3 — Activate Lip-Sync on Your Laptop & Phone (Unpair & Re-Pair Once!)

Linux BlueZ (and many phones) **cache** each Bluetooth device's A2DP capabilities (`DelayReporting = false`) from the first time you paired. To make your OS pick up `DelayReporting = true`:

1. **Forget / Remove** `soundcore V40i` from Bluetooth settings on your laptop (and phone).
2. Put the earbuds into pairing mode and **pair them again**.

### Verify on Linux (BlueZ + PipeWire)

```bash
# Replace underscores with your MAC
DEV=dev_AA_BB_CC_DD_EE_FF

# All 5 endpoints should report DelayReporting = b true
for s in sep1 sep2 sep3 sep4 sep5; do
  echo -n "$s: "
  busctl get-property org.bluez /org/bluez/hci0/$DEV/$s org.bluez.MediaEndpoint1 DelayReporting
done

# Active transport should report Delay = 2500 (250.0 ms SBC) or 3400 (340.0 ms AAC)
FD=$(busctl tree org.bluez | grep -oE "/org/bluez/hci0/$DEV/sep[0-9]+/fd[0-9]+" | head -1)
busctl introspect org.bluez "$FD" org.bluez.MediaTransport1 | grep -E "^\.(Codec|Delay|State)"
```

### Raw L2CAP Verification (`avdtp_probe.py`)
To query the earbuds directly over L2CAP PSM 25 (bypassing BlueZ's cache):

```bash
bluetoothctl disconnect "$MAC"
sleep 2
python3 tools/avdtp_probe.py "$MAC"
bluetoothctl connect "$MAC"
```

Expected output:
```text
  SEID 1 SNK GET_ALL_CAPS : ['MediaTransport()', 'MediaCodec(0000ffff0226)', 'ContentProtection(0200)', 'DelayReporting()']
  SEID 2 SNK GET_ALL_CAPS : ['MediaTransport()', 'MediaCodec(000280018c820000)', 'DelayReporting()']
  ...
SET_CONFIG SBC: ACCEPT | DELAY_REPORT seid=1 delay=250.0 ms
SET_CONFIG AAC: ACCEPT | DELAY_REPORT seid=1 delay=340.0 ms
```

---

## Restoring Stock V0.30 Firmware

Because custom builds keep firmware version `00.30`, you can restore 100% unmodified factory firmware at any time:

```bash
python3 tools/jl_ota.py --mac "$MAC" flash firmware/stock/A3878_Soundcore-v40i_release_V0.30_20250425.ufw --confirm
```
