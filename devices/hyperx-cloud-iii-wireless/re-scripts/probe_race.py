#!/usr/bin/env python3
"""Read-only Airoha RACE over USB HID probe for HyperX Cloud III Wireless (03f0:05b7 & 03f0:06b7).

Safety guarantees:
- Strictly allowlists read-only RACE command IDs (`0x0301` SDK version, `0x1E08`
  build version, `0x1C00` FOTA partition info, `0x0403` flash page read).
  `build_race_hid_output_report()` raises `ValueError` for any other command ID
  (blocking page program `0x0402`, partition erase `0x0404`, FOTA start `0x1C08`,
  FOTA commit `0x1C02`, etc.).
- When reading flash pages, only inspects the on-chip partition table at `0x00000000`
  (2 KB). It never reads or prints the persistent NVDM / pairing / calibration
  partitions (`type=0x09`: `0x007F6000..0x007FFFFF` on headset,
  `0x003F8000..0x003FFFFF` on receiver).

Transport (verified on 03f0:06b7 and 03f0:05b7):
- Host -> Device: 62-byte Output report with Report ID `0x06`, `uint16 LE len`,
  followed by the Airoha RACE frame (`0x05`, `0x5A`, `uint16 LE race_len`,
  `uint16 LE race_id`, `payload`), zero-padded to 62 bytes.
- Device -> Host: USB Control `GET_REPORT (Input, Report ID 0x07)` via Linux
  `HIDIOCGINPUT(62)`, returning `0x07`, `uint16 LE chunk_len`, and up to 59 bytes
  of RACE stream per poll (`chunk_len == 0` when the device FIFO is empty).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import fcntl
import os
import struct
import sys
import time
from typing import Dict, List, Optional, Tuple

from query_status import HEADSET_PID, RECEIVER_PID, VID, find_hidraw_nodes


REPORT_ID_RACE_OUT = 0x06
REPORT_ID_RACE_IN = 0x07
PACKET_LEN = 62  # 1 B Report ID + 2 B LE chunk length + up to 59 B payload
MAX_CHUNK_LEN = PACKET_LEN - 3

RACE_CHANNEL_CMD = 0x05
RACE_TYPE_CMD_EXPECTS_RESP = 0x5A
RACE_TYPE_RESPONSE = 0x5B

# Strictly read-only RACE command IDs. Any ID outside this allowlist is rejected.
RACE_READ_SDK_VERSION = 0x0301
RACE_STORAGE_PAGE_READ = 0x0403
RACE_FOTA_PARTITION_INFO_QUERY = 0x1C00
RACE_GET_BUILD_VERSION = 0x1E08

ALLOWED_READONLY_RACE_IDS = frozenset(
    {
        RACE_READ_SDK_VERSION,
        RACE_STORAGE_PAGE_READ,
        RACE_FOTA_PARTITION_INFO_QUERY,
        RACE_GET_BUILD_VERSION,
    }
)

# Linux <linux/hidraw.h>: HIDIOCGINPUT(len) = _IOC(_IOC_WRITE|_IOC_READ, 'H', 0x0A, len)
HIDIOCGINPUT_62 = (3 << 30) | (PACKET_LEN << 16) | (ord("H") << 8) | 0x0A

AIROHA_FLASH_BASE = 0x08000000

PARTITION_TYPE_NAMES: Dict[int, str] = {
    0x01: "SEC_HEADER_1 / BL_CFG",
    0x03: "BOOTLOADER (ARM Cortex-M4F)",
    0x04: "CM4_APP (ARM Cortex-M4F Application)",
    0x06: "DSP0 (HiFi Mini Audio DSP)",
    0x07: "FOTA_STAGING / OFFLINE_DUMP_SYSLOG",
    0x08: "SEC_HEADER_0",
    0x09: "NVDM_PERSISTENT (preserve)",
    0x0A: "ROFS (Voice Prompts)",
    0x0F: "RESERVED / UNUSED",
    0x44: "NVDM_DEFAULT (FOTA-updated, marker 'DUMMYEND')",
}


@dataclass(frozen=True)
class BuildVersionInfo:
    status: int
    board_name: str
    sdk_name: str
    build_timestamp: str


@dataclass(frozen=True)
class FotaPartitionInfo:
    status: int
    start_offset: int
    length: int


@dataclass(frozen=True)
class FlashPartitionEntry:
    index: int
    xip_address: int
    flash_offset: int
    length: int
    ptype: int
    role: str
    present: bool


def build_race_packet(cmd_id: int, payload: bytes = b"") -> bytes:
    """Build a raw Airoha RACE request frame for an allowlisted read-only command."""
    if cmd_id not in ALLOWED_READONLY_RACE_IDS:
        raise ValueError(
            f"Refusing non-allowlisted RACE command 0x{cmd_id:04X}: "
            "only strictly read-only RACE commands are permitted"
        )
    race_len = len(payload) + 2
    return (
        struct.pack(
            "<BBHH",
            RACE_CHANNEL_CMD,
            RACE_TYPE_CMD_EXPECTS_RESP,
            race_len,
            cmd_id,
        )
        + payload
    )


def build_race_hid_output_report(cmd_id: int, payload: bytes = b"") -> bytes:
    """Wrap an allowlisted read-only RACE frame into a 62-byte Report ID 0x06 report."""
    race_frame = build_race_packet(cmd_id, payload)
    if len(race_frame) > MAX_CHUNK_LEN:
        raise ValueError(
            f"RACE frame too large for single 62-byte HID report ({len(race_frame)} > {MAX_CHUNK_LEN})"
        )
    out = bytes([REPORT_ID_RACE_OUT]) + struct.pack("<H", len(race_frame)) + race_frame
    return out.ljust(PACKET_LEN, b"\x00")


def parse_sdk_version_body(body: bytes) -> str:
    """Decode the body of a RACE_READ_SDK_VERSION (0x0301) response."""
    if not body:
        return ""
    slen = body[0]
    raw = body[1 : 1 + slen] if 1 + slen <= len(body) else body[1:]
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def parse_build_version_body(body: bytes) -> BuildVersionInfo:
    """Decode the 113-byte body of a RACE_GET_BUILD_VERSION (0x1E08) response."""
    if len(body) < 17:
        raise ValueError(f"Short 0x1E08 body ({len(body)} bytes)")
    status = body[0]
    board = body[1:17].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    sdk = body[17:65].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    ts = body[65:113].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    return BuildVersionInfo(
        status=status,
        board_name=board,
        sdk_name=sdk,
        build_timestamp=ts,
    )


def parse_fota_partition_info_body(body: bytes) -> FotaPartitionInfo:
    """Decode the 11-byte body of a RACE_FOTA_PARTITION_INFO_QUERY (0x1C00) response."""
    if len(body) < 11:
        raise ValueError(f"Short 0x1C00 body ({len(body)} bytes)")
    status, _reserved, start_offset, length = struct.unpack_from("<BHII", body, 0)
    return FotaPartitionInfo(status=status, start_offset=start_offset, length=length)


def parse_onchip_partition_table(data: bytes) -> List[FlashPartitionEntry]:
    """Parse an Airoha AB156x on-chip flash partition table starting at flash 0x00000000."""
    entries: List[FlashPartitionEntry] = []
    off = 0x0C
    idx = 0
    while off + 48 <= len(data):
        entry = data[off : off + 48]
        addr, _unk4, length = struct.unpack_from("<III", entry, 0)
        ptype = entry[36]
        if ptype == 0xFF or (addr == 0xFFFFFFFF and length == 0xFFFFFFFF):
            break
        present = addr != 0xDEADBEEF and length > 0
        flash_offset = (
            addr - AIROHA_FLASH_BASE if present and addr >= AIROHA_FLASH_BASE else (addr if present else 0)
        )
        entries.append(
            FlashPartitionEntry(
                index=idx,
                xip_address=addr,
                flash_offset=flash_offset,
                length=length,
                ptype=ptype,
                role=PARTITION_TYPE_NAMES.get(ptype, f"UNKNOWN (0x{ptype:02X})"),
                present=present,
            )
        )
        off += 48
        idx += 1
    return entries


def get_race_input_chunk(fd: int) -> bytes:
    """Poll one chunk from Report ID 0x07 via USB Control GET_REPORT (HIDIOCGINPUT)."""
    buf = bytearray(PACKET_LEN)
    buf[0] = REPORT_ID_RACE_IN
    fcntl.ioctl(fd, HIDIOCGINPUT_62, buf)
    if buf[0] != REPORT_ID_RACE_IN:
        return b""
    length = struct.unpack_from("<H", buf, 1)[0]
    if length == 0 or length > MAX_CHUNK_LEN:
        return b""
    return bytes(buf[3 : 3 + length])


def drain_race_fifo(fd: int, max_polls: int = 200) -> int:
    """Drain any stale queued indications from the device's Report ID 0x07 FIFO."""
    total = 0
    for _ in range(max_polls):
        chunk = get_race_input_chunk(fd)
        if not chunk:
            break
        total += len(chunk)
    return total


def race_query(
    fd: int,
    cmd_id: int,
    payload: bytes = b"",
    timeout_s: float = 1.0,
) -> Optional[bytes]:
    """Send an allowlisted read-only RACE query and return the matching 0x5B body."""
    out = build_race_hid_output_report(cmd_id, payload)
    os.write(fd, out)

    stream = bytearray()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        chunk = get_race_input_chunk(fd)
        if chunk:
            stream.extend(chunk)
            while len(stream) >= 6:
                if stream[0] not in (0x05, 0x15):
                    stream.pop(0)
                    continue
                rlen = struct.unpack_from("<H", stream, 2)[0]
                total = 4 + rlen
                if len(stream) < total:
                    break
                rpkt = bytes(stream[:total])
                del stream[:total]
                if rpkt[1] == RACE_TYPE_RESPONSE and struct.unpack_from("<H", rpkt, 4)[0] == cmd_id:
                    return rpkt[6:]
        else:
            time.sleep(0.002)
    return None


def read_flash_pages(fd: int, flash_offset: int, num_pages: int) -> bytes:
    """Read `num_pages` 256-byte flash pages starting at `flash_offset` (0x00000000-relative)."""
    if flash_offset < 0 or num_pages <= 0 or num_pages > 16:
        raise ValueError("Safe probe limits reads to 1..16 pages (256 B..4 KB)")
    out = bytearray()
    for i in range(num_pages):
        addr = flash_offset + i * 0x100
        body = race_query(fd, RACE_STORAGE_PAGE_READ, b"\x00\x01" + struct.pack("<I", addr))
        if body is None or len(body) < 8 + 256 or body[0] != 0:
            status = None if body is None else (body[0] if body else -1)
            raise RuntimeError(f"RACE_STORAGE_PAGE_READ failed at 0x{addr:08X} (status={status})")
        out.extend(body[8 : 8 + 256])
    return bytes(out)


def probe_device(pid: str, dev_node: str, name: str, read_ptable: bool = True) -> int:
    role = "2.4 GHz USB Receiver" if pid == RECEIVER_PID else "Wired USB-C Headset"
    print(f"=== {dev_node} | {VID}:{pid} ({role}) | {name} ===")
    try:
        fd = os.open(dev_node, os.O_RDWR | os.O_NONBLOCK)
    except PermissionError as exc:
        print(f"  ERROR: Cannot open {dev_node}: {exc}", file=sys.stderr)
        print(
            "  Install ../udev/70-hyperx-cloud-iii-wireless.rules and re-plug the device.",
            file=sys.stderr,
        )
        return 1

    try:
        drained = drain_race_fifo(fd)
        if drained:
            print(f"  Drained {drained} stale FIFO byte(s) from Report ID 0x07")

        sdk_body = race_query(fd, RACE_READ_SDK_VERSION)
        if sdk_body is not None:
            print(f"  [0x0301] SDK version   : {parse_sdk_version_body(sdk_body)!r}")
        else:
            print("  [0x0301] SDK version   : <timeout>")

        bld_body = race_query(fd, RACE_GET_BUILD_VERSION)
        if bld_body is not None:
            bld = parse_build_version_body(bld_body)
            print(
                f"  [0x1E08] Build version : board={bld.board_name!r}, "
                f"sdk={bld.sdk_name!r}, timestamp={bld.build_timestamp!r}"
            )
        else:
            print("  [0x1E08] Build version : <timeout>")

        fota_body = race_query(fd, RACE_FOTA_PARTITION_INFO_QUERY, b"\x00")
        if fota_body is not None:
            finfo = parse_fota_partition_info_body(fota_body)
            print(
                f"  [0x1C00] FOTA staging  : status=0x{finfo.status:02X}, "
                f"start=0x{finfo.start_offset:08X}, len=0x{finfo.length:08X} "
                f"({finfo.length:,} B / {finfo.length / 1024:.1f} KB)"
            )
        else:
            print("  [0x1C00] FOTA staging  : <timeout>")

        if read_ptable:
            pt_bytes = read_flash_pages(fd, 0x00000000, 8)  # 2 KB partition table
            entries = parse_onchip_partition_table(pt_bytes)
            max_end = max((e.flash_offset + e.length for e in entries if e.present), default=0)
            print(
                f"  [0x0403] Partition table @ 0x00000000 ({len(entries)} entries, "
                f"flash span = {max_end / (1024 * 1024):.2f} MB / 0x{max_end:08X}):"
            )
            for e in entries:
                if e.present:
                    end_inc = e.flash_offset + e.length - 1
                    print(
                        f"    [{e.index:2d}] 0x{e.flash_offset:08X}..0x{end_inc:08X} "
                        f"({e.length / 1024:7.1f} KB) | type=0x{e.ptype:02X} | {e.role}"
                    )
                else:
                    print(
                        f"    [{e.index:2d}] <unused 0x{e.xip_address:08X}> "
                        f"({0:7.1f} KB) | type=0x{e.ptype:02X} | {e.role}"
                    )
        print()
        return 0
    finally:
        os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--hidraw",
        help="Explicit /dev/hidrawX path to probe (auto-discovers 03f0:05b7 and 03f0:06b7 if omitted)",
    )
    parser.add_argument(
        "--no-ptable",
        action="store_true",
        help="Skip reading the 2 KB flash partition table at 0x00000000 via 0x0403",
    )
    args = parser.parse_args()

    if args.hidraw:
        nodes: List[Tuple[str, str, str]] = [(HEADSET_PID, args.hidraw, "Manual hidraw target")]
    else:
        nodes = find_hidraw_nodes()
        if not nodes:
            print("No HyperX Cloud III Wireless hidraw devices found.", file=sys.stderr)
            return 1

    rc = 0
    for pid, dev_node, name in nodes:
        rc |= probe_device(pid, dev_node, name, read_ptable=not args.no_ptable)
    return rc


if __name__ == "__main__":
    sys.exit(main())
