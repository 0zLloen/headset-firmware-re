# HyperX Cloud III Wireless — Firmware Notes

Status: Both the wired USB-C headset (`03f0:06b7` / `03f0:0e9d`, `bcdDevice` `0x3109`, **Airoha AB1565** `AB1565_Headset` `v3.1.0.9`, 8 MB flash, 150-byte HID-only descriptor) and the 2.4 GHz USB wireless receiver (`03f0:05b7` / `03f0:0c9d`, `bcdDevice` `0x4109`, **Airoha AB1565** `AB1565_ULL2_DONGLE` `v4.1.0.9`, 4 MB flash, USB Audio Class 1.0 + 187-byte HID descriptor), along with all 13 read-only `0xFF13:0x0001` (`Report ID 0x66`) status queries (`0x81`..`0x8F`), the official FOTA firmware images (`03F005B7.bin`, `03F006B7.bin`, `03F00C9D.bin`, `03F00E9D.bin`), and live read-only **Airoha RACE over USB HID** (`SET_REPORT 0x06` / `GET_REPORT 0x07`, including SDK/build timestamps, FOTA staging bounds, and complete 8 MB / 4 MB on-chip flash partition tables via `RACE_STORAGE_PAGE_READ 0x0403`), are **Verified** (2026-11-16/26). Nothing has been written to flash on the receiver or headset.

Findings use the labels defined in [`CONTRIBUTING.md`](../../CONTRIBUTING.md#evidence-rules). [`device.yaml`](device.yaml) holds the structured summary.

| File | What it covers |
| :--- | :--- |
| [`usb-and-hid.md`](usb-and-hid.md) | Verified USB device/configuration descriptors for both `03f0:05b7` (receiver) and `03f0:06b7` (wired headset), USB Audio Class 1.0 terminal tree and streaming formats, comparison of the 187-byte and 150-byte HID report descriptors, **Verified** Report ID `0x66` (`0x81`..`0x8F`) status protocol, and **Verified** `0x06`/`0x07` HID-RACE framing |
| [`firmware-updater.md`](firmware-updater.md) | **Verified** Airoha AB1565 FOTA package headers (`03F005B7.bin` / `03F00C9D.bin` `v4.1.0.9` and `03F006B7.bin` / `03F00E9D.bin` `v3.1.0.9`), SHA-256 digests, live-verified complete 8 MB / 4 MB on-chip flash partition tables (`DSP0`, `CM4`, `NVDM`, `ROFS`, `FOTA`, persistent `NVDM`), and live-verified Airoha RACE over USB HID (`0x06`/`0x07`) protocol |
| [`hardware-and-fcc.md`](hardware-and-fcc.md) | Verified **Airoha AB1565** SoCs (`AB1565_ULL2_DONGLE` 4 MB & `AB1565_Headset` 8 MB), FCC grant specifications (`B94-CL007` & `B94-CL007WA`), physical controls, and flash capacities |
| [`re-scripts/`](re-scripts/README.md) | Passive sysfs inspector (`inspect_usb_hid.py`), read-only `0x66` status probe (`query_status.py`), passive event listener (`listen_events.py`), read-only Airoha RACE probe (`probe_race.py`), Airoha FOTA header parser (`inspect_fota_package.py`), and offline unit tests (`test_inspect.py`) |
| [`udev/`](udev/70-hyperx-cloud-iii-wireless.rules) | Non-root `hidraw` access (`TAG+="uaccess"`) for both `03f0:05b7` (receiver) and `03f0:06b7` (wired headset) |

## Open questions

Each with what would settle it:

- **FOTA AES key (`TLV 0x00F0 = 0x01`) & static disassembly**: While the compressed FOTA stream (`0x1000..end`) in `03F005B7.bin` / `03F006B7.bin` is encrypted for on-chip decryption, **`RACE_STORAGE_PAGE_READ (0x0403)` is live-verified unlocked over USB HID** on both `03f0:06b7` and `03f0:05b7`, so plaintext firmware (Bootloader `0x00003000`, DSP0 `0x00013000`, CM4 `0x00133000`/`0x000E2000`, NVDM, ROFS) can be read directly over USB without needing the AES key or hardware flash clips. Settle: take a local read-only backup (Step 6) and disassemble the bootloader/CM4 image in Ghidra (Step 5) if custom firmware or FOTA re-encryption is needed.
- **`0x0A`/`0x0B` dongle-relay RACE framing**: All 13 `0x66` read queries (`0x81`..`0x8F`), all 6 reversible `0x66` write commands (`0x01`–`0x05`, `0x0F`), all 11 `0x66` events (`0x02`, `0x05`, `0x07`..`0x0F`), local `0x06`/`0x07` RACE framing, and `0x05` Telephony Off-Hook LED/Hook Switch are now **Verified** live. Settle `0x0A`/`0x0B` dongle-relay RACE framing via a passive `usbmon` capture of HyperX NGENUITY during a wireless relay operation or static analysis of `AirohaHidCoreLib.dll`.
- **Physical PCB markings, OEM/ODM silkscreen, & test points (`UART0` / `1-Wire RACE` / `SWD`)**: Public FCC Internal Photos PDFs exist on FCCID.io for `B94-CL007` (~1.5 MB) and `B94-CL007WA` (~538 KB). Settle: inspect the FCC Internal Photos PDFs or PCB pads during a physical teardown.

## Sources

- Retail unit: `03f0:05b7` receiver (`bcdDevice` `0x4109`) and `03f0:06b7` wired USB-C headset (`bcdDevice` `0x3109`), Linux `lsusb -v`, `/sys/bus/usb/devices/*`, `/proc/asound/card1`, `/sys/class/hidraw/*/device/report_descriptor`, `re-scripts/query_status.py`, `re-scripts/listen_events.py`, and `re-scripts/probe_race.py`, 2026-11-16/17/26.
- Official HyperX NGENUITY installer: `HyperX_NGENUITY_Installer_2.38.0.0.exe` (`435,177,264` B, `Setup_2.38.0.0_x64.msix`: `Assets/Firmware/03F005B7.bin`, `03F006B7.bin`, `03F00C9D.bin`, `03F00E9D.bin`, `Assets/Native/AirohaHidCoreLib.dll`, `Assets/Native/NGenuity2Helper.exe`), 2026-11-17.
- FCC ID `B94-CL007` (headset, model `CL007`): <https://fccid.io/B94-CL007>
- FCC ID `B94-CL007WA` (2.4 GHz USB wireless dongle, model `CL007WA`): <https://fccid.io/B94-CL007WA>
- Third-party open-source protocol documentation: [LennardKittner/HyperHeadset](https://github.com/LennardKittner/HyperHeadset), [esdedev/nogenuity](https://github.com/esdedev/nogenuity), [HeyOkay/HaloBattery](https://github.com/HeyOkay/HaloBattery), [Sapd/HeadsetControl](https://github.com/Sapd/HeadsetControl), [auracast-research/race-toolkit](https://github.com/auracast-research/race-toolkit).
