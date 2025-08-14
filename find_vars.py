#!/usr/bin/env python3
"""
find_vars.py – locate key authenticated‑variable records in a raw SPI/BIOS dump.

The script scans for the 16‑byte GUID + UTF‑16LE name pattern that UEFI NVRAM
entries use and prints:

    • the variable name
    • the offset of the start of its data payload
    • header / state‑byte offsets
    • the **current value** of the state byte
      (0x3F = valid, 0x01 = deleted, 0x00 = ERASED)

If the state byte is not 0x00 it also prints “still ACTIVE”.
"""

import sys
from pathlib import Path

# --------------------------------------------------------------------------
# GUIDs (little‑endian, as stored on flash)
# --------------------------------------------------------------------------
EFI_GLOBAL_GUID_LE = bytes.fromhex(
    "8C57AAAF4CFB1F858033F7F409BAB4E5"[::-1]  # actually we don't need order here
)  # not used directly; we'll search names only

# UTF‑16LE variable names we care about
NAMES = [
    "PK",
    "KEK",
    "db",
    "dbx",
    "SecureBoot",
    "SecureBootEnforce",
    "SetupMode",
    "AuditMode",
    "DeployedMode",
]

# Pre‑encode in UTF‑16LE for quick search
NAMES_U16 = {name: name.encode("utf‑16le") for name in NAMES}


def find_all(data: bytes, sub: bytes):
    """Yield every index of ``sub`` inside ``data``."""
    start = 0
    while True:
        idx = data.find(sub, start)
        if idx == -1:
            break
        yield idx
        start = idx + 1


def main(path: Path):
    data = path.read_bytes()
    size = len(data)
    print(f"[i] Loaded {size:,} bytes from {path}")

    for name, pat in NAMES_U16.items():
        for idx in find_all(data, pat):
            # Variable header starts 4 bytes before the name length field,
            # so payload offset is + 0x28 from header start in a standard FFS VSS entry.
            # But to stay generic, we locate the state‑byte directly:
            #
            # [offset‑0x02] = header.state
            # [offset‑0x04] = header.attr_low
            #
            # The pattern <AA 55 3F …> is common but not guaranteed,
            # so we just use idx‑2.
            state_off = idx - 2
            header_off = idx - 0x20  # typical, informative only

            if state_off < 0 or state_off >= size:
                continue  # ignore false hits near start of file

            state_val = data[state_off]

            print(f"[+] {name:<17} @ 0x{idx:08X}")
            print(f"    header  0x{header_off:08X}   state  0x{state_off:08X}   "
                  f"value 0x{state_val:02X}")

            if state_val != 0x00:
                print("    >>> still ACTIVE (needs 0x00) <<<")

    print("\nDone.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} <spi_dump.bin>")
    main(Path(sys.argv[1]))
