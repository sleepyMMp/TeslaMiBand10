#!/usr/bin/env python3
"""Extract the flat PIC image from a linked ARM ELF payload.

The bridge payload runs from an address the linker does not know, so the ELF is
only a container: the image that gets copied into PSRAM is the allocatable
sections laid out at their link-time offsets. This module performs that
extraction and checks the invariants the payload must keep, without objcopy.
"""
from __future__ import annotations
import struct
from pathlib import Path

# AArch32 relocation types that stay valid after the image is moved.
PC_RELATIVE_RELOCATIONS = frozenset((3, 10, 23, 30, 42, 96))  # includes R_ARM_GOT_PREL


def elf_sections(path):
    data = Path(path).read_bytes()
    if data[:7] != b"\x7fELF\x01\x01\x01":
        raise ValueError("not little-endian ELF32")
    offset = struct.unpack_from("<I", data, 32)[0]
    stride, count, names = struct.unpack_from("<HHH", data, 46)
    rows = [struct.unpack_from("<10I", data, offset + i * stride) for i in range(count)]
    strings = data[rows[names][4]:rows[names][4] + rows[names][5]]
    return data, [(strings[r[0]:].split(b"\0", 1)[0].decode(), r) for r in rows]


RELOCATION_TRAILER_MAGIC = 0x314C4552  # "REL1"


def linked_binary(path):
    """Extract a flat image and append explicit data/GOT relocation offsets."""
    data, sections = elf_sections(path)
    alloc = [(name, r) for name, r in sections if r[2] & 2 and r[5]]
    if any(r[1] == 8 or (r[2] & 1 and name not in ('.data', '.got'))
           for name, r in alloc):
        raise ValueError("staged PIC image has unsupported writable data or BSS")
    absolute = []
    # PC-relative code needs no fixup. BearSSL vtables are the only absolute
    # relocations accepted, and only in their read-only-at-runtime .data tables.
    for name, r in sections:
        if r[1] == 9:
            for pos in range(r[4], r[4] + r[5], 8):
                _, info = struct.unpack_from("<II", data, pos)
                relocation = info & 255
                if relocation in PC_RELATIVE_RELOCATIONS:
                    continue
                if relocation == 2 and name == '.rel.data':
                    offset = struct.unpack_from("<I", data, pos)[0]
                    absolute.append(offset)
                    continue
                raise ValueError(f"non-PIC relocation {relocation} in {name}")
    end = max(r[3] + r[5] for _, r in alloc)
    result = bytearray(end)
    for name, r in alloc:
        result[r[3]:r[3] + r[5]] = data[r[4]:r[4] + r[5]]
    # Clang emits resolved absolute GOT words without a .rel.got section.
    # They are image pointers by construction; validate every one before
    # asking the native bootstrap to add its destination runtime base.
    got = next((r for name, r in sections if name == '.got' and r[2] & 2), None)
    if got is not None:
        if got[3] % 4 or got[5] % 4:
            raise ValueError("unaligned GOT")
        for offset in range(got[3], got[3] + got[5], 4):
            if struct.unpack_from('<I', result, offset)[0] != 0:
                absolute.append(offset)
    absolute = sorted(set(absolute))
    for offset in absolute:
        if offset % 4 or offset < 8 or offset + 4 > end:
            raise ValueError("invalid absolute relocation offset")
        if struct.unpack_from('<I', result, offset)[0] >= end:
            raise ValueError("absolute relocation target outside image")
    if struct.unpack_from("<I", data, 24)[0] & ~1:
        raise ValueError("stage entry must be offset zero")
    trailer = b''.join(struct.pack('<I', offset) for offset in absolute)
    trailer += struct.pack('<II', RELOCATION_TRAILER_MAGIC, len(absolute))
    return bytes(result) + trailer
