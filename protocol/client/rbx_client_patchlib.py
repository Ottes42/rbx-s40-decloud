#!/usr/bin/env python3
"""Patch a fresh copy of libUBICAPIs.so so glibc's hard-float ld-linux can load it.
Usage: rbx_client_patchlib.py <src.so> <out.so>
Two patches, both loader-gates only (no code change):
  1. e_flags soft-float 0x05000200 -> hard-float 0x05000400  (safe: no float crosses
     the lib<->glibc boundary; all 69 imports are integer/pointer).
  2. Neuter DT_VERSYM/DT_VERNEED/DT_VERNEEDNUM so Android 'LIBC' version req is dropped.
"""
import sys, struct
from elftools.elf.elffile import ELFFile
src, out = sys.argv[1], sys.argv[2]
d = bytearray(open(src, "rb").read())
# 1) e_flags @0x24
old = struct.unpack_from("<I", d, 0x24)[0]
assert old == 0x05000200, "unexpected e_flags 0x%08x" % old
struct.pack_into("<I", d, 0x24, 0x05000400)
# 2) version dyn-tags -> DT_DEBUG (ignored for a .so)
elf = ELFFile(open(src, "rb"))
dyn = elf.get_section_by_name(".dynamic"); off = dyn["sh_offset"]
KILL = {0x6ffffff0, 0x6ffffffe, 0x6fffffff}
i = 0
while True:
    tag = struct.unpack_from("<I", d, off + i*8)[0]
    if tag == 0: break
    if tag in KILL: struct.pack_into("<I", d, off + i*8, 0x15)
    i += 1
open(out, "wb").write(d)
print("patched ->", out)
