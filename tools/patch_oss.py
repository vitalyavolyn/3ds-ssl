#!/usr/bin/env python3
# patches the browser's oss.cro so curl's tls goes through ssl:C (see notes/browser-re.md)
# usage: patch_oss.py oss.cro.lex hook.bin hook_close_offset out.cro.lex
import os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lz11

CONNECT = 0x23828  # ossl_connect_common, start of the dead region we overwrite
REGION_END = 0x24328  # ossl_recv
CLOSE = 0x4fe30  # Curl_ossl_close
CONNECT_CODE = bytes.fromhex('ffb585b01c210646')
CLOSE_CODE = bytes.fromhex('1c2270b551430025')

src, hook_path, close_off, dst = sys.argv[1], sys.argv[2], int(sys.argv[3], 0), sys.argv[4]
cro = bytearray(lz11.decompress(open(src, 'rb').read()))
hook = open(hook_path, 'rb').read()
u32 = lambda o: struct.unpack_from('<I', cro, o)[0]

assert cro[0x80:0x84] == b'CRO0'
if cro[CONNECT:CONNECT + 8] != CONNECT_CODE or cro[CLOSE:CLOSE + 8] != CLOSE_CODE:
    sys.exit('unexpected code, different browser version?')
assert len(hook) <= REGION_END - CONNECT, 'hook too big'

# hook over the dead openssl connect code, rest of the region zeroed
cro[CONNECT:REGION_END] = hook + bytes(REGION_END - CONNECT - len(hook))

# Curl_ossl_close: thumb "bx pc; nop" then an arm branch to hook_close
target = CONNECT + close_off
branch = 0xEA000000 | ((target - (CLOSE + 4 + 8)) >> 2 & 0xFFFFFF)
cro[CLOSE:CLOSE + 8] = struct.pack('<HHI', 0x4778, 0x46C0, branch)

# ro must not relocate anything inside the patched code
segs = [struct.unpack_from('<3I', cro, u32(0xC8) + 12 * i) for i in range(u32(0xCC))]
patched = [(CONNECT, REGION_END), (CLOSE, CLOSE + 8)]
dropped = 0
for table, num in ((0x128, 0x12C), (0xF8, 0xFC)):
    for i in range(u32(num)):
        e = u32(table) + 12 * i
        so = u32(e)
        off = segs[so & 15][0] + (so >> 4)
        if any(a <= off < b for a, b in patched):
            cro[e + 4] = 0  # R_ARM_NONE
            dropped += 1

open(dst, 'wb').write(lz11.compress(bytes(cro)))
print('hook %d bytes, %d relocations dropped, wrote %s' % (len(hook), dropped, dst))
