#!/usr/bin/env python3
# patches the browser's oss.cro so curl's tls goes through ssl:C (see notes/browser-re.md)
# usage: patch_oss.py oss.cro[.lex] hook_skater.bin hook_spider.bin out
# the new browser ships it lz11-compressed (oss.cro.lex), the old one plain (cro/oss.cro)
import os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lz11

# per browser: region the hook is written over (starting at ossl_connect_common), the bytes we
# expect there, and functions that get redirected into the hook (thumb ones need a stub)
BROWSERS = {
    'skater': {  # new 3ds, curl 7.45
        'region': (0x23828, 0x24328),
        'expect': {0x23828: 'ffb585b01c210646', 0x4fe30: '1c2270b551430025'},
        'thumb': {0x4fe30: 'close'},
        'arm': {},
    },
    'spider': {  # old 3ds, curl 7.20
        'region': (0x91920, 0x921cc),
        'expect': {0x91920: 'ff4f2de90140a0e1', 0x1abdc: '0000a0e1011181e0',
                   0x1ace4: 'f0402de90050a0e1', 0x1af7c: '0000a0e130402de9',
                   0x1adbc: '0000a0e170402de9'},
        'thumb': {},
        'arm': {0x1abdc: 'close', 0x1ace4: 'recv', 0x1af7c: 'send', 0x1adbc: 'certinfo'},
    },
}

src, hooks, dst = sys.argv[1], {'skater': sys.argv[2], 'spider': sys.argv[3]}, sys.argv[4]
raw = open(src, 'rb').read()
packed = raw[0] == 0x11
cro = bytearray(lz11.decompress(raw) if packed else raw)
u32 = lambda o: struct.unpack_from('<I', cro, o)[0]
assert cro[0x80:0x84] == b'CRO0'

name = next((n for n, b in BROWSERS.items()
             if all(cro[o:o + 8].hex() == h for o, h in b['expect'].items())), None)
if not name:
    sys.exit('unknown oss.cro, different browser version?')
b = BROWSERS[name]
hook = open(hooks[name], 'rb').read()
start, end = b['region']
assert len(hook) <= end - start, 'hook too big'
entry = dict(zip(('close', 'recv', 'send', 'certinfo'), struct.unpack_from('<4I', hook, 8)))

cro[start:end] = hook + bytes(end - start - len(hook))
patched = [(start, end)]

def arm_b(at, to):
    return struct.pack('<I', 0xEA000000 | ((to - (at + 8)) >> 2 & 0xFFFFFF))

for at, fn in b['thumb'].items():  # "bx pc; nop" then an arm branch
    cro[at:at + 8] = struct.pack('<HH', 0x4778, 0x46C0) + arm_b(at + 4, start + entry[fn])
    patched.append((at, at + 8))
for at, fn in b['arm'].items():
    cro[at:at + 4] = arm_b(at, start + entry[fn])
    patched.append((at, at + 4))

# ro must not relocate anything inside the patched code
segs = [struct.unpack_from('<3I', cro, u32(0xC8) + 12 * i) for i in range(u32(0xCC))]
dropped = 0
for table, num in ((0x128, 0x12C), (0xF8, 0xFC)):
    for i in range(u32(num)):
        e = u32(table) + 12 * i
        so = u32(e)
        off = segs[so & 15][0] + (so >> 4)
        if any(a <= off < z for a, z in patched):
            cro[e + 4] = 0  # R_ARM_NONE
            dropped += 1

open(dst, 'wb').write(lz11.compress(bytes(cro)) if packed else cro)
print('%s: hook %d bytes, %d relocations dropped, wrote %s' % (name, len(hook), dropped, dst))
