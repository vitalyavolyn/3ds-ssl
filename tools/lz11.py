#!/usr/bin/env python3
# nintendo lz11: lz11.py d in out | lz11.py c in out
import sys


def decompress(d):
    assert d[0] == 0x11
    size = d[1] | d[2] << 8 | d[3] << 16
    p = 4
    if size == 0:
        size = int.from_bytes(d[4:8], 'little')
        p = 8
    out = bytearray()
    while len(out) < size:
        flags = d[p]
        p += 1
        for bit in range(8):
            if len(out) >= size:
                break
            if not flags & (0x80 >> bit):
                out.append(d[p])
                p += 1
                continue
            b = d[p]
            ind = b >> 4
            if ind == 0:
                n = ((b & 0xF) << 4 | d[p + 1] >> 4) + 0x11
                disp = ((d[p + 1] & 0xF) << 8 | d[p + 2]) + 1
                p += 3
            elif ind == 1:
                n = ((b & 0xF) << 12 | d[p + 1] << 4 | d[p + 2] >> 4) + 0x111
                disp = ((d[p + 2] & 0xF) << 8 | d[p + 3]) + 1
                p += 4
            else:
                n = ind + 1
                disp = ((b & 0xF) << 8 | d[p + 1]) + 1
                p += 2
            for _ in range(n):
                out.append(out[-disp])
    return bytes(out)


def compress(d):
    # greedy matcher over a hash of 3-byte prefixes, window 4096
    out = bytearray([0x11, len(d) & 0xFF, len(d) >> 8 & 0xFF, len(d) >> 16 & 0xFF])
    heads = {}
    p = 0
    while p < len(d):
        flag_pos = len(out)
        out.append(0)
        flags = 0
        for bit in range(8):
            if p >= len(d):
                break
            best_n, best_disp = 0, 0
            key = d[p:p + 3]
            for q in reversed(heads.get(key, [])[-16:]):
                disp = p - q
                if disp > 0x1000:
                    continue
                n = 0
                while n < 0x10110 and p + n < len(d) and d[q + n] == d[p + n]:
                    n += 1
                if n > best_n:
                    best_n, best_disp = n, disp
            take = best_n if best_n >= 3 else 1
            if best_n >= 3:
                flags |= 0x80 >> bit
                disp = best_disp - 1
                n = best_n
                if n <= 0x10:
                    out += bytes([(n - 1) << 4 | disp >> 8, disp & 0xFF])
                elif n <= 0x110:
                    m = n - 0x11
                    out += bytes([m >> 4, (m & 0xF) << 4 | disp >> 8, disp & 0xFF])
                else:
                    m = n - 0x111
                    out += bytes([0x10 | m >> 12, m >> 4 & 0xFF, (m & 0xF) << 4 | disp >> 8, disp & 0xFF])
            else:
                out.append(d[p])
            for i in range(p, p + take):
                heads.setdefault(d[i:i + 3], []).append(i)
            p += take
        out[flag_pos] = flags
    while len(out) % 4:
        out.append(0)
    return bytes(out)


if __name__ == '__main__':
    mode, src, dst = sys.argv[1:4]
    data = open(src, 'rb').read()
    open(dst, 'wb').write(decompress(data) if mode == 'd' else compress(data))
