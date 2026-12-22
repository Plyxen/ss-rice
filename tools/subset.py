"""Cuts a TrueType font down to the characters ss-rice shows. Needs nothing but Python.

    python tools/subset.py Iosevka-Regular.ttf res/iosevka-400.ttf

Glyphs, metrics, hinting and the name table (which carries the copyright and licence) are kept,
the layout tables (ligatures, kerning) are dropped."""
import struct, sys

WANT = [(0x20, 0x7E), (0xA0, 0x17F), (0x218, 0x21B), (0x386, 0x3CE), (0x400, 0x45F), (0x490, 0x491), (0x2010, 0x2015), (0x2018, 0x201E),
        (0x2020, 0x2022), (0x2026, 0x2026), (0x2030, 0x2030), (0x2039, 0x203A), (0x20AC, 0x20AC), (0x2122, 0x2122), (0x2190, 0x2193),
        (0x2500, 0x2502), (0x2588, 0x258C), (0x276F, 0x276F), (0xFFFD, 0xFFFD)]


def u16(d, o): return struct.unpack('>H', d[o:o + 2])[0]
def u32(d, o): return struct.unpack('>L', d[o:o + 4])[0]


def read(path):
    d = open(path, 'rb').read()
    t = {}
    for i in range(u16(d, 4)):
        o = 12 + 16 * i
        t[d[o:o + 4].decode()] = d[u32(d, o + 8):u32(d, o + 8) + u32(d, o + 12)]
    return t


def chars(c):
    for i in range(u16(c, 2)):
        s = u32(c, 8 + 8 * i)
        if u16(c, s) == 12:
            return {x: g + x - a for k in range(u32(c, s + 12)) for a, b, g in [struct.unpack('>LLL', c[s + 16 + 12 * k:s + 28 + 12 * k])] for x in range(a, b + 1)}
    raise SystemExit('no full character table in this font')


def parts(g):
    """Offsets of the glyph numbers inside a composite glyph."""
    if len(g) < 10 or struct.unpack('>h', g[:2])[0] >= 0:
        return
    o = 10
    while True:
        flags = u16(g, o)
        yield o + 2
        o += 4 + (4 if flags & 1 else 2) + (2 if flags & 8 else 4 if flags & 0x40 else 8 if flags & 0x80 else 0)
        if not flags & 0x20:
            return


def table_sum(b):
    b += b'\0' * (-len(b) % 4)
    return sum(struct.unpack('>%dL' % (len(b) // 4), b)) & 0xFFFFFFFF


def main(src, out):
    t = read(src)
    long = u16(t['head'], 50)
    loca = [u32(t['loca'], 4 * i) if long else 2 * u16(t['loca'], 2 * i) for i in range(u16(t['maxp'], 4) + 1)]
    glyph = lambda i: t['glyf'][loca[i]:loca[i + 1]]
    have = chars(t['cmap'])
    pick = {c: have[c] for a, b in WANT for c in range(a, b + 1) if c in have}
    order = [0] + sorted(set(pick.values()) - {0})
    for i in order:  # grows while a composite brings in its parts
        for o in parts(glyph(i)):
            if u16(glyph(i), o) not in order:
                order.append(u16(glyph(i), o))
    new = {old: i for i, old in enumerate(order)}
    glyf, offs, hmtx = b'', [0], b''
    nh = u16(t['hhea'], 34)
    for i in order:
        g = bytearray(glyph(i))
        for o in parts(bytes(g)):
            g[o:o + 2] = struct.pack('>H', new[u16(g, o)])
        glyf += bytes(g) + b'\0' * (-len(g) % 4)
        offs.append(len(glyf))
        lsb = t['hmtx'][4 * i + 2:4 * i + 4] if i < nh else t['hmtx'][4 * nh + 2 * (i - nh):][:2]
        hmtx += t['hmtx'][4 * min(i, nh - 1):][:2] + lsb
    runs = []
    for c, g in sorted((c, new[g]) for c, g in pick.items()):
        if runs and runs[-1][1] == c - 1 and runs[-1][2] + c - runs[-1][0] == g:
            runs[-1][1] = c
        else:
            runs.append([c, c, g])
    # Format 4: what Windows reads for the characters below U+10000.
    seg = runs + [[0xFFFF, 0xFFFF, 0]]
    n = len(seg)
    p = 1 << (n.bit_length() - 1)
    f4 = struct.pack('>HHHH', 2 * n, 2 * p, p.bit_length() - 1, 2 * n - 2 * p)
    f4 += b''.join(struct.pack('>H', s[1]) for s in seg) + b'\0\0' + b''.join(struct.pack('>H', s[0]) for s in seg)
    f4 += b''.join(struct.pack('>H', (s[2] - s[0]) & 0xFFFF if s[0] != 0xFFFF else 1) for s in seg) + b'\0\0' * n
    f4 = struct.pack('>HHH', 4, len(f4) + 6, 0) + f4
    head, hhea, maxp = bytearray(t['head']), bytearray(t['hhea']), bytearray(t['maxp'])
    head[8:12], head[50:52] = b'\0' * 4, b'\0\1'
    hhea[34:36] = maxp[4:6] = struct.pack('>H', len(order))
    res = {'cmap': struct.pack('>HHHHL', 0, 1, 3, 1, 12) + f4, 'glyf': glyf, 'loca': b''.join(struct.pack('>L', x) for x in offs), 'hmtx': hmtx,
           'head': bytes(head), 'hhea': bytes(hhea), 'maxp': bytes(maxp), 'post': struct.pack('>L', 0x30000) + t['post'][4:32]}
    res.update({k: t[k] for k in ('OS/2', 'name', 'cvt ', 'fpgm', 'prep', 'gasp') if k in t})
    n = len(res)
    p = 1 << (n.bit_length() - 1)
    font = struct.pack('>LHHHH', 0x10000, n, 16 * p, p.bit_length() - 1, 16 * (n - p))
    body, at, where = b'', 12 + 16 * n, 0
    for k in sorted(res):
        if k == 'head':
            where = at + len(body)
        font += k.encode() + struct.pack('>LLL', table_sum(res[k]), at + len(body), len(res[k]))
        body += res[k] + b'\0' * (-len(res[k]) % 4)
    font = bytearray(font + body)
    font[where + 8:where + 12] = struct.pack('>L', (0xB1B0AFBA - table_sum(bytes(font))) & 0xFFFFFFFF)
    open(out, 'wb').write(font)
    print(out, len(font) // 1024, 'KB', len(pick), 'characters', len(order), 'glyphs')


main(*sys.argv[1:])
