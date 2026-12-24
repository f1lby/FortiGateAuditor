"""Generate fortiaudit.ico (a red shield with a white tick) using only the standard library."""
import math
import struct
import sys
import zlib

SIZES = (16, 24, 32, 48, 64, 128, 256)
TOP, BOTTOM, BEND, HALF = 0.07, 0.95, 0.52, 0.38
TICK = [(0.30, 0.50), (0.44, 0.65), (0.71, 0.36)]


def _seg_dist(px, py, a, b):
    (ax, ay), (bx, by) = a, b
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def _inside_shield(u, v):
    if v < TOP or v > BOTTOM:
        return False
    if v <= BEND:
        w = HALF
    else:
        k = (v - BEND) / (BOTTOM - BEND)
        w = HALF * math.sqrt(max(0.0, 1 - k * k)) * (1 - 0.15 * k)
    return abs(u - 0.5) <= w


def _pixel(u, v, size):
    if not _inside_shield(u, v):
        return None
    thick = max(0.06, 1.6 / size)
    if min(_seg_dist(u, v, TICK[0], TICK[1]), _seg_dist(u, v, TICK[1], TICK[2])) < thick:
        return (255, 255, 255)
    shade = 1 - 0.35 * v  # darker towards the bottom
    edge = not _inside_shield(u - 0.035, v) or not _inside_shield(u + 0.035, v) or not _inside_shield(u, v - 0.03)
    base = (150, 20, 20) if edge else (214, 38, 38)
    return tuple(int(c * shade) for c in base)


def render(size, ss=4):
    rows = []
    for y in range(size):
        row = bytearray()
        for x in range(size):
            r = g = b = a = 0
            for sy in range(ss):
                for sx in range(ss):
                    p = _pixel((x + (sx + 0.5) / ss) / size, (y + (sy + 0.5) / ss) / size, size)
                    if p:
                        r += p[0]; g += p[1]; b += p[2]; a += 1
            if a:
                row += bytes((r // a, g // a, b // a, 255 * a // (ss * ss)))
            else:
                row += b"\0\0\0\0"
        rows.append(bytes(row))
    return rows


def png(size, rows):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    raw = b"".join(b"\0" + r for r in rows)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def main(out="fortiaudit.ico"):
    images = [png(s, render(s)) for s in SIZES]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries, data = b"", b""
    for s, img in zip(SIZES, images):
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(img), offset + len(data))
        data += img
    with open(out, "wb") as fh:
        fh.write(header + entries + data)
    print(f"wrote {out}")


if __name__ == "__main__":
    main(*sys.argv[1:])
