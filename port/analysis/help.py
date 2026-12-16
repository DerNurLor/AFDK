"""Offline WinHelp reader for the two files shipped here, not a generic HLP viewer."""
import hashlib
import html
import json
import re
import struct
from pathlib import Path

BASE = Path(__file__).resolve().parents[2]
DEST = BASE / "port/docs/help"
# Surrogates obtained with helpdeco -g. Names are not unique; hashes are verified.
NAMES = """
31GJ9V5 _Y70WH _Y71WF _Y74WH 1P49CVK EDITOR 7ILO0UP 1ZC.UY_ G80H.1 8MQS0V
JNYB.X IL97O8 XX0B9Y IKZ7IL F.G2BO MODEL G0K4PB 2352Z0D U_OZ2 22JVJV6 1BIKD4L
22KZOQP 1XIHDKS 5ORLQKZ 34SGFW4 MENU 8ZYAUR 8ZX.S6 N_KJK3 7_WSOS 7DX3VZ
3AZSWS V9._BB TB 1_Z1TNP 799E2D B0Y1MX BAY.U4 FKGUI7 MKOHKO 38F3.X4 1GRQZCO
11S2MX3 HY2OQN HY6Z2Z FMSUQI 8X854F 109OOFU 6G7QL3 TABLE 055LT4 E4.8G 1CQEL5
87S8C 4ASSY9P MEMORY 1MC2TDJ AUTO 32EIFO5 19ZER.O
""".split()


def context_hash(name):
    value = 0
    for ch in name:
        value = (43 * value + " 1234567890 ._   ABCDEFGHIJKLMNOPQRSTUVWXYZ".index(ch)) & 0xffffffff
    return value


IDS = {context_hash(name): name for name in NAMES}


def directory(file):
    data = file.read_bytes()
    signature, start, free, size = struct.unpack_from("<IIII", data)
    assert (signature, free, size) == (0x35f3f, 0xffffffff, len(data))
    # One B+ tree leaf with zero-terminated names and u32 addresses.
    count = struct.unpack_from("<H", data, start + 49)[0]
    p = start + 55
    pointers = {"<directory>": start}
    for _ in range(count):
        q = data.index(b"\0", p)
        pointers[data[p:q].decode()] = struct.unpack_from("<I", data, q + 1)[0]
        p = q + 5
    p = 16
    result, metadata = {}, {}
    for key, offset in sorted(pointers.items(), key=lambda it: it[1]):
        reserved, used, flags = struct.unpack_from("<IIB", data, offset)
        assert offset == p and used + 9 <= reserved
        p += reserved
        result[key] = data[offset + 9:offset + 9 + used]
        metadata[key] = dict(offset=offset, reserved=reserved, used=used, flags=flags,
                             sha256=hashlib.sha256(result[key]).hexdigest())
    assert p == size
    return result, metadata


def unpack(data, mode=2):
    if mode & 2:
        out = bytearray()
        pos = 0
        while pos < len(data):
            mask = data[pos]
            pos += 1
            for bit in range(8):
                if pos == len(data):
                    break
                if mask & (1 << bit):
                    pair = struct.unpack_from("<H", data, pos)[0]
                    pos += 2
                    for _ in range(3 + (pair >> 12)):
                        out.append(out[-1 - (pair & 4095)])
                else:
                    out.append(data[pos])
                    pos += 1
        data = bytes(out)
    if mode & 1:
        out = bytearray()
        entries = iter(data)
        for tag in entries:
            if tag & 128:
                for _ in range(tag & 127):
                    out.append(next(entries))
            elif tag:
                out.extend([next(entries)] * tag)
        data = bytes(out)
    return data


class Reader:
    def __init__(self, data):
        self.data = data
        self.i = 0

    def int(self, n=1):
        self.i += n
        assert self.i <= len(self.data)
        return int.from_bytes(self.data[self.i - n:self.i], "little")

    def compact(self, n=1, signed=False):
        width = 2 * n if self.data[self.i] & 1 else n
        val = self.int(width) >> 1
        return val - (1 << (8 * width - 2)) if signed else val


def bitmap(stream):
    assert struct.unpack_from("<HI", stream, 2) == (1, 8)
    r = Reader(stream[8:])
    assert r.int() == 6
    mode = r.int()
    r.compact(2)
    r.compact(2)
    planes, bpp = r.compact(), r.compact()
    w, h, colors, important, length, hotspots = (r.compact(2) for _ in range(6))
    offset, hot = r.int(4), r.int(4)
    assert not hotspots and not hot and planes == 1
    # The 16-bit streams reserve 256 KiB for a palette. Skip it using the
    # actual picture offset; decoding from the end of the header is incorrect.
    palette = r.data[r.i:offset] if bpp <= 8 else b""
    pixels = unpack(r.data[offset:offset + length], mode)
    assert len(pixels) == ((w * bpp + 31) // 32) * 4 * h
    start = len(palette) + 54
    bmp = struct.pack("<2sIII", b"BM", start + len(pixels), 0, start)
    bmp += struct.pack("<IIIHHIIIIII", 40, w, h, 1, bpp, 0, len(pixels), 0, 0, len(palette)//4, 0)
    return bmp + palette + pixels, dict(width=w, height=h, bpp=bpp, mode=mode, offset=offset)


def phrases(data):
    count, _, length = struct.unpack_from("<HHI", data)
    places = struct.unpack_from(f"<{count+1}H", data, 8)
    text = unpack(data[8 + places[0]:])
    assert len(text) == length
    return [text[a-places[0]:b-places[0]] for a, b in zip(places, places[1:])]


def expand(data, dictionary):
    src = iter(data)
    out = bytearray()
    for c in src:
        if 0 < c < 16:
            index, space = divmod((c-1) * 256 + next(src), 2)
            out += dictionary[index]
            if space:
                out += b" "
        else:
            out.append(c)
    return bytes(out)


def paragraph(fmt, text, table):
    """Emit inline markers for labels, icon references and table cells."""
    r = Reader(fmt)
    r.compact(2, True)
    delta = r.compact()
    strings = iter(text.decode("cp1251").split("\0"))
    if table:
        cols, kind = r.int(), r.int()
        r.int(cols * 4 + (0 if kind & 1 else 2))
    out = []
    last = None
    while r.i < len(fmt):
        if table:
            col = r.int(2)
            if col == 65535:
                break
            if last is not None and col != last:
                out.append("\t")
            last = col
            r.int(3)
        r.int(4)
        flags = r.int(2)
        for bit in range(7):
            if flags & (1 << bit):
                r.compact(1 if bit else 2)
        if flags & 256:
            r.int(3)
        if flags & 512:
            for _ in range(r.compact(1, True)):
                if r.compact() & 16384:
                    r.compact()
        while True:
            out.append(next(strings))
            op = r.int()
            if op == 255:
                break
            if op == 128:
                r.int(2)
            elif op in (129, 130, 131):
                out.append("\t" if op == 131 else "\n")
            elif op == 134:
                assert r.int() == 34 and r.compact(2, True) == 4
                r.compact()
                assert r.int(2) == 0
                out.append(f"{{bm{r.int(2)}}}")
            elif op in (226, 227):
                out.append("{" + IDS[r.int(4)] + "|")
            elif op == 137:
                out.append("}")
            else:
                raise ValueError(f"{op:02x} in {fmt.hex()}")
    assert r.i == len(fmt) and not any(strings)
    return delta, "".join(out).strip()


def topics(streams):
    dictionary = phrases(streams["|Phrases"])
    mapping = {off: num for num, off in struct.iter_unpack("<II", streams["|CTXOMAP"][2:])}
    tree = streams["|CONTEXT"]
    count = struct.unpack_from("<H", tree, 40)[0]
    entries = sorted((off, h) for h, off in struct.iter_unpack("<II", tree[46:46+8*count]))
    data = streams["|TOPIC"]
    blocks = [unpack(data[p+12:p+4096]) for p in range(0, len(data), 4096)]
    pos, previous, old = 12, 0xffffffff, -1
    rows, records = [], []
    while pos != 0xffffffff:
        index, at = divmod(pos - 12, 16384)
        if old != index:
            offset, old = index * 32768, index
        rec = blocks[index][at:]
        if index+1 < len(blocks):
            rec += blocks[index+1]
        size, length, prev, nxt, split, kind = struct.unpack_from("<IIIIIB", rec)
        assert prev == previous and size <= len(rec)
        text = rec[split:size]
        if len(text) < length:
            text = expand(text, dictionary)
        assert len(text) == length
        records.append(dict(pos=pos, prev=prev, next=nxt, offset=offset, size=size,
                            encoded=size-split, decoded=length, kind=kind, fmt=rec[21:split].hex()))
        if kind == 2:
            if nxt == 0xffffffff:
                break
            anchor, code = entries[len(rows)]
            assert offset <= anchor < offset + 32
            rows.append(dict(name=IDS[code], hash=f"{code:08x}", help_context=mapping.get(anchor),
                             anchor=anchor, pos=pos, blocks=[]))
        else:
            assert kind in (32, 35)
            delta, line = paragraph(rec[21:split], text, kind == 35)
            offset += delta
            if line:
                rows[-1]["blocks"].append(line)
        previous, pos = pos, nxt
    assert len(rows) == count
    return rows, records
