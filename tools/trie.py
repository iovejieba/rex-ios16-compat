#!/usr/bin/env python3
"""LC_DYLD_EXPORTS_TRIE 编解码（对 libiOS16Compat.dylib 实测验证）。"""
import sys
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

def uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def uread(buf, o):
    r = sh = 0
    while True:
        x = buf[o]; o += 1
        r |= (x & 0x7F) << sh
        if not x & 0x80:
            return r, o
        sh += 7


def encode(entries):
    """entries: [(name, addr)] -> trie bytes

    node := terminalSize:uleb [flags:uleb addr:uleb] childCount:u8
            childCount * { edgeChar:NUL childOffset:uleb }
    childOffset 相对 trie 起点。
    """
    kids, terms = {}, {}
    kids[()] = {}
    for name, addr in entries:
        p = ()
        for ch in name:
            kids.setdefault(p, {})
            kids[p].setdefault(ch, p + (ch,))
            p = p + (ch,)
            kids.setdefault(p, {})
        terms[p] = addr

    # 深度优先前序
    seq = []
    st = [()]
    while st:
        p = st.pop()
        seq.append(p)
        for ch in reversed(sorted(kids.get(p, {}))):
            st.append(kids[p][ch])

    def head(p, off):
        if p in terms:
            payload = uleb(0) + uleb(terms[p])
            h = len(uleb(len(payload))) + len(payload)
        else:
            h = len(uleb(0))
        h += 1
        for ch in sorted(kids.get(p, {})):
            h += 1 + 1 + len(uleb(off[kids[p][ch]]))
        return h

    off = {p: 0 for p in seq}
    for _ in range(200):
        changed = False
        pos = 0
        for p in seq:
            if off[p] != pos:
                off[p] = pos
                changed = True
            pos += head(p, off)
        if not changed:
            total = pos
            break
    else:
        raise RuntimeError("trie 布局未收敛")

    buf = bytearray(total)
    for p in seq:
        o = off[p]
        if p in terms:
            payload = uleb(0) + uleb(terms[p])
            th = uleb(len(payload))
            buf[o:o + len(th)] = th; o += len(th)
            buf[o:o + len(payload)] = payload; o += len(payload)
        else:
            buf[o] = 0; o += 1
        ks = sorted(kids.get(p, {}))
        buf[o] = len(ks); o += 1
        for ch in ks:
            buf[o] = ord(ch); buf[o + 1] = 0; o += 2
            e = uleb(off[kids[p][ch]])
            buf[o:o + len(e)] = e; o += len(e)
    return bytes(buf)


def decode(buf, base=0, size=None):
    if size is None:
        size = len(buf) - base
    out = []

    def walk(off, prefix, depth=0):
        if off >= size or depth > 400:
            return
        o = base + off
        t, o = uread(buf, o)
        if t:
            flags, o = uread(buf, o)
            if flags & 0x08:                       # reexport
                _ord, o = uread(buf, o)
                n, o = uread(buf, o)
                o += n
            else:
                addr, o = uread(buf, o)
                if flags & 0x10:
                    _res, o = uread(buf, o)
                out.append(dict(name=prefix, addr=addr, flags=flags))
        cnt = buf[o]; o += 1
        nxt = []
        for _ in range(cnt):
            e = buf.index(b"\x00", o)
            edge = buf[o:e].decode("utf-8", "replace")
            o = e + 1
            coff, o = uread(buf, o)
            nxt.append((edge, coff))
        for edge, coff in nxt:
            walk(coff, prefix + edge, depth + 1)

    walk(0, "", 0)
    return out
