#!/usr/bin/env python3
"""
trie2.py — 严格按 dyld 规范实现 LC_DYLD_EXPORTS_TRIE。

真实格式（容易搞错的地方）：

  node  := terminalSize:uleb8
           [terminalData]              # terminalSize 字节，非 0 时才存在
           childCount:u8
           childCount * child

  child := edgeLabel                # 见下
           nodeOffset:uleb8         # 相对 trie 起点

  edgeLabel 的编码取决于本节点的 terminalSize：
    terminalSize == 0  ->  NUL 结尾变长字符串
    terminalSize != 0  ->  定长 (terminalSize + 1) 字节，右侧补 0

terminalData 本身：
    flags:uleb8 [addr:uleb8]         # 且长度为 terminalSize

之所以这么设计：同一节点下所有兄弟的边名共享同一个定长字段宽度，
省掉每个边一个 NUL。

之前把 edge 一律写成 NUL 结尾，dyld 按定长读，偏移就错位成 0，
报 "malformed trie child, nodeOffset=0x0 out of range"。
"""


def uleb(n):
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
        x = buf[o]
        o += 1
        r |= (x & 0x7F) << sh
        if not x & 0x80:
            return r, o
        sh += 7


def encode(entries):
    """entries: [(name, addr)] -> trie bytes"""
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

    # 前序：父节点先占位，子节点紧随（兄弟按字符排序）
    seq = []
    st = [()]
    while st:
        p = st.pop()
        seq.append(p)
        for ch in reversed(sorted(kids.get(p, {}))):
            st.append(kids[p][ch])

    def terminal(p):
        """返回节点自己的 terminalData（不含 terminalSize 前缀）"""
        if p not in terms:
            return b""
        return uleb(0) + uleb(terms[p])

    def edge_width(p):
        """决定本节点下边名的字段宽度：0 表示用 NUL 结尾"""
        t = len(terminal(p))
        return t

    def head_len(p, off):
        t = terminal(p)
        h = len(uleb(len(t))) + len(t) + 1        # terminalSize + data + childCount
        w = len(t)
        for ch in sorted(kids.get(p, {})):
            if w == 0:
                h += 1 + 1 + len(uleb(off[kids[p][ch]]))          # ch + NUL + off
            else:
                h += (w + 1) + len(uleb(off[kids[p][ch]]))        # 定长 + off
        return h

    off = {p: 0 for p in seq}
    for _ in range(200):
        changed = False
        pos = 0
        for p in seq:
            if off[p] != pos:
                off[p] = pos
                changed = True
            pos += head_len(p, off)
        if not changed:
            total = pos
            break
    else:
        raise RuntimeError("trie 布局未收敛")

    buf = bytearray(total)
    for p in seq:
        o = off[p]
        t = terminal(p)
        ts = uleb(len(t))
        buf[o:o + len(ts)] = ts
        o += len(ts)
        if t:
            buf[o:o + len(t)] = t
            o += len(t)
        ks = sorted(kids.get(p, {}))
        buf[o] = len(ks)
        o += 1
        w = len(t)
        for ch in ks:
            if w == 0:
                buf[o] = ord(ch)
                buf[o + 1] = 0
                o += 2
            else:
                name = ch.encode()
                if len(name) > w + 1:
                    raise ValueError(f"边名过长: {ch!r} > {w+1}")
                buf[o:o + w + 1] = name.ljust(w + 1, b"\x00")
                o += w + 1
            e = uleb(off[kids[p][ch]])
            buf[o:o + len(e)] = e
            o += len(e)
    return bytes(buf)


def decode(buf, base=0, size=None):
    """严格按 dyld 规范解析，用于自检。"""
    if size is None:
        size = len(buf) - base
    out = []

    def walk(off, prefix, depth=0):
        if off >= size or depth > 400:
            return
        o = base + off
        ts, o = uread(buf, o)
        if ts:
            flags, o2 = uread(buf, o)
            addr = None
            if flags & 0x08:
                _ord, o2 = uread(buf, o2)
                n, o2 = uread(buf, o2)
                o2 += n
            else:
                addr, o2 = uread(buf, o2)
                if flags & 0x10:
                    _r, o2 = uread(buf, o2)
            # 严格：terminalData 恰好占 ts 字节
            if o2 != o + ts:
                raise ValueError(f"terminal 长度不符 @{off}: 读 {o2-o} 期望 {ts}")
            o = o2
            if addr is not None:
                out.append(dict(name=prefix, addr=addr, flags=flags))
        cnt = buf[o]
        o += 1
        nxt = []
        for _ in range(cnt):
            if ts == 0:
                e = buf.index(b"\x00", o)
                edge = buf[o:e].decode("utf-8", "replace")
                o = e + 1
            else:
                edge = buf[o:o + ts + 1].rstrip(b"\x00").decode("utf-8", "replace")
                o += ts + 1
            coff, o = uread(buf, o)
            if coff == 0:
                raise ValueError(f"child offset == 0 @{prefix+edge}")
            if coff >= size:
                raise ValueError(f"child offset {coff} 越界 @{prefix+edge}")
            nxt.append((edge, coff))
        for edge, coff in nxt:
            walk(coff, prefix + edge, depth + 1)

    walk(0, "", 0)
    return out
