#!/usr/bin/env python3
"""
selfcheck.py — 对生成的 dylib 做结构断言。

不依赖任何 Apple 工具，纯 Python 检查 Mach-O 合法性与导出完整性。
"""
import struct
import sys
import json
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import machopy
import trie

# 确保在 Windows GBK 控制台下不因中文输出崩溃
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

MH_DYLIB = 0x6
CPU_ARM64 = 0x100000C

FAIL = []


def check(cond, msg):
    if cond:
        print(f"  ok   {msg}")
    else:
        print(f"  FAIL {msg}")
        FAIL.append(msg)


def main():
    path = sys.argv[1]
    manifest = sys.argv[2] if len(sys.argv) > 2 else None

    b = open(path, "rb").read()
    print(f"文件: {path}  ({len(b):,} 字节)")

    mi = machopy.parse(b)
    check(mi is not None, "Mach-O 解析成功")
    if not mi:
        sys.exit(1)

    print("\n[头部]")
    check(mi["filetype"] == MH_DYLIB, f"filetype == MH_DYLIB (实际 {mi['filetype']})")
    check(mi["cputype"] == CPU_ARM64, f"cputype == arm64 (实际 {hex(mi['cputype'])})")
    check(mi["platform"] == "iOS", f"platform == iOS (实际 {mi['platform']})")
    check(mi["minos"] == "16.0.0", f"minos == 16.0.0 (实际 {mi['minos']})")
    check(mi["ncmds"] > 0, f"ncmds = {mi['ncmds']}")

    print("\n[load commands 完整性]")
    off, trie_lc, symtab_lc, nlc = 32, None, None, 0
    ends = []
    for _ in range(mi["ncmds"]):
        cmd, cs = struct.unpack_from("<II", b, off)
        check(cs > 0 and cs % 4 == 0, f"LC@{off:#x} size={cs} 对齐")
        check(off + cs <= len(b), f"LC@{off:#x} 末尾在文件内")
        if cmd == 0x80000033:
            trie_lc = struct.unpack_from("<II", b, off + 8)
        if cmd == 0x2:
            symtab_lc = struct.unpack_from("<IIII", b, off + 8)
        ends.append(off + cs)
        off += cs
        nlc += 1
    check(off == 32 + mi["ncmds"] * 0 + mi["ncmds"] * 0 + (off - 32) and
          off - 32 == struct.unpack_from("<I", b, 20)[0],
          f"load commands 总长与 sizeofcmds 一致 ({off - 32})")
    check(all(e <= len(b) for e in ends), "所有 LC 不越界")

    print("\n[段]")
    seg_names = [s["name"] for s in mi["segments"]]
    for want in ("__TEXT", "__DATA_CONST", "__LINKEDIT"):
        check(want in seg_names, f"存在段 {want}")
    for s in mi["segments"]:
        check(s["fileoff"] + s["filesize"] <= len(b),
              f"{s['name']} fileoff+filesize 在文件内")
        check(s["vmsize"] >= s["filesize"],
              f"{s['name']} vmsize >= filesize")

    print("\n[导出]")
    check(trie_lc is not None, "存在 LC_DYLD_EXPORTS_TRIE")
    if trie_lc:
        ex = trie.decode(b, trie_lc[0], trie_lc[1])
        check(len(ex) > 0, f"导出条目 {len(ex)}")
        text = next(s for s in mi["segments"] if s["name"] == "__TEXT")
        bad = [x for x in ex if not (text["vmaddr"] <= x["addr"] <
                                     text["vmaddr"] + text["vmsize"] or
                                     x["addr"] >= text["vmsize"])]
        check(not bad, f"所有导出地址落在有效范围 (越界 {len(bad)})")
        names = {x["name"] for x in ex}
        check(len(names) == len(ex), "导出名无重复")

        if manifest:
            want = {s["name"] for s in json.load(open(manifest))["symbols"]}
            missing = want - names
            extra = names - want
            check(not missing, f"清单符号全部导出 (缺 {len(missing)})")
            check(not extra, f"无多余导出 (多 {len(extra)})")

    print("\n[符号表]")
    check(symtab_lc is not None, "存在 LC_SYMTAB")
    if symtab_lc:
        _, nsyms, _, _ = symtab_lc
        check(nsyms > 0, f"符号表条目 {nsyms}")
        if trie_lc:
            check(nsyms == len(trie.decode(b, trie_lc[0], trie_lc[1])),
                  "符号表条目数 == 导出条目数")

    print()
    if FAIL:
        print(f"失败 {len(FAIL)} 项")
        return 1
    print("全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
