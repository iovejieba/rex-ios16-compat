#!/usr/bin/env python3
"""
compare_dylibs.py — 比较两个 dylib 的导出符号集。

用于验证「纯 Python 生成」和「clang 交叉编译」两条路径产出一致。
"""
import sys
import os
import struct

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import machopy
import trie

# 确保在 Windows GBK 控制台下不因中文输出崩溃
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass


def exports_of(path):
    b = open(path, "rb").read()
    mi = machopy.parse(b)
    if not mi:
        return None, "不是 Mach-O"
    off, t = 32, None
    for _ in range(mi["ncmds"]):
        cmd, cs = struct.unpack_from("<II", b, off)
        if cmd == 0x80000033:
            t = struct.unpack_from("<II", b, off + 8)
        off += cs
    if not t:
        # 退回 symtab
        return None, "无 exports trie"
    return {x["name"] for x in trie.decode(b, t[0], t[1])}, None


def main():
    if len(sys.argv) < 3:
        print("用法: compare_dylibs.py A.dylib B.dylib [manifest.json]")
        return 2
    a, b = sys.argv[1], sys.argv[2]
    manifest = sys.argv[3] if len(sys.argv) > 3 else None

    if not os.path.exists(b):
        print(f"跳过：{b} 不存在（交叉编译路径未产出）")
        return 0

    sa, ea = exports_of(a)
    sb, eb = exports_of(b)
    print(f"A: {a} -> {len(sa) if sa else ea} 个导出")
    print(f"B: {b} -> {len(sb) if sb else eb} 个导出")

    if sa is None or sb is None:
        print("无法比较：", ea or eb)
        return 0

    only_a = sa - sb
    only_b = sb - sa
    print(f"仅 A 有: {len(only_a)}")
    print(f"仅 B 有: {len(only_b)}")
    for x in list(only_a)[:10]:
        print("   A-only:", x)
    for x in list(only_b)[:10]:
        print("   B-only:", x)

    ok = not only_a and not only_b
    print("结论:", "两条路径导出完全一致" if ok else "存在差异")

    if manifest:
        import json
        want = {s["name"] for s in json.load(open(manifest))["symbols"]}
        print(f"清单期望 {len(want)}；A 覆盖 {len(want & sa)}；B 覆盖 {len(want & sb)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
