#!/usr/bin/env python3
"""
gen_asm.py — 把符号清单转成 arm64 汇编，供 clang 交叉编译。

这是「对照路径」：用于在 CI 里用真实工具链（clang + ld64.lld）验证
纯 Python 生成器的输出是否正确。桩函数不引用任何外部符号，
因此 -undefined dynamic_lookup 即可链接，不需要 iOS SDK。

用法:
  python gen_asm.py --symbols data/symbols.json --out build/gen.s
"""
import json
import argparse
import os
import sys

# 确保在 Windows GBK 控制台下不因中文输出崩溃
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass


HEADER = """\
    .text
    .p2align 4
"""

# 桩函数：返回 0
STUB_FUNC = """\
    .p2align 4
    .globl  {sym}
{sep}
{sym}:
    mov     x0, #0
    ret
"""

# metadata accessor：返回描述符地址
ACCESSOR = """\
    .p2align 4
    .globl  {sym}
{sep}
{sym}:
    adrp    x0, {desc}@PAGE
    add     x0, x0, {desc}@PAGEOFF
    ret
"""

DATA_DEF = """\
    .p2align 3
    .globl  {sym}
    .no_dead_strip {sym}
{sep}
{sym}:
    .space  {size}
"""


def force_data(sym):
    """_OBJC_CLASS_$_ / _OBJC_METACLASS_$_ 必须当数据对象导出。

    它们是指向 class 结构的指针槽，生成成函数（mov/ret）会让链接器
    把它当 ObjC 元数据丢掉，导致 iOS16 上 Symbol not found。
    """
    return sym.startswith(("_OBJC_CLASS_$_", "_OBJC_METACLASS_$_"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--symbols", default="data/symbols.json")
    ap.add_argument("--out", default="build/gen.s")
    a = ap.parse_args()

    doc = json.load(open(a.symbols))
    syms = doc["symbols"]
    names = {s["name"] for s in syms}

    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    out = []
    out.append(HEADER)
    out.append("// ── 代码：桩函数与 metadata accessor ──\n")

    for s in syms:
        n = s["name"]
        if s["kind"] != "function":
            continue
        if force_data(n):
            continue                      # 归到下面的数据段
        if n.endswith("VMa"):
            desc = n[:-1] + "n"
            if desc in names:
                out.append(ACCESSOR.format(sym=n, sep="", desc=desc))
            else:
                out.append(STUB_FUNC.format(sym=n, sep=""))
        else:
            out.append(STUB_FUNC.format(sym=n, sep=""))

    out.append("\n// ── 数据：元数据占位 / ObjC 类指针 ──\n")
    out.append("    .data\n")
    for s in syms:
        n = s["name"]
        if s["kind"] != "data" and not force_data(n):
            continue
        out.append(DATA_DEF.format(sym=n, sep="", size=16))

    with open(a.out, "w") as f:
        f.write("\n".join(out))

    nf = sum(1 for s in syms if s["kind"] == "function")
    nd = sum(1 for s in syms if s["kind"] == "data")
    print(f"写出 {a.out}")
    print(f"  函数 {nf}  数据 {nd}  合计 {len(syms)}")


if __name__ == "__main__":
    main()
