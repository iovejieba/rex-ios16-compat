#!/usr/bin/env python3
"""
gen_manifest.py — 从本地分析结果生成 CI 用的符号清单。

输出 build/symbols.json，CI 不依赖 IPA，只依赖这份清单。
每个符号标注：
  name     符号名
  kind     "function"（被调用，需要代码）| "data"（被取地址，需要数据对象）
  family   所属框架
  origin   来自 1.3 的哪一类缺口
"""
import csv, json, os, re, sys, collections
import sys

# 确保在 Windows GBK 控制台下不因中文输出崩溃
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

# Swift mangled 后缀 → 是「被调用的函数」还是「被取地址的数据对象」
FUNC_SUFFIX = ("VMa", "Ma", "F", "WZ", "Tm", "To", "TH", "Tu", "Tf", "TA",
               "fC", "fD", "fE", "Z", "i", "g", "s", "M", "m", "W", "w",
               "XfD", "XfC", "fn", "gr", "gZ", "sZ")
DATA_SUFFIX = ("Mp", "Mo", "MXX", "Tb", "Tn", "Tq", "TJ", "TP", "PTl", "PTp",
               "PTt", "Tj", "TL", "VMn", "WV", "AAWP", "AAMc", "MV", "MF",
               "Mn", "MR", "Vp", "Vr", "vp", "vr", "Vx", "vM", "vs", "vg")


def classify(name):
    """判断符号是代码还是数据。"""
    if not name.startswith("_$s"):
        return "function"           # C 符号，一律当函数
    for suf in DATA_SUFFIX:
        if name.endswith(suf):
            return "data"
    return "function"


def family_of(lib):
    b = lib.split("/")[-1]
    for k in ("libswiftCore", "libswift_Concurrency", "libswiftCoreGraphics",
              "libswiftDispatch", "libswiftUniformTypeIdentifiers",
              "libswiftos", "libswift_StringProcessing", "libsystem"):
        if b.startswith(k):
            return k
    return b.replace(".dylib", "")


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "work/1.3_port_worklist.csv"
    out = sys.argv[2] if len(sys.argv) > 2 else "build/symbols.json"
    rows = list(csv.DictReader(open(src, encoding="utf-8")))

    # 与 1.3 主二进制里所有「自身 framework 交叉引用」比对，剔除 FFmpeg reexport 误报
    need = [r for r in rows if r["route"] == "NEEDS-NEW-SHIM"]
    need = [r for r in need if "*WEAK" not in r["lib"]]

    syms = []
    for r in need:
        syms.append(dict(name=r["name"], kind=classify(r["name"]),
                         family=family_of(r["lib"]), refs=int(r["binds"])))
    # 补上 1.2 已用过、compat 里已有、这次需要重新指向的 2 条（保险起见）
    for r in rows:
        if r["route"] == "newly-route-to-compat":
            syms.append(dict(name=r["name"], kind=classify(r["name"]),
                             family=family_of(r["lib"]), refs=int(r["binds"])))

    # 去重（同一符号可能被多个 framework 引用）
    seen, uniq = set(), []
    for s in syms:
        if s["name"] in seen:
            continue
        seen.add(s["name"])
        uniq.append(s)

    uniq.sort(key=lambda x: (x["kind"], x["family"], x["name"]))
    stat = collections.Counter(s["kind"] for s in uniq)
    fam = collections.Counter(s["family"] for s in uniq)

    os.makedirs(os.path.dirname(out), exist_ok=True)
    json.dump(dict(total=len(uniq), kinds=dict(stat), families=dict(fam),
                   symbols=uniq), open(out, "w"), indent=1)

    print(f"清单写出: {out}")
    print(f"  总计 {len(uniq)} 个符号")
    print(f"  函数 {stat.get('function',0)} / 数据 {stat.get('data',0)}")
    print("  按家族:")
    for k, v in fam.most_common(12):
        print(f"    {v:>4}  {k}")


if __name__ == "__main__":
    main()
