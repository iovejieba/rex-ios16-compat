#!/usr/bin/env python3
"""
patch_pro.py — 给 Rex 1.2 打 pro 激活补丁。

判定链（已逆向确认）：
  RexLicenseEntitlement.swift:383
    v7 = sub_10042492C()          <- 唯一授权判定函数
    if ((v7 & 1) == 0) ...        <- 结果当布尔用

sub_10042492C 末尾：
    0x100426290  ORR  W24, W0, W24     <- 累积授权状态位
    0x1004262E4  AND  W0, W24, #1      <- 最终返回值
    0x100426304  RET

补丁：
    0x100426290 -> MOV W24, #1   (0x52800038)
    0x1004262E4 -> MOV W0,  #1   (0x52800020)

两处都改，双保险：即使中间有分支覆盖 W24，最终返回也是 1。

用法：
    python patch_pro.py --ipa Rex_1.2.ipa --out Rex_1.2_pro.ipa
    python patch_pro.py --ipa ... --out ... --dry-run
"""
import sys
import os
import struct
import zipfile
import shutil
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

PATCHES = [
    # ── 播放层：RexPlaybackPaidPolicy 判定 ────────────────────────────
    # sub_10042492C 末尾，返回值直接当「是否可播」用
    (0x100426290, 0x2A180018, 0x52800038, "playback: ORR W24,W0,W24 -> MOV W24,#1"),
    (0x1004262E4, 0x12000300, 0x52800020, "playback: AND W0,W24,#1  -> MOV W0,#1 "),

    # ── UI 层：授权判定函数（sub_1008C91C0） ──────────────────────────
    # 这是 entitlement 有效性判定，返回 (W0=有效, W1=剩余秒数, W2):
    #
    #   0x1008C9300  CMP  W20, #1
    #   0x1008C9304  B.EQ fail              status==1 -> 失败
    #   0x1008C9308  MOV  X8, #0x7FF0...
    #   0x1008C930C  BICS XZR, X8, X19      NaN 检查
    #   0x1008C9310  B.EQ fail
    #   0x1008C9314  FMOV D0, X19
    #   0x1008C9318  SCVTF D1, X21
    #   0x1008C931C  FCMP D0, D1            D0=到期, D1=当前
    #   0x1008C9320  B.PL fail              ← 已过期就跳失败
    #   0x1008C9324  MOV  W2, #0
    #   0x1008C9328  FSUB D0, D1, D0        剩余时间
    #   0x1008C9330  MOV  W0, #1            有效
    #   0x1008C9338  fail: MOV W0,#0
    #
    # 把 B.PL 改成 NOP：不跳则该落进成功路径，
    # 且 FSUB 算出真实剩余时间，UI 不会拿到垃圾值。
    # 上一版跳过整个函数导致 entitlement 缓存未填充 → 闪退，这次规避。
    (0x1008C9320, 0x540000C5, 0xD503201F, "ui:       B.PL expired -> NOP (force valid)"),
]

MH_MAGIC_64 = 0xFEEDFACF


def parse_sections(b):
    """返回 [(seg, sect, addr, size, offset)]"""
    if struct.unpack_from("<I", b, 0)[0] != MH_MAGIC_64:
        return None
    ncmds = struct.unpack_from("<I", b, 16)[0]
    off = 32
    out = []
    for _ in range(ncmds):
        cmd, cs = struct.unpack_from("<II", b, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = b[off + 8:off + 24].rstrip(b"\x00").decode()
            nsects = struct.unpack_from("<I", b, off + 64)[0]
            so = off + 72
            for _s in range(nsects):
                sn = b[so:so + 16].rstrip(b"\x00").decode()
                sg = b[so + 16:so + 32].rstrip(b"\x00").decode()
                addr, size, offset = struct.unpack_from("<QQI", b, so + 32)
                out.append((sg, sn, addr, size, offset))
                so += 80
        off += cs
    return out


def va2off(sects, va):
    for sg, sn, addr, size, offset in sects:
        if addr <= va < addr + size:
            return offset + (va - addr), f"{sg},{sn}"
    return None, None


def patch_binary(b, dry=False):
    sects = parse_sections(b)
    if sects is None:
        raise SystemExit("不是 arm64 Mach-O")

    results = []
    for va, old, new, desc in PATCHES:
        fo, sec = va2off(sects, va)
        if fo is None:
            results.append((va, desc, "找不到地址", False))
            continue
        if fo + 4 > len(b):
            results.append((va, desc, "越界", False))
            continue
        cur = struct.unpack_from("<I", b, fo)[0]
        if cur != old:
            results.append((va, desc,
                            f"原指令不匹配 (期望 {old:#010x}, 实际 {cur:#010x})", False))
            continue
        if not dry:
            struct.pack_into("<I", b, fo, new)
        results.append((va, desc, f"@{fo:#x} {sec}", True))
    return results


def verify_patched(b):
    """重读确认补丁生效"""
    sects = parse_sections(b)
    ok = True
    for va, old, new, desc in PATCHES:
        fo, _ = va2off(sects, va)
        cur = struct.unpack_from("<I", b, fo)[0] if fo is not None else None
        good = (cur == new)
        print(f"   {va:#x}  期望 {new:#010x}  实际 {cur:#010x}  {'OK' if good else 'FAIL'}")
        ok = ok and good
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ipa", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--tmp", default=None)
    a = ap.parse_args()

    tmp = a.tmp or (os.path.dirname(a.out) or ".") + "/_pro_tmp"
    if os.path.exists(tmp):
        shutil.rmtree(tmp)

    print("解包 ...")
    with zipfile.ZipFile(a.ipa) as z:
        z.extractall(tmp)

    app = None
    for dp, dirs, _ in os.walk(os.path.join(tmp, "Payload")):
        for d in dirs:
            if d.endswith(".app"):
                app = os.path.join(dp, d)
                break
        if app:
            break
    if not app:
        raise SystemExit("找不到 .app")

    exe = os.path.join(app, "Rex")
    with open(exe, "rb") as f:
        data = bytearray(f.read())
    print(f"主二进制 {len(data):,} 字节")

    print("\n打补丁:")
    res = patch_binary(data, dry=a.dry_run)
    allok = True
    for va, desc, extra, ok in res:
        print(f"   {'OK  ' if ok else 'FAIL'} {va:#010x}  {desc:<40} {extra}")
        allok = allok and ok

    if not allok:
        if not a.dry_run:
            shutil.rmtree(tmp, ignore_errors=True)
        raise SystemExit("补丁未全部应用，中止")

    if a.dry_run:
        print("\n(dry-run，未写盘)")
        shutil.rmtree(tmp, ignore_errors=True)
        return

    with open(exe, "wb") as f:
        f.write(data)

    print("\n校验包内文件:")
    with open(exe, "rb") as f:
        verify_patched(bytearray(f.read()))

    print("\n重新打包 ...")
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with zipfile.ZipFile(a.out, "w", zipfile.ZIP_DEFLATED) as z:
        for dp, _, fs in os.walk(tmp):
            for fn in fs:
                full = os.path.join(dp, fn)
                z.write(full, os.path.relpath(full, tmp))
    shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n完成: {a.out}  ({os.path.getsize(a.out):,} 字节)")


if __name__ == "__main__":
    main()
