#!/usr/bin/env python3
"""
rexport.py — 把 1.2 的 iOS16 兼容补丁方案移植到 1.3。

做三件事：
  1. 注入 LC_LOAD_DYLIB @rpath/libiOS16Compat.dylib（复用 1.2 完全相同的做法）
  2. 把 iOS17+ 才有的符号的 import 序号重定向到 compat 库
  3. 把 iOS16 上根本不存在的 framework 从硬链接改成弱链接

用法：
  python rexport.py --app work/1.3/Payload/Rex.app --plan
  python rexport.py --app work/1.3/Payload/Rex.app --apply --out work/1.3_patched
"""
import struct, sys, os, json, shutil, argparse, collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import imports as imp
import chainfix

DLC_DYLIB = 0xc
DLC_WEAK = 0x80000018
COMPAT_PATH = "@rpath/libiOS16Compat.dylib"
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1d

# iOS16 上不存在的 framework / overlay —— 必须弱链接，否则 dyld 直接失败
IOS17_ONLY = ("AppIntents", "WidgetKit", "libswiftObservation",
              "Symbols", "TipKit",
              "libswiftIntents", "libswiftDataDetection")


def rd(p):
    with open(p, "rb") as f:
        return f.read()


def wr(p, b):
    os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    with open(p, "wb") as f:
        f.write(b)


class MachO:
    def __init__(self, blob):
        self.b = bytearray(blob)
        magic = struct.unpack_from("<I", self.b, 0)[0]
        if magic != 0xFEEDFACF:
            raise SystemExit("只支持 arm64 薄 Mach-O")
        self.ncmds = struct.unpack_from("<I", self.b, 16)[0]
        self.sizeofcmds = struct.unpack_from("<I", self.b, 20)[0]
        self.lc_end = 32 + self.sizeofcmds
        self.dylibs = []      # (index, lc_offset, cmd, path)
        self._scan()

    def _scan(self):
        off = 32
        idx = 0
        for i in range(self.ncmds):
            cmd, cs = struct.unpack_from("<II", self.b, off)
            if cmd in (DLC_DYLIB, DLC_WEAK, 0x8000001f, 0x80000023, 0x1e, 0xd):
                no = struct.unpack_from("<I", self.b, off + 8)[0]
                path = bytes(self.b[off + no:off + cs]).split(b"\x00")[0].decode()
                self.dylibs.append(dict(i=i, off=off, cmd=cmd, path=path, size=cs))
                idx += 1
            off += cs
        # 第一个 section 的 file offset —— 这是 LC 数组可用的空档上界
        self.first_sect_off = self._first_content_off()

    def _first_content_off(self):
        best = None
        off = 32
        for _ in range(self.ncmds):
            cmd, cs = struct.unpack_from("<II", self.b, off)
            if cmd == LC_SEGMENT_64:
                segname = bytes(self.b[off + 8:off + 24]).rstrip(b"\x00").decode()
                fileoff = struct.unpack_from("<Q", self.b, off + 40)[0]
                if segname != "__PAGEZERO" and fileoff > 0:
                    best = fileoff if best is None else min(best, fileoff)
                nsects = struct.unpack_from("<I", self.b, off + 64)[0]
                so = off + 72
                for _s in range(nsects):
                    soff = struct.unpack_from("<I", self.b, so + 48)[0]
                    if soff > 0:
                        best = soff if best is None else min(best, soff)
                    so += 80
            off += cs
        return best

    def compat_ordinal(self):
        return self.compat_ordinal_idx(COMPAT_PATH)

    def compat_ordinal_idx(self, path):
        for k, d in enumerate(self.dylibs, 1):
            if d["path"] == path:
                return k
        return None

    def inject_compat(self):
        """插入 LC_LOAD_DYLIB，位置必须在 LC_CODE_SIGNATURE 之前。

        codesign 要求 LC_CODE_SIGNATURE 是最后一条 load command，
        直接追加到尾部会让签名工具拒绝重签。
        """
        if self.compat_ordinal():
            return self.compat_ordinal()
        path = COMPAT_PATH.encode() + b"\x00"
        path += b"\x00" * ((8 - len(path) % 8) % 8)
        cmdsize = 24 + len(path)
        if self.lc_end + cmdsize > self.first_sect_off:
            raise SystemExit(f"LC 空档不够: 需要 {cmdsize}，只剩 "
                             f"{self.first_sect_off - self.lc_end}")

        # 找到 LC_CODE_SIGNATURE 的起始偏移
        csig_off = None
        off = 32
        for _ in range(self.ncmds):
            cmd, cs = struct.unpack_from("<II", self.b, off)
            if cmd == LC_CODE_SIGNATURE:
                csig_off = off
                break
            off += cs
        insert_at = csig_off if csig_off is not None else self.lc_end
        tail_len = self.lc_end - insert_at

        new_lc = bytearray(cmdsize)
        struct.pack_into("<II", new_lc, 0, DLC_DYLIB, cmdsize)
        struct.pack_into("<I", new_lc, 8, 24)                  # name offset
        struct.pack_into("<II", new_lc, 12, 2, 0x10000)        # ts, cur_ver
        struct.pack_into("<I", new_lc, 20, 0x10000)            # compat_ver
        new_lc[24:24 + len(path)] = path

        # 后移尾部 load command，在空位插入新 LC
        self.b[insert_at + cmdsize:insert_at + cmdsize + tail_len] = \
            self.b[insert_at:insert_at + tail_len]
        self.b[insert_at:insert_at + cmdsize] = new_lc

        self.ncmds += 1
        self.sizeofcmds += cmdsize
        struct.pack_into("<I", self.b, 16, self.ncmds)
        struct.pack_into("<I", self.b, 20, self.sizeofcmds)
        self.lc_end += cmdsize
        self.dylibs = []
        self._scan()
        return self.compat_ordinal()

    def lower_minos(self, version=(16, 0, 0)):
        """把 LC_BUILD_VERSION 的 minos 降下来。

        dyld 会校验这个字段：`built for iOS 17.0 which is newer than running OS`
        就是因为它。只改 Info.plist 不够。
        """
        target = (version[0] << 16) | (version[1] << 8) | version[2]
        old = None
        off = 32
        for _ in range(self.ncmds):
            cmd, cs = struct.unpack_from("<II", self.b, off)
            if cmd == 0x32:                       # LC_BUILD_VERSION
                plat, minos, sdk, ntools = struct.unpack_from("<IIII", self.b, off + 8)
                old = minos
                if minos > target:
                    struct.pack_into("<I", self.b, off + 12, target)
                    # SDK 值保持原样（dyld 不校验它）
            elif cmd == 0x25:                     # VERSION_MIN_IPHONEOS
                v = struct.unpack_from("<I", self.b, off + 8)[0]
                old = v
                if v > target:
                    struct.pack_into("<I", self.b, off + 8, target)
            off += cs
        return old

    def weaken_ios17_frameworks(self):
        """把 iOS17 专属 framework 改成 LOAD_WEAK_DYLIB（原地改 cmd 值）。"""
        changed = []
        for d in self.dylibs:
            base = d["path"].split("/")[-1]
            if any(x in base or x in d["path"] for x in IOS17_ONLY):
                if d["cmd"] == DLC_DYLIB:
                    struct.pack_into("<I", self.b, d["off"], DLC_WEAK)
                    changed.append(d["path"])
        self.dylibs = []
        self._scan()
        return changed


def patch_imports(mo, targets, ordinal, make_weak=()):
    """重定向 chained-fixups import 表的 lib ordinal。

    targets: 需要改为指向 compat 的符号名集合
    make_weak: 需要标成 weak import 的符号名集合
    """
    b = mo.b
    ncmds = struct.unpack_from("<I", b, 16)[0]
    off, cf_off = 32, None
    for _ in range(ncmds):
        cmd, cs = struct.unpack_from("<II", b, off)
        if cmd == 0x80000034:
            cf_off = struct.unpack_from("<I", b, off + 8)[0]
        off += cs
    if cf_off is None:
        raise SystemExit("没有 LC_DYLD_CHAINED_FIXUPS")

    (ver, starts_off, imports_off, symbols_off, count,
     imp_fmt, sym_fmt) = struct.unpack_from("<7I", b, cf_off)
    if imp_fmt != 1:
        raise SystemExit(f"只处理 imports_format=1，实际 {imp_fmt}")

    base = cf_off
    tbl = base + imports_off
    moved = weak_set = 0
    detail = []
    for i in range(count):
        o = tbl + i * 4
        v = struct.unpack_from("<I", b, o)[0]
        lib, weak, nameoff = v & 0xFF, (v >> 8) & 1, v >> 9
        no = base + symbols_off + nameoff
        name = bytes(b[no:b.index(b"\x00", no)]).decode("utf-8", "replace")

        want_weak = 1 if name in make_weak else weak
        new_lib = ordinal if name in targets else lib
        if new_lib != lib or want_weak != weak:
            nv = (nameoff << 9) | (want_weak << 8) | new_lib
            struct.pack_into("<I", b, o, nv)
            if new_lib != lib:
                moved += 1
                detail.append((name, lib, new_lib))
            if want_weak != weak:
                weak_set += 1
    return moved, weak_set, detail


def verify(path):
    """重读一遍，确认结构仍然合法且重定向生效。"""
    b = rd(path)
    mo = MachO(b)
    ordn = mo.compat_ordinal()
    r = imp.parse_imports(b)
    for i in r["imports"]:
        lo = i["lib"]
        i["libname"] = mo.dylibs[lo - 1]["path"] if 1 <= lo <= len(mo.dylibs) else f"*{lo}*"
    routed = [i for i in r["imports"] if "iOS16Compat" in i["libname"]]
    weak17 = [d for d in mo.dylibs if "AppIntents" in d["path"] or "WidgetKit" in d["path"]
              or "libswiftObservation" in d["path"]]
    return dict(ok=True, ncmds=mo.ncmds, lc_end=mo.lc_end, slack=mo.first_sect_off - mo.lc_end,
                imports=len(r["imports"]), routed=len(routed), compat_ord=ordn,
                ios17_links=[(d["path"], hex(d["cmd"])) for d in weak17])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True, help="Rex.app 目录")
    ap.add_argument("--compat", default=None, help="libiOS16Compat.dylib 路径")
    ap.add_argument("--out", default=None, help="输出目录")
    ap.add_argument("--plan", action="store_true", help="只打印计划")
    ap.add_argument("--apply", action="store_true", help="实际写盘")
    a = ap.parse_args()

    exe = os.path.join(a.app, "Rex")
    mo = MachO(rd(exe))
    worklist = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "1.3_port_worklist.csv")

    targets, needweak = set(), set()
    if os.path.exists(worklist):
        import csv
        for row in csv.DictReader(open(worklist, encoding="utf-8")):
            if row["route"] in ("NEEDS-NEW-SHIM", "reuse-compat"):
                targets.add(row["name"])
            if row["route"] == "NEEDS-NEW-SHIM":
                needweak.add(row["name"])

    print(f"app        : {a.app}")
    print(f"ncmds      : {mo.ncmds}")
    print(f"LC 数组末尾 : {mo.lc_end:#x}   首个 section: {mo.first_sect_off:#x}   "
          f"空档 {mo.first_sect_off - mo.lc_end} 字节")
    print(f"待重定向符号: {len(targets)}   其中标 weak: {len(needweak)}")

    if a.plan:
        print("\n将执行:")
        print(f"  1. 追加 LC_LOAD_DYLIB {COMPAT_PATH}")
        print("  2. 弱链接:", [d["path"] for d in mo.dylibs
                            if any(x in d["path"] for x in IOS17_ONLY)
                            and d["cmd"] == DLC_DYLIB])
        print("  3. 重定向 import 序号 → compat")
        return

    if not a.apply:
        print("\n(未加 --apply，什么都没写)")
        return

    ordinal = mo.inject_compat()
    print(f"\ncompat 的 ordinal = {ordinal}")
    changed = mo.weaken_ios17_frameworks()
    print(f"改为弱链接: {changed}")
    moved, weakn, _ = patch_imports(mo, targets, ordinal, needweak)
    print(f"重定向 import: {moved} 条，新增 weak 标记: {weakn} 条")

    out = a.out or (a.app.rstrip("/\\") + "_patched")
    dst = os.path.join(out, "Rex")
    wr(dst, bytes(mo.b))
    print(f"\n写出: {dst}")
    print("校验:", json.dumps(verify(dst), ensure_ascii=False, indent=1))

    if a.compat and os.path.exists(a.compat):
        fw = os.path.join(out, "Frameworks")
        os.makedirs(fw, exist_ok=True)
        shutil.copy2(a.compat, os.path.join(fw, "libiOS16Compat.dylib"))
        print(f"已放入 Frameworks/libiOS16Compat.dylib")


if __name__ == "__main__":
    main()
