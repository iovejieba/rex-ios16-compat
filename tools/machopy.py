#!/usr/bin/env python3
"""Minimal Mach-O parser: load commands, min OS, linked dylibs, exports/imports, slices."""
import struct, sys, os
import sys

# 确保在 Windows GBK 控制台下不因中文输出崩溃
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

LC = {
    0x19: "SEGMENT_64", 0x1: "SEGMENT", 0x2: "SYMTAB", 0xb: "DYSYMTAB", 0xc: "LOAD_DYLIB",
    0xd: "ID_DYLIB", 0xe: "LOAD_DYLINKER", 0x1b: "UUID", 0x32: "BUILD_VERSION",
    0x24: "VERSION_MIN_MACOSX", 0x25: "VERSION_MIN_IPHONEOS", 0x2f: "VERSION_MIN_TVOS",
    0x80000022: "DYLD_CHAINED_FIXUPS", 0x80000033: "DYLD_EXPORTS_TRIE",
    0x2a: "SOURCE_VERSION", 0x1c: "CODE_SIGNATURE", 0x1d: "SEGMENT_SPLIT_INFO",
    0x21: "ENCRYPTION_INFO", 0x2c: "ENCRYPTION_INFO_64", 0x26: "FUNCTION_STARTS",
    0x29: "DATA_IN_CODE", 0x1e: "LAZY_LOAD_DYLIB", 0x1f: "LOAD_WEAK_DYLIB",
    0x18: "LOAD_WEAK_DYLIB_",0x80000023: "LOAD_DYLIB",
    0x28: "MAIN", 0x2: "SYMTAB_", 0x80000028: "MAIN_",
    0x80000034: "CHAINED_FIXUPS", 0x80000033: "EXPORTS_TRIE",
    0x22: "DYLIB_CODE_SIGN_DRS", 0x2b: "LINKER_OPTION", 0x2d: "LINKER_OPTION_",
    0x2e: "NOTE", 0x8000001c: "RPATH", 0x8000001f: "REEXPORT_DYLIB",
    0x27: "BUILD_VERSION_", 0x80000031: "DYLD_INFO_ONLY", 0x80000035: "DYLD_INFO_",
    0x80000000 + 0x15: "SUB_FRAMEWORK", 0x80000000 + 0x16: "SUB_UMBRELLA",
    0x80000000+0x17: "SUB_CLIENT", 0x80000000+0x18: "SUB_LIBRARY",
}
MH_MAGIC = 0xfeedface
MH_MAGIC_64 = 0xfeedfacf
FAT_MAGIC = 0xcafebabe
FAT_MAGIC_64 = 0xcafebabf
MH_DYLIB = 0x6
MH_EXECUTE = 0x2
MH_BUNDLE = 0x8
MH_DYLINKER = 0x7
MH_OBJECT = 0x1
MHDSYM = 0xa

PLATFORMS = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS", 6: "macCatalyst",
             7: "iOSSimulator", 8: "tvOSSimulator", 9: "watchOSSimulator", 10: "DriverKit",
             11: "visionOS", 12: "visionOSSimulator"}


def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def u64i(b, o): return struct.unpack_from("<Q", b, o)[0]


def parse(b, base=0):
    magic = u32(b, 0)
    if magic not in (MH_MAGIC, MH_MAGIC_64):
        return None
    is64 = magic == MH_MAGIC_64
    cputype, cpusub, ftype, ncmds, sizeofcmds, flags = struct.unpack_from("<iiIIII", b, 4)
    hdr = 32 if is64 else 28
    info = dict(filetype=ftype, cputype=cputype, cpusub=cpusub, flags=flags,
                ncmds=ncmds, is64=is64, base=base, dylibs=[], installed_name=None,
                minos=None, sdk=None, platform=None, uuid=None, segments=[],
                version=None, rpaths=[], source_version=None, build_tool=None,
                entryoff=None, chained=None, exports_trie=None, symtab=None)
    off = hdr
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", b, off)
        body = b[off:off + cmdsize]
        if cmd == 0x32:  # BUILD_VERSION
            platform, minos, sdk, ntools = struct.unpack_from("<IIII", body, 8)
            info["platform"] = PLATFORMS.get(platform, platform)
            info["minos"] = f"{minos>>16}.{(minos>>8)&0xff}.{minos&0xff}"
            info["sdk"] = f"{sdk>>16}.{(sdk>>8)&0xff}.{sdk&0xff}"
            t = 16
            tools = []
            for _i in range(ntools):
                tc, tv = struct.unpack_from("<II", body, t)
                tools.append((tc, f"{tv>>16}.{(tv>>8)&0xff}.{tv&0xff}"))
                t += 8
            info["build_tool"] = tools
        elif cmd in (0x25, 0x24, 0x2f):  # VERSION_MIN_*
            v, s = struct.unpack_from("<II", body, 8)
            info["minos"] = f"{v>>16}.{(v>>8)&0xff}.{v&0xff}"
            info["sdk"] = f"{s>>16}.{(s>>8)&0xff}.{s&0xff}"
        elif cmd == 0x2a:  # SOURCE_VERSION
            v = u64i(body, 8)
            info["source_version"] = f"{v>>40}.{(v>>30)&0x3ff}.{(v>>20)&0x3ff}.{(v>>10)&0x3ff}.{v&0x3ff}"
        elif cmd in (0xc, 0xd, 0x1e, 0x1f, 0x8000001f):  # dylib cmds
            nameoff = u32(body, 8)
            nm = body[nameoff:body.index(b"\x00", nameoff)].decode("utf-8", "replace")
            cur, comp, ts = struct.unpack_from("<III", body, 12)
            kind = {0xc: "load", 0xd: "id", 0x1e: "lazy", 0x1f: "weak", 0x8000001f: "reexport"}[cmd]
            cur_s = f"{cur>>16}.{(cur>>8)&0xff}.{cur&0xff}"
            if kind == "id":
                info["installed_name"] = nm
                info["version"] = cur_s
            else:
                info["dylibs"].append((kind, nm, cur_s))
        elif cmd == 0x19:  # SEGMENT_64
            segname = body[8:24].rstrip(b"\x00").decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", body, 24)
            maxprot, initprot, nsects, seflags = struct.unpack_from("<iiII", body, 56)
            sects = []
            so = 72
            for _i in range(nsects):
                sn = body[so:so + 16].rstrip(b"\x00").decode()
                sgn = body[so + 16:so + 32].rstrip(b"\x00").decode()
                addr, size, offset, align, reloff, nreloc, sflags = struct.unpack_from("<QQIIIII", body, so + 32)
                sects.append(dict(name=sn, seg=sgn, addr=addr, size=size, offset=offset,
                                  align=align, flags=sflags, reloff=reloff, nreloc=nreloc))
                so += 80
            info["segments"].append(dict(name=segname, vmaddr=vmaddr, vmsize=vmsize,
                                         fileoff=fileoff, filesize=filesize, prot=initprot, sects=sects))
        elif cmd == 0x1b:
            info["uuid"] = "".join(f"{body[i+8]:02X}" for i in range(0, 16)).replace(
                "FFFFFFFF", "")
            u = body[8:24]
            h = u.hex().upper()
            info["uuid"] = f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"
        elif cmd == 0x80000034:
            info["chained"] = struct.unpack_from("<II", body, 8)
        elif cmd == 0x80000033:
            info["exports_trie"] = struct.unpack_from("<II", body, 8)
        elif cmd == 0x2:
            info["symtab"] = struct.unpack_from("<IIII", body, 8)
        elif cmd == 0x8000001c:
            no = u32(body, 8)
            info["rpaths"].append(body[no:body.index(b"\x00", no)].decode("utf-8", "replace"))
        elif cmd == 0x80000028:
            info["entryoff"] = u64i(body, 8)
        off += cmdsize
    return info


def fat_slices(b):
    magic = struct.unpack_from(">I", b, 0)[0]
    if magic not in (FAT_MAGIC, FAT_MAGIC_64):
        return None
    n = struct.unpack_from(">I", b, 4)[0]
    out = []
    sz = 32 if magic == FAT_MAGIC_64 else 20
    for i in range(n):
        o = 8 + i * sz
        if magic == FAT_MAGIC_64:
            cputype, cpusub, off_, size, align = struct.unpack_from(">iiQQI", b, o)
        else:
            cputype, cpusub, off_, size, align = struct.unpack_from(">iiIII", b, o)
        out.append(dict(cputype=cputype, cpusub=cpusub, off=off_, size=size, align=align))
    return out


def describe(path):
    b = open(path, "rb").read()
    print("=" * 80)
    print(path, f"({len(b):,} bytes)")
    sl = fat_slices(b)
    if sl:
        print(f"FAT: {len(sl)} slices")
        for s in sl:
            nm = {0x0100000c: "arm64", 0x0200000c: "arm64_32", 7: "i386", 0x01000007: "x86_64",
                  12: "arm", 0x01000000+0: "?"}.get(s["cputype"], hex(s["cputype"]))
            sub = parse(b[s["off"]:s["off"] + s["size"]], s["off"])
            print(f"  - {nm} off={s['off']:#x} size={s['size']:,} type={sub['filetype']} "
                  f"minos={sub.get('minos')} sdk={sub.get('sdk')} plat={sub.get('platform')} "
                  f"name={sub.get('installed_name')} ver={sub.get('version')}")
    else:
        i = parse(b)
        if not i:
            print("not mach-o")
            return
        print(f"type={i['filetype']} cputype={hex(i['cputype'])} minos={i.get('minos')} sdk={i.get('sdk')}")
        print(f"platform={i.get('platform')} uuid={i.get('uuid')}")
        print(f"name={i.get('installed_name')} ver={i.get('version')}")
        print(f"build_tool={i.get('build_tool')} source_version={i.get('source_version')}")
        print(f"rpaths={i.get('rpaths')}")
        print(f"chained={i.get('chained')} exports_trie={i.get('exports_trie')} symtab={i.get('symtab')}")
        print("segments:")
        for s in i["segments"]:
            print(f"  {s['name']:<12} vm={s['vmaddr']:#x} size={s['vmsize']:#x} prot={s['prot']}")
        print("dylibs:")
        for k, n, v in i["dylibs"]:
            print(f"  [{k}] {n} {v}")


if __name__ == "__main__":
    for p in sys.argv[1:]:
        describe(p)
