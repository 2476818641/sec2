#!/usr/bin/env python3
"""
sig_audit.py —— agent 静态特征体检（不联网、不依赖杀软）

把"杀软会看什么"逐项量化打印，便于对比改动前后的差异：
  段（名称/数量/权限/熵）、导入表（DLL 与函数数）、时间戳、校验和、RICH header、
  资源（manifest/版本信息）、overlay、以及本应隐藏却出现在二进制里的家族字符串。

用法：
  python tools/sig_audit.py agent.x64.exe
  python tools/sig_audit.py agent.x64.exe --json out.json
"""
import argparse
import json
import math
import struct
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

SUSPICIOUS = [
    b"adaptix", b"Adaptix", b"ADAPTIX", b"beacon", b"Beacon",
    b"COMMAND_", b"hb_header", b"X-Session", b"api/v1", b"Mozilla/5.0",
    b"\\\\.\\pipe\\", b"msvcrt.dll", b"bcrypt", b"VirtualAlloc",
]


def entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    n = len(buf)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--json")
    args = ap.parse_args()

    d = open(args.path, "rb").read()
    if d[:2] != b"MZ":
        print("[-] 不是 PE")
        return 2
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    machine, nsec, tstamp, symptr, nsym, optsz, chars = struct.unpack_from("<HHIIIHH", d, pe + 4)
    opt = pe + 24
    magic = struct.unpack_from("<H", d, opt)[0]
    is64 = magic == 0x20B
    checksum = struct.unpack_from("<I", d, opt + 64)[0]
    size_of_headers = struct.unpack_from("<I", d, opt + 60)[0]
    image_base = struct.unpack_from("<Q", d, opt + 24)[0] if is64 else struct.unpack_from("<I", d, opt + 24)[0]
    nrva = struct.unpack_from("<I", d, (opt + 108) if is64 else (opt + 92))[0]
    dir_base = opt + (112 if is64 else 96)

    print(f"== {args.path} ({len(d)} 字节) ==")
    print(f"PE32+={is64} machine=0x{machine:04x} ImageBase=0x{image_base:x} sections={nsec}")
    print(f"TimeDateStamp=0x{tstamp:08x}  CheckSum=0x{checksum:08x}  HeaderSize=0x{size_of_headers:x}")

    # RICH
    rich_off = d.find(b"Rich", 0x40, pe)
    if rich_off != -1:
        key = struct.unpack_from("<I", d, rich_off + 4)[0]
        dans = d.find(b"DanS", 0x40, rich_off)
        print(f"RICH: 有 (Rich@0x{rich_off:x}, key=0x{key:08x}, DanS@{'0x%x' % dans if dans != -1 else '缺失'})")
    else:
        print("RICH: **无** ← MSVC 产物必有，缺失说明是 mingw/clang 直出")

    # sections
    sec_off = opt + optsz
    secs = []
    print("\n-- 段 --")
    for i in range(nsec):
        o = sec_off + i * 40
        name = d[o:o + 8].split(b"\0", 1)[0].decode(errors="replace")
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
        ch = struct.unpack_from("<I", d, o + 36)[0]
        flags = "".join([("R" if ch & 0x40000000 else "-"),
                         ("W" if ch & 0x80000000 else "-"),
                         ("X" if ch & 0x20000000 else "-")])
        ent = entropy(d[rawptr:rawptr + rawsize]) if rawsize else 0.0
        secs.append(dict(name=name, vsize=vsize, raw=rawsize, flags=flags, entropy=round(ent, 3)))
        print(f"  {name:8s} vsize=0x{vsize:<7x} raw=0x{rawsize:<7x} {flags} 熵={ent:.2f}")
    names = [s["name"] for s in secs]
    print(f"  段名: {names}")

    # dirs
    names_dir = ["export", "import", "resource", "exception", "security", "reloc",
                 "debug", "arch", "globalptr", "tls", "loadcfg", "bound", "iat", "delay", "clr"]
    print("\n-- 数据目录 --")
    dirs = {}
    for i in range(min(nrva, 15)):
        rva, sz = struct.unpack_from("<II", d, dir_base + i * 8)
        if rva or sz:
            dirs[names_dir[i]] = [rva, sz]
            print(f"  {names_dir[i]:9s} rva=0x{rva:x} size=0x{sz:x}")

    # imports
    print("\n-- 导入表 --")
    imports = {}
    if "import" in dirs:
        rva, _ = dirs["import"]
        off = None
        for s in secs:
            pass
        # RVA -> 文件偏移
        for i in range(nsec):
            o = sec_off + i * 40
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
            if va <= rva < va + max(vsize, rawsize):
                off = rawptr + (rva - va)
                break
        if off is not None:
            idx = 0
            while True:
                desc = d[off + idx * 20: off + idx * 20 + 20]
                if len(desc) < 20 or desc == b"\0" * 20:
                    break
                orig_thunk, tstamp_, fwd, name_rva, first_thunk = struct.unpack("<IIIII", desc)
                name_off = None
                for i in range(nsec):
                    o = sec_off + i * 40
                    vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
                    if va <= name_rva < va + max(vsize, rawsize):
                        name_off = rawptr + (name_rva - va)
                        break
                if name_off:
                    end = d.find(b"\0", name_off)
                    dllname = d[name_off:end].decode(errors="replace")
                    n_funcs = 0
                    t = first_thunk
                    if t:
                        toff = None
                        for i in range(nsec):
                            o = sec_off + i * 40
                            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
                            if va <= t < va + max(vsize, rawsize):
                                toff = rawptr + (t - va)
                                break
                        if toff:
                            while True:
                                v = struct.unpack_from("<Q" if is64 else "<I", d, toff + n_funcs * (8 if is64 else 4))[0]
                                if v == 0:
                                    break
                                n_funcs += 1
                    imports[dllname] = n_funcs
                    print(f"  {dllname:20s} {n_funcs} 个函数")
                idx += 1
    print(f"  合计 DLL={len(imports)}  函数={sum(imports.values())}")
    if set(imports) <= {"KERNEL32.dll", "msvcrt.dll"}:
        print("  [!] 只有 KERNEL32 + msvcrt：这是最显眼的家族特征之一（正常软件导入面更宽）")

    # 可执行/可写段
    bad = [s for s in secs if "W" in s["flags"] and "X" in s["flags"]]
    if bad:
        print(f"\n[!] 可写+可执行段: {[s['name'] for s in bad]}")

    # overlay
    last = size_of_headers
    for i in range(nsec):
        o = sec_off + i * 40
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
        last = max(last, rawptr + rawsize)
    overlay = len(d) - last
    print(f"\n-- overlay: {overlay} 字节 {'(无)' if overlay <= 0 else '← 有附加数据'}")

    # 家族字符串
    print("\n-- 家族/工具字符串 --")
    hits = []
    low = d
    for s in SUSPICIOUS:
        pos = low.find(s)
        if pos != -1:
            hits.append((s.decode(errors="replace"), pos))
    for s, pos in hits:
        print(f"  [!] {s!r} @0x{pos:x}")
    if not hits:
        print("  (未发现)")

    if args.json:
        json.dump(dict(file=args.path, size=len(d), sections=secs, imports=imports,
                       dirs=dirs, overlay=overlay, strings=hits, rich=rich_off != -1),
                  open(args.json, "w"), ensure_ascii=False, indent=2)
        print(f"\n[*] JSON -> {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
