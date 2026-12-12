#!/usr/bin/env python3
"""
pe_deps.py —— 检查 agent 的 DLL 依赖与最低系统版本（Win7 兼容性）

沙盒/靶机上常出现"依赖 DLL 缺失，无法分析"。真正的原因通常是：
  · PE 用了 **UCRT**（api-ms-win-crt-*.dll）—— Win10+ 才自带；
    Win7 需要装 KB2999226（Universal CRT 更新）才存在。
  · 或者导入了 Win8/10 才有的 API。

本脚本只读 PE，不执行，输出：
  1) 导入的 DLL 清单 + 分类（UCRT / 系统核心 / 其他）
  2) 每个 DLL 在 Win7 上是否原生存在
  3) 是否导入了 Win8+ 才有的函数
  4) 结论：能不能在 Win7 SP1 上起

用法：
  python tools/pe_deps.py agent.x64.exe
  python tools/pe_deps.py agent.x64.exe --json
"""
import argparse
import json
import struct
import sys

# Win7 SP1 原生就有的系统 DLL（小写）
WIN7_DLLS = {
    "kernel32.dll", "kernelbase.dll", "advapi32.dll", "user32.dll", "gdi32.dll",
    "shell32.dll", "shlwapi.dll", "ole32.dll", "oleaut32.dll", "ws2_32.dll",
    "mswsock.dll", "iphlpapi.dll", "ntdll.dll", "crypt32.dll", "bcrypt.dll",
    "wininet.dll", "winhttp.dll", "psapi.dll", "version.dll", "rpcrt4.dll",
    "secur32.dll", "dnsapi.dll", "userenv.dll", "mpr.dll", "netapi32.dll",
    "msvcrt.dll", "msimg32.dll", "comctl32.dll", "comdlg32.dll", "winmm.dll",
    "dbghelp.dll", "wtsapi32.dll", "imagehlp.dll", "setupapi.dll", "cabinet.dll",
    "msvcrt.dll", "ucrtbase.dll",  # ucrtbase 只要装了 KB2999226 就在；单独标注
}

# Win8 / Win10 才有的 API（导入到就说明最低系统高于 Win7）
WIN8_APIS = {
    "WaitOnAddress", "WakeByAddressSingle", "WakeByAddressAll",
    "GetSystemTimePreciseAsFileTime", "SetThreadDescription",
    "GetThreadDescription", "GetSystemCpuSetInformation",
    "VirtualAlloc2", "VirtualAlloc2FromApp", "MapViewOfFile3",
    "CreateFile2", "GetPackageFullName", "RoInitialize",
    "InitializeCriticalSectionEx", "CreateThreadpoolTimer2",
    "GetDpiForWindow", "SetProcessDpiAwarenessContext",
}


def u16(d, o):
    return struct.unpack_from("<H", d, o)[0]


def u32(d, o):
    return struct.unpack_from("<I", d, o)[0]


def parse_imports(data):
    """返回 [(dllname, [funcs])]；解析失败返回 None"""
    if data[:2] != b"MZ":
        return None
    pe = u32(data, 0x3C)
    if data[pe:pe + 4] != b"PE\0\0":
        return None
    nsec = u16(data, pe + 6)
    opt_size = u16(data, pe + 20)
    opt = pe + 24
    magic = u16(data, opt)
    is64 = magic == 0x20B
    if magic not in (0x20B, 0x10B):
        return None

    # 数据目录第 1 项 = Import Table
    dd = opt + (112 if is64 else 96)
    imp_rva = u32(data, dd + 8 * 1)
    imp_size = u32(data, dd + 8 * 1 + 4)
    if imp_rva == 0:
        return []

    # section 表
    secs = []
    so = opt + opt_size
    for i in range(nsec):
        o = so + i * 40
        vaddr = u32(data, o + 12)
        vsize = u32(data, o + 8)
        rawsz = u32(data, o + 16)
        rawptr = u32(data, o + 20)
        secs.append((vaddr, max(vsize, rawsz), rawptr, rawsz))

    def rva2off(rva):
        for vaddr, size, rawptr, rawsz in secs:
            if vaddr <= rva < vaddr + size:
                delta = rva - vaddr
                if delta < rawsz:
                    return rawptr + delta
                return None
        return None

    out = []
    o = rva2off(imp_rva)
    if o is None:
        return []
    while True:
        name_rva = u32(data, o + 12)
        thunk_rva = u32(data, o) or u32(data, o + 16)
        if name_rva == 0 and thunk_rva == 0:
            break
        no = rva2off(name_rva)
        if no is None:
            break
        end = data.find(b"\0", no)
        dll = data[no:end].decode("ascii", "replace")
        funcs = []
        to = rva2off(thunk_rva) if thunk_rva else None
        if to is not None:
            step = 8 if is64 else 4
            idx = 0
            while idx < 4096:
                val = struct.unpack_from("<Q" if is64 else "<I", data, to + idx * step)[0]
                if val == 0:
                    break
                if not (val >> (63 if is64 else 31)):
                    fo = rva2off((val & 0x7FFFFFFF) + 2)
                    if fo is not None:
                        fend = data.find(b"\0", fo)
                        funcs.append(data[fo:fend].decode("ascii", "replace"))
                idx += 1
        out.append((dll, funcs))
        o += 20
    return out


def pe_versions(data):
    """返回 (MinOS, Subsystem) 的 (major,minor)；不是 PE 返回 None"""
    if data[:2] != b"MZ":
        return None
    pe = u32(data, 0x3C)
    opt = pe + 24
    magic = u16(data, opt)
    if magic not in (0x20B, 0x10B):
        return None
    # OptionalHeader: MajorOSVersion@+40, MajorSubsystemVersion@+48
    os_v = (u16(data, opt + 40), u16(data, opt + 42))
    sub_v = (u16(data, opt + 48), u16(data, opt + 50))
    subsystem = u16(data, opt + 68)
    return os_v, sub_v, subsystem


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pe")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    data = open(a.pe, "rb").read()
    imps = parse_imports(data)
    if imps is None:
        print("[-] 不是有效 PE", file=sys.stderr)
        return 2

    ucrt, core, other, unknown = [], [], [], []
    win8_hits = []
    for dll, funcs in imps:
        low = dll.lower()
        if low.startswith("api-ms-win-crt-") or low == "ucrtbase.dll":
            ucrt.append((dll, funcs))
        elif low in WIN7_DLLS:
            core.append((dll, funcs))
        elif low.startswith("api-ms-win-"):
            other.append((dll, funcs))
        else:
            unknown.append((dll, funcs))
        for f in funcs:
            if f.split(".")[0] in WIN8_APIS:
                win8_hits.append((dll, f))

    if a.json:
        print(json.dumps({
            "file": a.pe,
            "dll_count": len(imps),
            "ucrt": [d for d, _ in ucrt],
            "core": [d for d, _ in core],
            "other": [d for d, _ in other],
            "unknown": [d for d, _ in unknown],
            "imports": [{"dll": d, "funcs": f} for d, f in imps],
            "win8_apis": [{"dll": d, "func": f} for d, f in win8_hits],
            "win7_ok": not ucrt and not win8_hits,
        }, ensure_ascii=False, indent=2))
        return 0

    print(f"[*] {a.pe}: {len(imps)} 个导入 DLL")
    print()
    print("  ── 系统核心（Win7 SP1 原生就有） ──")
    for dll, funcs in core:
        print(f"    {dll:36s} {len(funcs):3d} 个函数")
    if other:
        print("  ── 其他 api-ms-win-*（非 CRT） ──")
        for dll, funcs in other:
            print(f"    {dll:36s} {len(funcs):3d} 个函数")
    if unknown:
        print("  ── 非系统 DLL（运行时才可能加载） ──")
        for dll, funcs in unknown:
            print(f"    {dll:36s} {len(funcs):3d} 个函数")

    print()
    if ucrt:
        print("  ── UCRT（Win10+ 自带；Win7 需 KB2999226） ──")
        for dll, funcs in ucrt:
            print(f"    {dll:36s} {len(funcs):3d} 个函数")
    else:
        print("  [ OK ] 没有 UCRT 依赖（走的是 msvcrt，Win7 SP1 直接可用）")

    if win8_hits:
        print()
        print("  ── Win8+ 才有的 API ──")
        for dll, f in win8_hits:
            print(f"    {dll}!{f}")

    vers = pe_versions(data)
    if vers:
        os_v, sub_v, subsys = vers
        print()
        print(f"  PE 版本字段: MinOS={os_v[0]}.{os_v[1]}  SubsystemVersion={sub_v[0]}.{sub_v[1]}  subsystem={subsys}")
        if sub_v > (6, 1):
            print("  [注意] Win7 要求 SubsystemVersion <= 6.1；更高会被部分系统/加载器直接拒绝")
            win8_hits.append(("PE header", f"SubsystemVersion={sub_v[0]}.{sub_v[1]}"))

    print()
    if not ucrt and not win8_hits:
        print("  [结论] Win7 SP1 及以上可直接运行")
        return 0
    if ucrt and not win8_hits:
        print("  [结论] 需要 UCRT：Win10/11 自带；Win7 须装 KB2999226（Universal C Runtime）")
        print("         想彻底去掉：用 mingw g++ 链接（其 spec 默认 msvcrt），")
        print("         或确保构建时 clang 不把 -lucrt/-lmsvcrt 顺序弄反（本仓库 v1.2-85 起由 g++ 链接）")
        return 1
    print("  [结论] 最低系统高于 Win7（见上面 Win8+ API）")
    return 1


if __name__ == "__main__":
    sys.exit(main())
