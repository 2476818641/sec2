#!/usr/bin/env python3
"""
pe_normalize.py —— 生成后的 agent 静态特征归一化（不改功能，只改外观）

做的事：
  1) 注入 RICH header（模仿 MSVC 链接器产物；mingw 默认没有 → 明显非-MSVC 特征）
  2) 段名归一化（把 mingw 特有的 .idata/.xdata 改成 MSVC 习惯的 .rdata/.pdata 等）
  3) TimeDateStamp 随机到一个合理的时间窗（默认最近 3 年内）
  4) 重算 OptionalHeader.CheckSum（校验和不对本身就会被部分引擎扣分）
  5) 可选：清掉 PE 头里残留的非零填充字节

用法：
  python tools/pe_normalize.py -i agent.x64.exe -o agent.n.x64.exe
  python tools/pe_normalize.py -i in.exe -o out.exe --seed 1234 --keep-timestamp

注意：只动 PE 头与段名，不动任何代码/数据；改完请务必跑一次连通性验证。
"""
import argparse
import random
import struct
import sys
import time

SECTION_RENAME = {
    b".idata": b".rdata",     # MSVC 把导入表并入 .rdata 很常见
    b".xdata": b".pdata",     # x64 异常表在 MSVC 里通常只有 .pdata
    b".bss":   b".data",      # MSVC 把未初始化数据并进 .data
}

# 真实 MSVC 产物里常见的 Rich 条目（comp.id = productId<<16 | build）
RICH_ENTRIES = [
    (0x000018EB, 1),
    (0x000018EA, 5),
    (0x000018E9, 2),
    (0x000018E8, 1),
]


def read_u16(d, o):
    return struct.unpack_from("<H", d, o)[0]


def read_u32(d, o):
    return struct.unpack_from("<I", d, o)[0]


def write_u32(d, o, v):
    struct.pack_into("<I", d, o, v & 0xFFFFFFFF)


def pe_checksum(data: bytearray, checksum_off: int) -> int:
    """标准 PE 校验和（按 WORD 累加，含 carry）"""
    total = 0
    n = len(data)
    # 校验和字段本身按 0 计
    saved = bytes(data[checksum_off:checksum_off + 4])
    data[checksum_off:checksum_off + 4] = b"\x00\x00\x00\x00"
    i = 0
    while i + 1 < n:
        total += read_u16(data, i)
        total = (total & 0xFFFF) + (total >> 16)
        i += 2
    if i < n:
        total += data[i]
        total = (total & 0xFFFF) + (total >> 16)
    data[checksum_off:checksum_off + 4] = saved
    total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


def inject_rich(data: bytearray, pe_off: int, rnd: random.Random) -> int:
    """在 DOS stub 尾部、PE 头之前写入 RICH header；返回写入字节数（0 = 空间不够）"""
    pairs = RICH_ENTRIES
    body_len = 4 + 8 * len(pairs)   # DanS + pairs
    total_len = body_len + 4 + 4    # + "Rich" + key
    start = pe_off - total_len
    if start < 0x40:
        return 0

    key = rnd.getrandbits(32)
    off = start
    for value in [0x536E6144] + [v for pair in pairs for v in pair]:   # DanS + (compid, count)...
        write_u32(data, off, value ^ key)
        off += 4
    data[off:off + 4] = b"Rich"
    off += 4
    write_u32(data, off, key)
    return total_len


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--input", required=True)
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--seed", type=int, default=None, help="固定随机种子（可复现）")
    ap.add_argument("--keep-timestamp", action="store_true")
    ap.add_argument("--years", type=int, default=3, help="时间戳随机窗口（年）")
    ap.add_argument("--no-rename", action="store_true", help="不重命名段")
    args = ap.parse_args()

    rnd = random.Random(args.seed)
    data = bytearray(open(args.input, "rb").read())

    if data[:2] != b"MZ":
        print("[-] 不是 PE 文件", file=sys.stderr)
        return 2
    pe_off = read_u32(data, 0x3C)
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        print("[-] PE 签名不对", file=sys.stderr)
        return 2

    machine, nsec, tstamp = struct.unpack_from("<HHI", data, pe_off + 4)
    opt_size = read_u16(data, pe_off + 20)
    opt = pe_off + 24
    magic = read_u16(data, opt)
    is64 = magic == 0x20B
    checksum_off = opt + 64

    print(f"[*] {args.input}: machine=0x{machine:04x} sections={nsec} magic=0x{magic:x} "
          f"({'PE32+' if is64 else 'PE32'}) e_lfanew=0x{pe_off:x}")

    # 1) RICH header
    wrote = inject_rich(data, pe_off, rnd)
    print(f"[+] RICH header: {'写入 ' + str(wrote) + ' 字节' if wrote else '空间不足，跳过'}")

    # 2) 段名归一化
    sec_off = opt + opt_size
    renamed = 0
    for i in range(nsec):
        name_off = sec_off + i * 40
        raw = bytes(data[name_off:name_off + 8])
        name = raw.split(b"\0", 1)[0]
        if args.no_rename:
            break
        new = SECTION_RENAME.get(name)
        if new:
            data[name_off:name_off + 8] = (new + b"\0" * 8)[:8]
            print(f"    [段] {name.decode(errors='replace'):8s} -> {new.decode()}")
            renamed += 1
    print(f"[+] 段重命名: {renamed} 个")

    # 3) 时间戳
    if not args.keep_timestamp:
        now = int(time.time())
        span = args.years * 365 * 24 * 3600
        ts = now - rnd.randint(0, span)
        write_u32(data, pe_off + 8, ts)
        print(f"[+] TimeDateStamp: 0x{tstamp:08x} -> 0x{ts:08x} ({time.strftime('%Y-%m-%d', time.localtime(ts))})")

    # 4) 校验和
    csum = pe_checksum(data, checksum_off)
    write_u32(data, checksum_off, csum)
    print(f"[+] CheckSum: 0x{csum:08x}")

    open(args.output, "wb").write(data)
    print(f"[*] 输出 {args.output} ({len(data)} 字节)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
