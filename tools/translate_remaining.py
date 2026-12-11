#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fill the last 27 untranslated entries that lupdate_lite left in AxElementWrappers
(table headers and state words used by the model's headerData())."""
import html
import re
import sys
from pathlib import Path

TS = Path(r"D:\Downloads\sec2-main\AdaptixClient\Resources\translations\adaptix_zh_CN.ts")

TR = {
    " [": " [",
    "* ": "* ",
    "]": "]",
    "Address": "地址",
    "Agent Addresses": "Agent 地址",
    "Alive": "存活",
    "Filename": "文件名",
    "Host": "主机",
    "No": "否",
    "OS Description": "系统描述",
    "Password": "密码",
    "Realm": "域",
    "State": "状态",
    "Storage": "存储",
    "Tag": "标签",
    "Target ID": "目标 ID",
    "Total Size": "总大小",
    "Username": "用户名",
    "Yes": "是",
    "canceled": "已取消",
    "finished": "已完成",
    "linux": "Linux",
    "macos": "macOS",
    "running": "运行中",
    "stopped": "已停止",
    "unknown": "未知",
    "windows": "Windows",
}

text = TS.read_text(encoding="utf-8")
done = 0
for src, zh in TR.items():
    pat = (r'(<message>\s*<source>' + re.escape(html.escape(src)) +
           r'</source>\s*)<translation type="unfinished"></translation>')
    new, n = re.subn(pat, lambda m: m.group(1) + f"<translation>{html.escape(zh)}</translation>",
                     text)
    if n:
        text = new
        done += n

TS.write_text(text, encoding="utf-8")
left = len(re.findall(r'type="unfinished"', text))
print(f"[+] translated {done} entries; unfinished now {left}")
if left:
    print("[!] something is still untranslated:")
    for m in re.finditer(r'<source>(.*?)</source>\s*<translation type="unfinished">', text):
        print("   ", html.unescape(m.group(1)))
    sys.exit(1)
