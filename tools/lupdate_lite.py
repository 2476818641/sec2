#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lupdate_lite -- a dependency-free stand-in for Qt's lupdate.

Why: the committed adaptix_zh_CN.ts drifted from the sources (117 stale entries, a
few new strings missing), and lupdate is only available where Qt is installed. This
tool rebuilds the .ts from the current sources while preserving every existing
translation, so CI can keep it in sync and a plain checkout can regenerate it.

What it understands
  * tr("...") inside a class  -> context = Q_OBJECT class name, or the name given to
    Q_DECLARE_TR_FUNCTIONS(Name), otherwise "QObject" (that is exactly how tr()
    resolves at runtime)
  * QCoreApplication::translate("Ctx", "...") and QObject::tr("...")
  * implicit literal concatenation  tr("a"  "b")

Usage
  python lupdate_lite.py <client-dir> <ts-file> [--check]
      --check : do not write; exit 1 when the .ts is out of date (for CI)
"""
from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path
from xml.sax.saxutils import escape, unescape

TR_RE = re.compile(r'(?:\btr|QCoreApplication::translate|QObject::tr)\s*\(')
CTX_TR_RE = re.compile(r'QCoreApplication::translate\s*\(\s*"([^"]+)"\s*,')
LIT_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def literals_until_close(text: str, start: int):
    """Return (literals, end_index) for a call whose '(' is just before `start`."""
    i, depth = start, 1
    while i < len(text) and depth:
        c = text[i]
        if c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
        elif c == '"':
            i += 1
            while i < len(text) and text[i] != '"':
                i += 2 if text[i] == '\\' else 1
        i += 1
    return LIT_RE.findall(text[start:i - 1]), i


def unescape_c(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        if s[i] == '\\' and i + 1 < len(s):
            n = s[i + 1]
            out.append({'n': '\n', 't': '\t', 'r': '\r', '"': '"', '\\': '\\'}.get(n, n))
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def context_for(cpp: Path, client: Path, ts_contexts: set[str]) -> str:
    stem = cpp.stem
    hdr = cpp.with_suffix(".h")
    if not hdr.exists():
        try:
            hdr = client / "Headers" / cpp.relative_to(client / "Source").with_suffix(".h")
        except ValueError:
            hdr = cpp.with_suffix(".h")
    if hdr.exists():
        h = hdr.read_text(encoding="utf-8", errors="ignore")
        m = re.search(r"Q_DECLARE_TR_FUNCTIONS\s*\(\s*(\w+)\s*\)", h)
        if m:
            return m.group(1)
        if "Q_OBJECT" not in h:
            return "QObject"
        if stem in ts_contexts:
            return stem
        m = re.search(r"class\s+(\w+)\s*:\s*public", h)
        if m:
            return m.group(1)
    return stem


def parse_ts(path: Path):
    """context -> source -> translation (None = unfinished)."""
    data: dict[str, dict[str, str | None]] = defaultdict(dict)
    if not path.exists():
        return data
    text = path.read_text(encoding="utf-8")
    for block in re.finditer(r"<context>(.*?)</context>", text, re.S):
        body = block.group(1)
        name = re.search(r"<name>(.*?)</name>", body)
        if not name:
            continue
        ctx = unescape(name.group(1))
        for msg in re.finditer(r"<message>(.*?)</message>", body, re.S):
            mb = msg.group(1)
            src = re.search(r"<source>(.*?)</source>", mb, re.S)
            tr = re.search(r"<translation([^>]*)>(.*?)</translation>", mb, re.S)
            if not src:
                continue
            s = unescape(src.group(1))
            if tr is None:
                data[ctx][s] = None
            elif 'type="vanished"' in tr.group(1) or 'type="obsolete"' in tr.group(1):
                continue          # stale: drop it, lupdate would remove it too
            elif 'type="unfinished"' in tr.group(1) or not tr.group(2).strip():
                data[ctx][s] = None
            else:
                data[ctx][s] = unescape(tr.group(2))
    return data


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    client = Path(sys.argv[1])
    ts_path = Path(sys.argv[2])
    check = "--check" in sys.argv

    old = parse_ts(ts_path)
    contexts = set(old)

    # Cross-context reuse: when a string moved to another context (e.g. the table
    # headers formerly owned by a widget now live in AxElementWrappers), keep the
    # translation instead of asking a human to redo it.
    global_tr: dict[str, str] = {}
    for ctx, entries in old.items():
        for s, tr in entries.items():
            if tr:
                global_tr.setdefault(s, tr)

    found: dict[str, set[str]] = defaultdict(set)
    files = [p for p in client.rglob("*.cpp") if "Libs" not in p.parts]
    files += [p for p in client.rglob("*.h") if "Libs" not in p.parts]
    for src in files:
        text = src.read_text(encoding="utf-8", errors="ignore")
        if not TR_RE.search(text):
            continue
        ctx = context_for(src, client, contexts)
        for m in TR_RE.finditer(text):
            call_start = m.end()
            lits, _ = literals_until_close(text, call_start)
            if not lits:
                continue
            ctx_m = CTX_TR_RE.match(text, m.start())
            if ctx_m:
                lits = lits[1:]          # drop the context literal itself
            if not lits:
                continue
            joined = unescape_c("".join(lits))
            if not joined.strip():
                continue
            found[ctx_m.group(1) if ctx_m else ctx].add(joined)

    merged: dict[str, dict[str, str | None]] = {}
    new_count = untranslated = 0
    for ctx in sorted(found):
        merged[ctx] = {}
        for s in sorted(found[ctx]):
            if s in old.get(ctx, {}):
                merged[ctx][s] = old[ctx][s]
            elif s in global_tr and global_tr[s]:
                merged[ctx][s] = global_tr[s]      # recovered from another context
            else:
                merged[ctx][s] = None
                new_count += 1
        untranslated += sum(1 for v in merged[ctx].values() if v is None)

    removed = sum(1 for ctx in old for s in old[ctx] if s not in found.get(ctx, set()))

    print(f"contexts: {len(merged)}   messages: {sum(len(v) for v in merged.values())}")
    print(f"new (untranslated): {new_count}   still untranslated: {untranslated}   "
          f"dropped stale: {removed}")

    if check:
        stale = new_count or removed or untranslated
        if stale:
            print("\n[!] adaptix_zh_CN.ts is out of date -- run this tool without --check "
                  "and translate the new entries")
            return 1
        print("up to date")
        return 0

    out = ['<?xml version="1.0" encoding="utf-8"?>',
           '<!DOCTYPE TS>',
           '<TS version="2.1" language="zh_CN" sourcelanguage="en_US">']
    for ctx in sorted(merged):
        out.append("<context>")
        out.append(f"    <name>{escape(ctx)}</name>")
        for s, tr in merged[ctx].items():
            out.append("    <message>")
            out.append(f"        <source>{escape(s)}</source>")
            if tr is None:
                out.append('        <translation type="unfinished"></translation>')
            else:
                out.append(f"        <translation>{escape(tr)}</translation>")
            out.append("    </message>")
        out.append("</context>")
    out.append("</TS>")
    ts_path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"[+] wrote {ts_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
