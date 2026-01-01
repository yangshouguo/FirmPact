#!/usr/bin/env python3
"""
ABI Narrowing Fixup — Post-processing for Agent4 generated C code.

Fixes MIPS32→x86-64 pointer-in-int narrowing by:
  1. Promoting dword_* / int-storing-pointer globals to void*/char*
  2. Removing (int)(uintptr_t) narrowing casts
  3. Removing (ptr_type)(uintptr_t) re-widening casts
  4. Updating function pointer parameter types

Usage:
    python3 fix_abi_narrowing.py files/*.c        # fix in-place
    python3 fix_abi_narrowing.py --check files/*.c  # dry-run report
"""
import re, sys
from pathlib import Path

# ── Regex patterns ─────────────────────────────────────────────────────

# Find int/uint32_t global declarations likely holding pointers
RE_INT_GLOBAL = re.compile(
    r'^(?P<static>static\s+)?(?P<type>int|unsigned\s+int|uint32_t|_DWORD)'
    r'\s+(?P<name>dword_[0-9A-Fa-f]+)\s*(?P<init>=.*)?;'
    , re.MULTILINE
)

# (int)(uintptr_t)EXPR — remove narrowing
RE_NARROW_CAST = re.compile(r'\(\s*int\s*\)\s*\(\s*u?intptr_t\s*\)\s*')

# (some_type *)(uintptr_t)VAR — remove re-widening
RE_WIDEN_CAST = re.compile(
    r'\((?P<type>(?:const\s+|unsigned\s+|signed\s+)?'
    r'[A-Za-z_][A-Za-z0-9_]*'
    r'(?:\s+(?:const|volatile))?'
    r'(?:\s*\*+\s*)+)\)'
    r'\s*\(\s*u?intptr_t\s*\)\s*(?P<var>dword_[0-9A-Fa-f]+)\b'
)

# (int(*)(...))(uintptr_t)func — callback cast
RE_CB_CAST = re.compile(
    r'\(\s*int\s*\(\s*\*\s*\)\s*\([^)]*\)\s*\)\s*\(\s*u?intptr_t\s*\)\s*'
    r'(?P<func>[A-Za-z_][A-Za-z0-9_]*)'
)

# Find extern declarations with int params that receive function pointers
# Pattern: extern int func(int cb, ...) or extern int func(int handler, ...)
RE_CB_PARAM = re.compile(
    r'(?P<decl>extern\s+int\s+'
    r'(?:cgibin_parse_request|[A-Za-z_][A-Za-z0-9_]*)\s*\('
    r'[^)]*?\bint\s+(?:callback|cb|handler|cb_func|a1)\b[^)]*\))'
)

# Find call-sites where a function name is passed to an int param
# Pattern: func(sub_NAME, ...)
RE_CB_CALL = re.compile(
    r'(?P<func>[A-Za-z_][A-Za-z0-9_]*)\s*\('
    r'(?P<arg>[A-Za-z_][A-Za-z0-9_]*)\s*,'
    r'(?P<rest>[^)]*\))'
)


def fix_file(path: Path, check_only: bool = False) -> int:
    """Fix one C file. Returns number of fixes. Side-effects: writes file."""
    text = path.read_text(encoding="utf-8", errors="replace")
    orig = text
    fixes = []

    # 1. Promote dword_* globals holding pointers
    for m in RE_INT_GLOBAL.finditer(text):
        name = m.group("name")
        pstatic = m.group("static") or ""
        pinit = m.group("init") or ""

        # Check if this dword is used as a pointer (has read-back cast)
        if re.search(r'\([^)]+\)\s*\(\s*u?intptr_t\s*\)\s*' + re.escape(name), text):
            # Determine pointer type from the read-back cast
            ptr_type = "void *"  # default
            rbm = RE_WIDEN_CAST.search(text)
            if rbm and rbm.group("var") == name:
                raw = rbm.group("type").strip()
                ptr_type = re.sub(r'\s+', ' ', raw)  # normalize spaces

            new_decl = f"{pstatic}{ptr_type} {name}{pinit};"
            old_decl = m.group(0)
            text = text.replace(old_decl, new_decl, 1)
            fixes.append(f"{name}: {old_decl.strip()} → {new_decl.strip()}")

    # 2. Remove (int)(uintptr_t) narrowing casts
    text, n1 = RE_NARROW_CAST.subn('', text)
    if n1:
        fixes.append(f"removed {n1}x (int)(uintptr_t) narrowing casts")

    # 3. Remove (ptr_type)(uintptr_t)VAR re-widening
    def widen_repl(m):
        return m.group("var")
    text, n2 = RE_WIDEN_CAST.subn(widen_repl, text)
    if n2:
        fixes.append(f"removed {n2}x (ptr*)(uintptr_t) widening casts")

    # 4. Remove callback cast (int(*)(...))(uintptr_t)
    text, n3 = RE_CB_CAST.subn(r'\g<func>', text)
    if n3:
        fixes.append(f"removed {n3}x callback cast")

    if text == orig:
        return 0

    if not check_only:
        path.write_text(text, encoding="utf-8")

    print(f"\n📄 {path}:")
    for f in fixes:
        print(f"   {f}")
    return len(fixes)


def main():
    args = sys.argv[1:]
    check_only = '--check' in args
    patterns = [a for a in args if not a.startswith('--')]

    if not patterns:
        print("Usage: python3 fix_abi_narrowing.py [--check] file1.c file2.c ...")
        sys.exit(1)

    total = 0
    for pat in patterns:
        for p in sorted(Path().glob(pat)):
            if p.suffix in ('.c', '.h'):
                total += fix_file(p, check_only)

    print(f"\n{'='*50}")
    print(f"Total fixes: {total}")
    if check_only:
        print("(check-only mode, no files modified)")


if __name__ == "__main__":
    main()
