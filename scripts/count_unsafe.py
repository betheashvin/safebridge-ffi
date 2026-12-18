#!/usr/bin/env python3
"""Counts source lines, extern "C" boundary functions and unsafe lines/blocks
for stages 2-4, plus rust_core and the C++ baseline. Test modules
(#[cfg(test)]), test binaries and bug_repros are excluded.
Writes to stdout; run_all.sh saves it as results/unsafe_counts.txt.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

RUST_UNITS = {
    "rust_core": ["rust_core/src/lib.rs"],
    "stage2_naive_ffi": ["stage2_naive_ffi/src/lib.rs"],
    "stage3_cxx": ["stage3_cxx/src/lib.rs"],
    "stage4_temporal_guard": ["stage4_temporal_guard/src/lib.rs"],
}
CPP_UNITS = {
    "stage1_cpp": ["stage1_cpp/include/safe_http.h", "stage1_cpp/src/safe_http.cpp",
                   "stage1_cpp/src/stage1_backend.cpp"],
    "stage2_naive_ffi": ["stage2_naive_ffi/include/safe_http_ffi.h",
                         "stage2_naive_ffi/src/stage2_backend.cpp"],
    "stage3_cxx": ["stage3_cxx/src/stage3_backend.cpp"],
    "stage4_temporal_guard": ["stage4_temporal_guard/include/safe_http_stage4.h",
                              "stage4_temporal_guard/src/stage4_backend.cpp"],
}

UNSAFE_FN_RE = re.compile(r"\bunsafe\s+(extern\s+\"C\"\s+)?fn\b")
UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*\{")
EXTERN_C_FN_RE = re.compile(
    r"\bpub\s+(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+([A-Za-z0-9_]+)")
CXX_BRIDGE_FN_RUST_RE = re.compile(r"^\s*fn\s+([A-Za-z0-9_]+)\s*\([^)]*\)\s*(->[^{]+)?;")


def code_lines(text: str) -> list[str]:
    """Lines with comments and blank lines removed (approximate but stable)."""
    out = []
    in_block = False
    for line in text.splitlines():
        s = line
        if in_block:
            if "*/" in s:
                s = s.split("*/", 1)[1]
                in_block = False
            else:
                continue
        while "/*" in s:
            before, rest = s.split("/*", 1)
            if "*/" in rest:
                s = before + rest.split("*/", 1)[1]
            else:
                s = before
                in_block = True
                break
        s = s.split("//", 1)[0]
        s = s.strip()
        if s:
            out.append(s)
    return out


def strip_cfg_test(text: str) -> str:
    """Drops the #[cfg(test)] module at the end of a Rust file."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip().startswith("#[cfg(test)]"):
            return "\n".join(lines[:i])
    return text


def analyze_rust(name: str, files: list[str]) -> dict:
    total = 0
    code = 0
    unsafe_lines = 0
    unsafe_fns: list[tuple[str, int]] = []
    unsafe_blocks = 0
    extern_c: list[str] = []
    cxx_bridge_funcs: list[str] = []
    in_bridge = False
    for rel in files:
        p = ROOT / rel
        text = strip_cfg_test(p.read_text(encoding="utf-8"))
        lines = text.splitlines()
        total += len(lines)
        code += len(code_lines(text))
        in_bridge = False
        bridge_depth = 0
        for i, line in enumerate(lines, start=1):
            stripped = line.split("//", 1)[0]
            if "#[cxx::bridge" in line:
                in_bridge = True
                bridge_depth = 0
            if in_bridge:
                bridge_depth += stripped.count("{") - stripped.count("}")
                if bridge_depth <= 0 and "{" in stripped:
                    in_bridge = False
            if UNSAFE_FN_RE.search(stripped) or UNSAFE_BLOCK_RE.search(stripped):
                unsafe_lines += 1
                m = UNSAFE_FN_RE.search(stripped)
                if m:
                    unsafe_fns.append((rel, i))
            unsafe_blocks += len(re.findall(r"\bunsafe\s*\{", stripped))
            m = EXTERN_C_FN_RE.search(stripped)
            if m:
                extern_c.append(f"{m.group(1)} ({rel}:{i})")
            if in_bridge:
                m = CXX_BRIDGE_FN_RUST_RE.search(stripped)
                if m:
                    cxx_bridge_funcs.append(f"{m.group(1)} ({rel}:{i})")
    return {
        "name": name, "files": files, "total_lines": total, "code_lines": code,
        "unsafe_fn_decls": len(unsafe_fns), "unsafe_fn_lines": unsafe_lines,
        "unsafe_blocks": unsafe_blocks, "extern_c": extern_c,
        "cxx_bridge": cxx_bridge_funcs,
    }


def analyze_cpp(name: str, files: list[str]) -> dict:
    total = 0
    code = 0
    extern_c = 0
    for rel in files:
        p = ROOT / rel
        text = p.read_text(encoding="utf-8")
        total += len(text.splitlines())
        clines = code_lines(text)
        code += len(clines)
        extern_c += sum(1 for l in clines if 'extern "C"' in l)
    return {"name": name, "files": files, "total_lines": total, "code_lines": code,
            "extern_c_decls": extern_c}


def main() -> int:
    print("safebridge-ffi unsafe / boundary counts")
    print()
    print("C++ side (headers + wrapper .cpp, tests and repros excluded)")
    print("-" * 78)
    print(f"{'unit':22s} {'files':>5s} {'total':>6s} {'code':>6s} {'extern C blocks':>15s}")
    for name, files in CPP_UNITS.items():
        r = analyze_cpp(name, files)
        print(f"{name:22s} {len(files):5d} {r['total_lines']:6d} {r['code_lines']:6d} {r['extern_c_decls']:15d}")
    print()

    print("Rust side (src/lib.rs of each crate)")
    print("-" * 78)
    print(f"{'crate':22s} {'total':>6s} {'code':>6s} {'unsafe fn':>10s} {'unsafe lines':>13s} "
          f"{'unsafe {}':>10s} {'extern C fns':>13s} {'cxx fns':>8s}")
    results = []
    for name, files in RUST_UNITS.items():
        r = analyze_rust(name, files)
        results.append(r)
        print(f"{name:22s} {r['total_lines']:6d} {r['code_lines']:6d} {r['unsafe_fn_decls']:10d} "
              f"{r['unsafe_fn_lines']:13d} {r['unsafe_blocks']:10d} {len(r['extern_c']):13d} "
              f"{len(r['cxx_bridge']):8d}")
    print()

    for r in results:
        if r["extern_c"] or r["cxx_bridge"]:
            print(f"[{r['name']}] boundary functions:")
            for e in r["extern_c"]:
                print(f"  extern \"C\"  {e}")
            for c in r["cxx_bridge"]:
                print(f"  cxx bridge  {c}")
    print()
    print("Notes:")
    print("  * `unsafe lines` counts lines containing `unsafe fn` or `unsafe {`")
    print("    (not the full body). `unsafe blocks` counts `unsafe {` occurrences.")
    print("  * Stage 3 has zero `unsafe` in its own source: cxx generates the")
    print("    boundary glue. The generated C++/Rust glue under target/cxxbridge is")
    print("    not counted here.")
    print("  * In-file `#[cfg(test)] mod tests` blocks, standalone test binaries,")
    print("    and bug_repros are excluded from all counts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
