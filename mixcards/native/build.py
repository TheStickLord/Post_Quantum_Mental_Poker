"""Fetch ilmx, apply our fixes, and build the native library.

This repository does not contain ilmx's source code (it has no license yet; see
README.md). This script gets it straight from the authors' repository instead:

    1. clone https://github.com/Valeh2012/ilmx into vendor/ilmx (if not there yet)
    2. check out exactly the pinned commit, and refuse anything else
    3. apply patches/ilmx-fixes.patch (see CHANGES_TO_ILMX.md), refusing a tree with
       any other changes, so an unpatched or half-patched ilmx can never be built
    4. build mixcards/_lib/mixcards_nv<deck>.{dll,so,dylib}, one per deck size
    5. check the result: ilmx's own RLWE test, then each library's self-test and
       patch stamp

Usage:
    python native/build.py            # default deck sizes (4, 8, 16, 32, 48, 52)
    python native/build.py 10 20      # specific sizes
    python native/build.py --no-check # skip step 5

Needs git, and a 64-bit gcc/clang with __int128: MSYS2 MinGW-w64 gcc on Windows (MSVC
is not supported), any 64-bit gcc/clang on Linux/macOS.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "vendor" / "ilmx"
PATCH = ROOT / "patches" / "ilmx-fixes.patch"
API = ROOT / "native" / "mixcards_api.c"
OUT = ROOT / "mixcards" / "_lib"

ILMX_URL = "https://github.com/Valeh2012/ilmx.git"
ILMX_COMMIT = "3245b59292b416f8be2a09d324af8d099011d38a"   # "journal version"
# Files the patch touches. After patching, these are the only differences allowed.
PATCHED_FILES = {"mxproof.c", "params.h", "poly.c", "rlwe.c", "shortness_proof.c", "compat.h"}

COMMON = ["polyvec.c", "poly.c", "ntt.c", "reduce.c", "util.c", "fips202.c",
          "symmetric-shake.c", "rlwe.c", "mxproof.c", "randombytes.c"]
DEFAULT_SIZES = [4, 8, 16, 32, 48, 52]


class BuildError(SystemExit):
    def __init__(self, msg: str):
        super().__init__(f"\nBUILD STOPPED: {msg}\n")


def git(*args, cwd: Path = VENDOR, check: bool = True, quiet: bool = False) -> subprocess.CompletedProcess:
    # core.autocrlf=false: keep upstream's LF line endings so the patch applies on Windows.
    return subprocess.run(["git", "-c", "core.autocrlf=false", *args], cwd=cwd, check=check,
                          capture_output=True, text=True) if quiet else \
        subprocess.run(["git", "-c", "core.autocrlf=false", *args], cwd=cwd, check=check)


# ----------------------------------------------------------- fetch and patch

def fetch():
    if not shutil.which("git"):
        raise BuildError("git is not installed")
    if not VENDOR.exists():
        print(f"cloning ilmx into {VENDOR.relative_to(ROOT)} ...", flush=True)
        VENDOR.parent.mkdir(parents=True, exist_ok=True)
        git("clone", "--quiet", "--no-checkout", ILMX_URL, str(VENDOR), cwd=ROOT)
        git("config", "core.autocrlf", "false")
        git("checkout", "--quiet", "--detach", ILMX_COMMIT)
    if not (VENDOR / ".git").exists():
        raise BuildError(f"{VENDOR} exists but is not a git checkout. Delete it and rerun.")
    head = git("rev-parse", "HEAD", quiet=True).stdout.strip()
    if head != ILMX_COMMIT:
        raise BuildError(f"vendor/ilmx is at {head[:12]}, but the patch is for {ILMX_COMMIT[:12]}.\n"
                         "Delete vendor/ilmx and rerun, or update ILMX_COMMIT and the patch together.")


def changed_files() -> set[str]:
    out = git("status", "--porcelain", "--untracked-files=all", quiet=True).stdout
    return {line[3:].strip() for line in out.splitlines() if line.strip()}


def lf_patch() -> Path:
    """The patch with LF line endings. Git for Windows (core.autocrlf=true) checks the
    patch out with CRLF endings, which no longer match ilmx's LF sources."""
    data = PATCH.read_bytes().replace(b"\r\n", b"\n")
    out = Path(tempfile.gettempdir()) / "mixcards-ilmx-fixes.lf.patch"
    out.write_bytes(data)
    return out


def ensure_patched():
    patch = str(lf_patch())
    already = git("apply", "--reverse", "--check", patch, check=False, quiet=True).returncode == 0
    if not already:
        if changed_files():
            raise BuildError("vendor/ilmx has changes that are not exactly our patch:\n  "
                             + "\n  ".join(sorted(changed_files()))
                             + "\nDelete vendor/ilmx and rerun.")
        res = git("apply", "--whitespace=nowarn", "--check", patch, check=False, quiet=True)
        if res.returncode != 0:
            raise BuildError("patches/ilmx-fixes.patch does not apply cleanly:\n" + res.stderr)
        git("apply", "--whitespace=nowarn", patch)
        print("applied patches/ilmx-fixes.patch")
    else:
        print("vendor/ilmx already patched")
    extra = changed_files() - PATCHED_FILES
    if extra:
        raise BuildError("vendor/ilmx has unexpected changes: " + ", ".join(sorted(extra)))
    if "MIXCARDS_ILMX_PATCH" not in (VENDOR / "params.h").read_text():
        raise BuildError("patch stamp missing from vendor/ilmx/params.h")


# ------------------------------------------------------------------- build

def lib_name(nv: int) -> str:
    ext = {"win32": "dll", "darwin": "dylib"}.get(sys.platform, "so")
    return f"mixcards_nv{nv}.{ext}"


def flags(nv: int | None = None) -> list[str]:
    f = ["-O3", "-fomit-frame-pointer", "-fPIC", "-w", "-include", str(VENDOR / "compat.h"), f"-I{VENDOR}"]
    return f + ([f"-DPQMX_NV={nv}"] if nv else [])


def build(nv: int, cc: str) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        objs = []

        def cc_obj(src: Path, name: str, extra=()):
            obj = tmp / name
            subprocess.run([cc, *flags(nv), *extra, "-c", str(src), "-o", str(obj)], check=True)
            objs.append(obj)

        # Same split as ilmx's Makefile: the shortness proof and one copy of the
        # commitment code are compiled with -DSHORT (a different PQMX_M).
        cc_obj(VENDOR / "comm.c", "comm_short.o", ["-DSHORT=1"])
        cc_obj(VENDOR / "shortness_proof.c", "shortness_proof_short.o", ["-DSHORT=1"])
        cc_obj(VENDOR / "comm.c", "comm_shuffle.o")
        for src in COMMON:
            cc_obj(VENDOR / src, src.replace(".c", ".o"))
        cc_obj(API, "mixcards_api.o")

        target = OUT / lib_name(nv)
        link = [cc, "-shared", "-o", str(target), *map(str, objs), "-lm"]
        if sys.platform == "win32":
            link += ["-static-libgcc", "-ladvapi32"]
        subprocess.run(link, check=True)
    return target


# ------------------------------------------------------------------- check

def check(sizes: list[int], cc: str):
    # ilmx's own encryption test: fails on Windows without the 1LL / llabs fixes.
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / ("test_rlwe.exe" if sys.platform == "win32" else "test_rlwe")
        srcs = [VENDOR / s for s in ["polyvec.c", "poly.c", "ntt.c", "reduce.c", "util.c", "fips202.c",
                                     "symmetric-shake.c", "randombytes.c", "rlwe.c", "test_rlwe.c"]]
        link = ["-ladvapi32"] if sys.platform == "win32" else []
        subprocess.run([cc, *flags(), *map(str, srcs), "-o", str(exe), "-lm", *link], check=True)
        out = subprocess.run([str(exe)], capture_output=True, text=True, check=True).stdout
        if "number of failures: 0" not in out:
            raise BuildError("ilmx test_rlwe reported decryption failures:\n" + out)
    print("ilmx test_rlwe: 0 failures")

    sys.path.insert(0, str(ROOT))
    from mixcards.native import Native  # noqa: E402  (self-test + patch stamp run on load)
    for nv in sizes:
        Native(nv)
        print(f"mixcards_nv{nv}: self-test passed, patch stamp ok")


def main():
    args = sys.argv[1:]
    run_check = "--no-check" not in args
    sizes = [int(a) for a in args if a != "--no-check"] or DEFAULT_SIZES
    cc = os.environ.get("CC") or shutil.which("gcc") or shutil.which("cc")
    if not cc:
        raise BuildError("no C compiler found (set CC=...)")
    fetch()
    ensure_patched()
    for nv in sizes:
        print(f"building deck size {nv} ...", flush=True)
        print("  ->", build(nv, cc).relative_to(ROOT))
    if run_check:
        check(sizes, cc)
    print("done")


if __name__ == "__main__":
    main()
