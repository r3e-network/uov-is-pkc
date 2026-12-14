#!/usr/bin/env bash
# Runs every fuzz target for a fixed time budget and reports the coverage each one reached.
#
# Usage: fuzz/run.sh [seconds-per-target]     (default 120)
#
# Exits nonzero if any target crashes, so CI can use it directly. On Linux/macOS this is just
# `cargo +nightly fuzz run`; the rest of the script exists for two Windows/MSVC specifics:
#
#   * --no-include-main-msvc, because the crate also builds a cdylib and a staticlib for its C ABI
#     and a global /include:main would make those links fail with LNK2001. fuzz/build.rs re-adds the
#     flag for the fuzz binaries only, where LibFuzzer's `main` actually has to be pulled in.
#   * the AddressSanitizer runtime DLL lives in the MSVC toolchain directory, not on PATH, so the
#     targets would otherwise die with STATUS_DLL_NOT_FOUND before running a single input.
set -euo pipefail

seconds="${1-120}"
if [[ $# -gt 1 || ! "$seconds" =~ ^[1-9][0-9]{0,8}$ ]]; then
  echo "Usage: bash fuzz/run.sh [positive seconds per target, up to nine digits]" >&2
  exit 2
fi
cd "$(dirname "$0")/.." || exit 1

targets=(gf16_vectors gf16_solve ffi_boundary verify_wire sign_verify_roundtrip)
flags=(--no-include-main-msvc)
toolchain=nightly

case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*)
  # rustup names the Windows nightly by its triple, and cargo-fuzz defaults to the gnullvm triple,
  # which has no sanitizer support. Both have to be pinned to MSVC.
  toolchain=nightly-x86_64-pc-windows-msvc
  flags+=(--target x86_64-pc-windows-msvc)

  pf86=$(printenv 'ProgramFiles(x86)' || true)
  vswhere="$(cygpath -u "${pf86:-C:\Program Files (x86)}")/Microsoft Visual Studio/Installer/vswhere.exe"
  if [ -x "$vswhere" ]; then
    install=$("$vswhere" -latest -property installationPath -format value 2>/dev/null | tr -d '\r')
    [ -n "$install" ] && msvc_root="$(cygpath -u "$install")/VC/Tools/MSVC"
  fi
  for root in "${msvc_root:-}" "/c/Program Files/Microsoft Visual Studio/2022"/*/VC/Tools/MSVC \
    "/d/Microsoft Visual Studio/2022"/*/VC/Tools/MSVC; do
    for dir in "$root"/*/bin/HostX64/x64; do
      if [ -f "$dir/clang_rt.asan_dynamic-x86_64.dll" ]; then
        PATH="$dir:$PATH"
        export PATH
        break 2
      fi
    done
  done
  ;;
*)
  flags=()
  ;;
esac

toolchain="${UOV_FUZZ_TOOLCHAIN:-$toolchain}"
flags+=(--sanitizer address)

# Empty seed directories seldom reach a signing attempt or a complete key.
for target in "${targets[@]}"; do
  mkdir -p "fuzz/corpus/$target"
done
for length in 0 1 15 16 17 31 32 33 63 64 65; do
  head -c "$((2 * length + 1))" /dev/zero >"fuzz/corpus/gf16_vectors/size-$length"
done
for length in 95 96 97 66575 66576 66577 412159 412160 412161; do
  head -c "$length" /dev/zero >"fuzz/corpus/verify_wire/size-$length"
done
printf '\000' >fuzz/corpus/verify_wire/good
printf '\001' >fuzz/corpus/verify_wire/changed
printf '\100' >fuzz/corpus/gf16_solve/singular
printf '\100\001' >fuzz/corpus/gf16_solve/identity
printf '\000' >fuzz/corpus/ffi_boundary/keypair
printf '\001' >fuzz/corpus/ffi_boundary/sign
printf '\002' >fuzz/corpus/ffi_boundary/verify
printf '\002\020' >fuzz/corpus/ffi_boundary/changed
for length in 16 47 48 80 136 168; do
  head -c "$length" /dev/zero >"fuzz/corpus/sign_verify_roundtrip/size-$length"
done

status=0
for target in "${targets[@]}"; do
  echo "=== $target (${seconds}s) ==="
  max=4096
  if [[ $target == verify_wire ]]; then max=412161; fi
  if ! cargo "+$toolchain" fuzz run "$target" "${flags[@]}" -- \
    "-max_total_time=$seconds" "-max_len=$max" -timeout=30 -print_final_stats=1; then
    echo "!!! $target failed"
    status=1
  fi
done
exit "$status"
