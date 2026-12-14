#!/usr/bin/env bash
# Exercise the shell runner in an isolated directory, without a nightly compiler.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/fuzz"
cp run.sh "$tmp/fuzz/"
cp Cargo.toml "$tmp/fuzz/"
cat >"$tmp/cargo" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>calls
[[ " $* " != *" $FAIL_TARGET "* ]]
EOF
chmod +x "$tmp/cargo"
export PATH="$tmp:$PATH" FAIL_TARGET=none UOV_FUZZ_TOOLCHAIN=nightly-2026-11-21
cd "$tmp"
for invalid in 0 -1 1.5 00 '' 999999999999999999999999; do
    if bash fuzz/run.sh "$invalid" >log 2>&1; then
        echo "accepted invalid budget <$invalid>" >&2
        exit 1
    fi
done
test ! -e calls
bash fuzz/run.sh 3 >log
while read -r target; do
    grep -F "+nightly-2026-11-21 fuzz run $target " calls | grep -F -- '--sanitizer address' | grep -Fq -- '-max_total_time=3'
    test -n "$(ls -A "fuzz/corpus/$target")"
done < <(sed -n 's/^name = "\([a-z_0-9]*\)"$/\1/p' fuzz/Cargo.toml)
test "$(wc -l <calls)" -eq 5
for length in 66575 66576 66577 412159 412160 412161; do
    test "$(wc -c <"fuzz/corpus/verify_wire/size-$length")" -eq "$length"
done
grep -F 'fuzz run verify_wire ' calls | grep -Fq -- '-max_len=412161'
if FAIL_TARGET=verify_wire bash fuzz/run.sh 1 >log; then
    echo 'target failure went unnoticed' >&2
    exit 1
fi
echo 'Runner budget, corpus and exit-code checks passed.'
