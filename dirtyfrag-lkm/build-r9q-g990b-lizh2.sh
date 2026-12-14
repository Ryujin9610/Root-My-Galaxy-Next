#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 KERNEL_SRC KERNEL_OUT APP_KO DFR_KO" >&2
    echo "Builds the exact SM-G990B SLIZH2 DirtyFrag module offline." >&2
}

if [[ $# -ne 4 ]]; then
    usage
    exit 2
fi

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_SRC="$(realpath "$1")"
KERNEL_OUT="$(realpath "$2")"
APP_KO="$(realpath -m "$3")"
DFR_KO="$(realpath -m "$4")"
EXPECTED_RELEASE='5.4.289-qgki-32192773-abG990BXXSLIZH2'
LLVM_OBJCOPY="${LLVM_OBJCOPY:-llvm-objcopy}"
CROSS_COMPILE="${CROSS_COMPILE:-aarch64-linux-gnu-}"

if [[ "$APP_KO" == "$DFR_KO" ]]; then
    echo "APP_KO and DFR_KO must be different paths" >&2
    exit 2
fi
for path in "$KERNEL_SRC/Makefile" "$KERNEL_OUT/.config" "$KERNEL_OUT/Module.symvers"; do
    if [[ ! -f "$path" ]]; then
        echo "Required kernel build input is missing: $path" >&2
        exit 1
    fi
done

kernel_release="$(make -s -C "$KERNEL_SRC" O="$KERNEL_OUT" ARCH=arm64 LLVM=1 kernelrelease 2>/dev/null | tail -n 1)"
if [[ "$kernel_release" != "$EXPECTED_RELEASE" ]]; then
    echo "Unexpected kernel release: $kernel_release" >&2
    echo "Expected: $EXPECTED_RELEASE" >&2
    exit 1
fi

for option in CONFIG_SEC_R9Q_PROJECT CONFIG_MACH_R9Q_EUR_OPENX \
              CONFIG_SECURITY_SELINUX_DEVELOP CONFIG_KPROBES \
              CONFIG_CFI_CLANG CONFIG_MODVERSIONS; do
    if ! grep -Fxq "$option=y" "$KERNEL_OUT/.config"; then
        echo "Target config is missing $option=y" >&2
        exit 1
    fi
done

check_crc() {
    local symbol="$1" crc="$2"
    if ! awk -v sym="$symbol" -v expected="$crc" \
        '$2 == sym && $1 == expected { found = 1 } END { exit !found }' \
        "$KERNEL_OUT/Module.symvers"; then
        echo "Module.symvers CRC mismatch or missing symbol: $symbol ($crc)" >&2
        exit 1
    fi
}
check_crc module_layout 0xd7250e17
check_crc __stack_chk_fail 0xf0fdf6cb
check_crc memset 0xdcb764ad
check_crc printk 0xc5850110
check_crc sprint_symbol 0x661601de
check_crc param_ops_string 0xad31df69
check_crc register_kprobe 0x3ce77caf
check_crc unregister_kprobe 0xeb3f8466

if ! grep -Eq '^#define[[:space:]]+KALLSYMS_LOOKUP_FROM_SPRINT_SYMBOL[[:space:]]+0xaa4UL$' \
    "$HERE/dirtyfrag.c"; then
    echo "DirtyFrag source does not contain the verified SLIZH2 symbol spacing" >&2
    exit 1
fi

OBJCOPY_PATH="$(command -v "$LLVM_OBJCOPY")"
if ! command -v "${CROSS_COMPILE}elfedit" >/dev/null 2>&1; then
    echo "Missing AArch64 GCC toolchain helper: ${CROSS_COMPILE}elfedit" >&2
    exit 1
fi
export PATH="$(dirname -- "$OBJCOPY_PATH"):$PATH"
echo "Target: $kernel_release"
echo "Compiler: $(clang --version | head -n 1)"
echo "Objcopy: $OBJCOPY_PATH"

BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dirtyfrag-r9q.XXXXXX")"
trap 'rm -rf -- "$BUILD_DIR"' EXIT
cp "$HERE/dirtyfrag.c" "$HERE/Makefile" "$BUILD_DIR/"

make -C "$KERNEL_SRC" O="$KERNEL_OUT" M="$BUILD_DIR" \
    ARCH=arm64 CROSS_COMPILE="$CROSS_COMPILE" LLVM=1 modules

MODULE="$BUILD_DIR/dirtyfrag.ko"
ARTIFACT="$BUILD_DIR/dirtyfrag-android16-5.4.ko"
cp "$MODULE" "$ARTIFACT"
"$OBJCOPY_PATH" --strip-unneeded --remove-section=.comment \
    --remove-section=.llvm_addrsig --remove-section=.note.* "$ARTIFACT"

if ! strings "$ARTIFACT" | grep -Fxq \
    "vermagic=$EXPECTED_RELEASE SMP preempt mod_unload modversions aarch64"; then
    echo "Built module vermagic does not exactly match the target" >&2
    exit 1
fi

for handoff_string in \
    'package_name' \
    '/data/user_de/0/dev.rushiranpise.rmgnext/ksud' \
    '/data/local/tmp/.ksud-stage' \
    '/data/local/tmp/dfroot-ksud.log' \
    '/data/local/tmp/dfroot-ksud-started' \
    'DEFEX probe results' \
    'sprint_symbol.cfi_jt' \
    'resolved sprint_symbol CFI jump table' \
    'SLIZH2 kallsyms candidate check failed' \
    'validated kallsyms_lookup_name' \
    'selinux_state resolved' \
    'usermode-helper symbols resolved' \
    'late-load --package-name' \
    '/dev/dfm0' \
    '/dev/dfm1'; do
    if ! strings "$ARTIFACT" | grep -Fq "$handoff_string"; then
        echo "Built module is missing its handoff string: $handoff_string" >&2
        exit 1
    fi
done

mkdir -p "$(dirname -- "$APP_KO")" "$(dirname -- "$DFR_KO")"
APP_TMP="$APP_KO.tmp.$$"
DFR_TMP="$DFR_KO.tmp.$$"
trap 'rm -rf -- "$BUILD_DIR"; rm -f -- "$APP_TMP" "$DFR_TMP"' EXIT
cp "$ARTIFACT" "$APP_TMP"
cp "$ARTIFACT" "$DFR_TMP"
mv -f -- "$APP_TMP" "$APP_KO"
mv -f -- "$DFR_TMP" "$DFR_KO"

sha256sum "$APP_KO" "$DFR_KO"
echo "Built and staged target module in both RMG Next native paths."
