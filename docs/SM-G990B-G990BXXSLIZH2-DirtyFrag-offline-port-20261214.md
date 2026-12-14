# SM-G990B DirtyFrag offline port (2026-12-14)

## Target and scope

- Device: Samsung Galaxy S21 FE `SM-G990B` (`r9q`).
- Firmware: `G990BXXSLIZH2`, Android 16 / API 36.
- Kernel release: `5.4.289-qgki-32192773-abG990BXXSLIZH2`.
- Work performed: source/config review, target module build, and local RMG Next integration/build.
- No exploit trigger, kernel-module load, root action, or flash was attempted on the phone.

## Applicability evidence

The target config enables `CONFIG_XFRM_USER`, `CONFIG_INET_ESP`, and
`CONFIG_INET6_ESP`; `CONFIG_AF_RXRPC` is disabled. The baseline Samsung
5.4.289 tree contains the legacy socket splice path used by this RMG Next
DFR code: `splice(pipe → UDP socket)` dispatches through
`generic_splice_sendpage()` / `pipe_to_sendpage()` to `udp_sendpage()` and
`ip_append_page()`. The IPv4/IPv6 ESP receive paths also have the no-COW fast
path for uncloned skbs without a frag list. The inspected files do not mark
these shared pipe/page-cache frags with `SKBFL_SHARED_FRAG`, and the SLIZH2
source overlay does not replace those files. That is a strong source-level
match for the affected behavior in CVE-2026-43284.

There is an important PoC distinction: the upstream V4bel PoC is reported to
depend on newer `MSG_SPLICE_PAGES` behavior and is considered inapplicable to
pre-6.5 kernels. RMG Next uses the hardened DFRoot-style chain with a
`crash_dump64`/`splicehelper` bridge; public research reports a user-observed
success for that fork on one different Samsung 5.4.274 build, scoped as
experimental rather than maintainer verified. That report supports checking
this fork on 5.4; it does not prove this SM-G990B build works. See the
[5.4 research report](https://github.com/Jean7z/temporary-root-samsung-5.4-research)
and the [public issue describing the distinction](https://github.com/fynks/awesome-temporary-root/issues/42).

The target config has `CONFIG_USER_NS` disabled, so an ordinary app cannot
obtain `CAP_NET_ADMIN` through a new user namespace. RMG Next's `StageHop`
source is designed to run the DFR receiver in Android `network_stack`, which
has `CAP_NET_ADMIN` and the `netlink_xfrm_socket` permission needed to create
the XFRM state. The StageHop path and the exploit itself have not been
verified on this phone. The original RMG Next code rejected this release
before the first page-cache write because 5.4 was outside its supported
kernel map and the Samsung release string has no `android<N>` token.

The [Linux CVE-2026-43284 announcement](https://kernel.googlesource.com/pub/scm/linux/security/vulns/%2B/refs/heads/master/cve/published/2026/CVE-2026-43284.mbox)
describes the ESP shared-fragment correction and affected source files. The
upstream exploit project is [V4bel/dirtyfrag](https://github.com/V4bel/dirtyfrag).

## Target module changes

The target helper in `dirtyfrag-lkm/dirtyfrag.c` differs from the generic
helper in three target-specific ways:

1. `selinux_state` stores `disabled` at byte 0 and `enforcing` at byte 1 in
   this Samsung source/config, so the target build writes offset 1. The
   offset is selected only when `CONFIG_SEC_R9Q_PROJECT` is set and the build
   also has `CONFIG_MACH_R9Q_EUR_OPENX` and
   `CONFIG_SECURITY_SELINUX_DEVELOP`.
2. The `sprint_symbol` scan anchor is made with an AArch64 `adrp`/`add`
   relocation to the exported kernel symbol. This avoids anchoring the scan
   to a module-local CFI jump-table thunk. The target symbol map places
   `kallsyms_lookup_name` at `ffffffc0103e1cd8` and `sprint_symbol` at
   `ffffffc0103e277c`, a distance of `0xaa4` bytes.
3. Only `dirtyfrag_init()` disables Clang CFI instrumentation because it
   calls the dynamically found `kallsyms_lookup_name` pointer and this kernel
   does not expose a matching CFI jump-table alias. The rest of the module
   retains CFI.

The embedded module is routed only when `uname().release` exactly equals the
SLIZH2 release string. Other Linux 5.4 releases are rejected by this module
selector, preventing accidental reuse on another device. RMG Next's separate
DFR path now performs this version/module preflight before its first
page-cache write.

## Build verification

The module was built against the target `.config` and `Module.symvers` from
the Samsung SLIZH2 source package. The build toolchain was Ubuntu Clang 21;
the target kernel was built with Clang 11, so this is not a byte-for-byte
toolchain reproduction. Preparation emitted Samsung's benign
`secgetspf: No such file` warning. External module build and modpost completed
without unresolved-symbol or CRC errors.

The resulting `dirtyfrag-android16-5.4.ko` is 9,272 bytes, AArch64
relocatable, and has this exact vermagic:

```text
5.4.289-qgki-32192773-abG990BXXSLIZH2 SMP preempt mod_unload modversions aarch64
```

Its SHA-256 is
`64196f0976ae7c8b7f9fe40abdbb6b237b79649ebb6ff1c65bc8a635fbfe01e1`.
The five relevant target CRCs in `Module.symvers` match the generated module:

| Symbol | Target CRC |
| --- | --- |
| `module_layout` | `0xd7250e17` |
| `__stack_chk_fail` | `0xf0fdf6cb` |
| `memset` | `0xdcb764ad` |
| `printk` | `0xc5850110` |
| `sprint_symbol` | `0x661601de` |

The reproducible build entry point is
`dirtyfrag-lkm/build-r9q-g990b-lizh2.sh`. It checks the kernel release,
required config options, symbol CRCs, and resulting module vermagic before
staging the artifact in both native code paths. A fresh run of that script
reproduced the same SHA-256 in both output locations.

RMG Next's debug APK build also succeeded with `:app:assembleDebug` (81 Gradle
tasks). The app APK contains the exact 9,272-byte module embedded in
`lib/arm64-v8a/libdfroot.so`; the staged DFR APK contains it in
`lib/arm64-v8a/libexp.so`.

| Artifact | SHA-256 |
| --- | --- |
| `app/build/outputs/apk/debug/app-debug.apk` | `de13271fc8024c2ab41034f2b2c8c321f414baff6ae1cd28f50be8b437f5d7f4` |
| `dfr/build/outputs/apk/debug/dfr-debug.apk` | `62ae7b1a61c6cdfe7154772f89e26106bf7ab86fe576da25c0b279f83b877ec4` |

The build emitted existing C/C++ and Kotlin warnings in the DFR and app
sources; no build error remained. These are debug artifacts and were not
installed.

## Remaining validation

The offline result establishes source applicability and module ABI
compatibility inputs, not successful exploitation or successful module
initialization on the phone. No `insmod`, SELinux change, `/dev/ksu` creation,
or KernelSU Manager status has been observed from this build. When the phone
is available, the next validation should be one RMG Next **Device-tier**
attempt with diagnostics and module loading enabled, followed by checking the
KernelSU Manager and `/dev/ksu`. Stop if the app reports an unsupported
release or if the phone becomes unstable. No partition flashing is part of
this path.
