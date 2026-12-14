# SM-G990B DirtyFrag offline port (2026-12-14)

## Target and scope

- Device: Samsung Galaxy S21 FE `SM-G990B` (`r9q`).
- Firmware: `G990BXXSLIZH2`, Android 16 / API 36.
- Kernel release: `5.4.289-qgki-32192773-abG990BXXSLIZH2`.
- Work performed: source/config review, target module build, local RMG Next
  integration/build, one live Device-tier diagnostic run, and post-run checks.
- No partition flash occurred. The live run did not confirm a persistent
  KernelSU installation or active root.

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
the XFRM state. The StageHop path and a successful exploit outcome remain
unverified. The original RMG Next code rejected this release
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
sources; no build error remained. The DFR debug APK was not confirmed
installed. A later read-only pull verified that the installed app APK matches
the app debug APK byte-for-byte; see the installed-artifact audit below.

## On-device diagnostic run

One run was performed on 2026-12-14 using RMG Next `0.13+local.af081c2`
(`30038310`), the exact **Device** payload tier, and KernelSU/module loading
enabled; no KernelSU modules were installed. RMG verified and staged the
4,849,960-byte KernelSU service, reported patching `crash_dump64`,
`libstagefrighthw.so`, and `libc++.so`, then reached
`libc++: mutex acquired, loading custom module`. The run log labels this route
“no helper, no Shizuku, no temporary root”; the stored `shizuku_mode=true`
preference did not mean Shizuku participated in this DirtyFrag path.

The native monitor printed `***FAILED***: check logs`, restored the patched
trampoline and shellcode, and dropped the cache. In the inspected RMG Next
source, this generic message means neither `/dev/dfm0` (success) nor
`/dev/dfm1` (explicit daemon error) appeared within the five-second monitor
window. It does not identify which exploit or module-init step failed. See
the [marker handling in RMG Next](https://github.com/Ryujin9610/Root-My-Galaxy-Next/blob/codex/r9q-dirtyfrag-5.4/app/src/main/cpp/dfroot/exp.c#L596-L619).
RMG then waited up to 120 seconds for independent root confirmation and
found none.

![RMG Next DirtyFrag result](screenshots/SM-G990B-G990BXXSLIZH2-DirtyFrag-RMG-result-20261214.png)

![KernelSU Manager after the run](screenshots/SM-G990B-G990BXXSLIZH2-DirtyFrag-KSU-manager-20261214.png)

Shell-visible post-run checks found no `/dev/ksu`, no `/system/bin/su`, no
KernelSU entry in `/proc/modules`, and no `/sys/module/kernelsu` or
`/sys/module/ksu` entry. The shell could not read `/data/adb/ksud`. KernelSU
Manager v3.3.0 showed “Not supported” for this non-GKI 5.4 kernel.

Manager logcat provides a separate control-path clue. At 17:52,
`libksud.so debug su` ran under app UID `10152` and was killed by Android
seccomp when it issued arm64 syscall 142 (`reboot`). In the inspected
KernelSU source, `ksud` uses `SYS_reboot` with install-magic arguments to
request a driver file descriptor, while the manager-UID hook arranges for
that syscall to pass the app seccomp filter. The denial shows that the
exception was not in effect for this Manager process at that time. This is
consistent with the KSU manager hook being unavailable or not recognizing
this UID, but it does not identify why the DirtyFrag chain failed. A separate
process named `me.weishu.kernelsu:root:0` had app UID `10152` and crashed
because Android rejected a writable `main.jar`; its process name is not
evidence of root.

RMG reported page-cache patch writes, but the run does not confirm a
successful exploit, helper-module initialization, or active KernelSU driver.
The next useful work is source/log analysis of the trigger-to-initializer
transition and the manager handshake. Repeating the attempt before that
distinction is clearer would not add much evidence. No partition flashing is
part of this path.

KernelSU source references: [`ksucalls.rs`](https://github.com/tiann/KernelSU/blob/b0bc817b4e966aa6aa830834eaf6ef765d821d40/userspace/ksud/src/ksucalls.rs#L32-L45)
and [`setuid_hook.c`](https://github.com/tiann/KernelSU/blob/b0bc817b4e966aa6aa830834eaf6ef765d821d40/kernel/hook/setuid_hook.c#L25-L46).

## Installed APK to helper-module handoff audit

After the run, the installed `dev.rushiranpise.rmgnext` `base.apk` was pulled
read-only and inspected. Its SHA-256 is
`de13271fc8024c2ab41034f2b2c8c321f414baff6ae1cd28f50be8b437f5d7f4`, matching
the debug APK recorded above. The APK's `lib/arm64-v8a/libdfroot.so` contains
the exact 9,272-byte target module, SHA-256
`64196f0976ae7c8b7f9fe40abdbb6b237b79649ebb6ff1c65bc8a635fbfe01e1`.
This verifies which native module was in the build used for the diagnostic.

The native shellcode passes `package_name=<manager>` to `/vendor/bin/insmod`
and the monitor waits for `/dev/dfm0` (success) or `/dev/dfm1` (daemon error).
The embedded module does not declare a `package_name` parameter and has no
`ksud`, `late-load`, or `dfm0`/`dfm1` implementation. Its source only attempts
to locate `selinux_state`, clear the enforcing byte, log
“Successfully set selinux permissive,” and return `-E2BIG` from init. The
module therefore does not implement the KernelSU daemon handoff or the result
protocol expected by this native loader.

The upstream Linux 5.4 module loader treats an unknown module argument as a
warning and continues to module initialization; `package_name` being unknown
does not by itself explain a rejected insertion. If the Samsung kernel keeps
this behavior, the helper's init can still run, but it has no code to start
`ksud` or create the markers, so the native monitor will time out. This is a
source-level integration mismatch, not proof that the DirtyFrag page-cache
trigger itself succeeded. The available run did not capture kernel logs that
would prove whether `dirtyfrag_init()` executed.

Evidence: [shellcode parameter and `insmod` call](../app/src/main/cpp/dfroot/libcxx.S),
[marker monitor](../app/src/main/cpp/dfroot/exp.c), and
[target helper source](../dirtyfrag-lkm/dirtyfrag.c). The upstream 5.4
behavior is visible in [`unknown_module_param_cb()` and the `parse_args()`
call](https://github.com/torvalds/linux/blob/v5.4/kernel/module.c#L3528-L3544)
and its following loader path through `do_init_module()`
([source](https://github.com/torvalds/linux/blob/v5.4/kernel/module.c#L3659-L3687)).

The next code change should make the helper and native loader agree on one
handoff contract, then verify the revised APK offline for the parameter,
daemon invocation, and marker behavior before another on-device run. The
current APK should not be used for another attempt; the separate Manager
seccomp issue becomes relevant only after this handoff is corrected.
