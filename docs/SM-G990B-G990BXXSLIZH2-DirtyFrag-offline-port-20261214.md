# SM-G990B DirtyFrag offline port (2026-12-14)

## Target and scope

- Device: Samsung Galaxy S21 FE `SM-G990B` (`r9q`).
- Firmware: `G990BXXSLIZH2`, Android 16 / API 36.
- Kernel release: `5.4.289-qgki-32192773-abG990BXXSLIZH2`.
- Work performed: source/config review, target module build, local RMG Next
  integration/build, two earlier Device-tier runs, one later root-disabled V79
  diagnostic run, and post-run checks.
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
2. The first handoff build used an AArch64 `adrp`/`add` relocation to the
   exported `sprint_symbol` symbol as its scan anchor. The later bug report
   showed that this resolves to `sprint_symbol.cfi_jt`, a four-byte Clang CFI
   jump-table entry, not the function body. The follow-up helper now recognizes
   that entry, decodes its AArch64 `B` immediate, and verifies the destination
   with `sprint_symbol()` before looking up the target symbol. The recovered
   kernel ELF places
   `kallsyms_lookup_name` at `ffffffc0103e1cd8` and the `sprint_symbol` body at
   `ffffffc0103e277c`, a distance of `0xaa4` bytes.
3. Only `dirtyfrag_init()` disables Clang CFI instrumentation because it
   calls the dynamically found `kallsyms_lookup_name` pointer without a CFI
   type-compatible declaration. The rest of the module retains CFI.

The embedded module is routed only when `uname().release` exactly equals the
SLIZH2 release string. Other Linux 5.4 releases are rejected by this module
selector, preventing accidental reuse on another device. RMG Next's separate
DFR path now performs this version/module preflight before its first
page-cache write.

## Build verification

This is the initial diagnostic build used for the 20:37 phone attempt; its
CFI-anchor rejection is documented below.

The module was built against the target `.config` and `Module.symvers` from
the Samsung SLIZH2 source package. The build toolchain was Ubuntu Clang 21;
the target kernel was built with Clang 11, so this is not a byte-for-byte
toolchain reproduction. Preparation emitted Samsung's benign
`secgetspf: No such file` warning. External module build and modpost completed
without unresolved-symbol or CRC errors.

The revised `dirtyfrag-android16-5.4.ko` is 13,952 bytes, AArch64
relocatable, and has this exact vermagic:

```text
5.4.289-qgki-32192773-abG990BXXSLIZH2 SMP preempt mod_unload modversions aarch64
```

Its SHA-256 is
`CB9B6D472BD89AD120FC4884CBEE41308787B89769DC45B172ADD9378A9D5117`.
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

RMG Next's debug APK build succeeded with `:app:assembleDebug` and
`:dfr:assembleDebug`. The app APK contains the exact 13,952-byte module in
`lib/arm64-v8a/libdfroot.so`; the staged DFR APK contains it in
`lib/arm64-v8a/libexp.so`. The APK embeds were checked against the built
module; the tests were not run.

| Artifact | SHA-256 |
| --- | --- |
| `app/build/outputs/apk/debug/app-debug.apk` | `E07DD467A4A5E8487C566E8AD2CF511DFFE521C01394F397AEC118C1A5D632E0` |
| `dfr/build/outputs/apk/debug/dfr-debug.apk` | `32D5DB875425AEE77F7D68AE1517776439768DEB836F7245E17310CF8194463B` |

The build emitted existing C/C++ and Kotlin warnings in the DFR and app
sources; no build error remained. The DFR debug APK was not confirmed
installed. A later read-only pull verified that the installed app APK matches
the app debug APK byte-for-byte; see the revised handoff section below.

## On-device diagnostic runs

### Earlier 8-second success label (20:02)

The saved record `9b1d2717-993d-442f-ad83-f324aaa6ac6a` says “Succeeded” and
“Rooted in 8 s.” That duration is plausible: the user reports 6–10 seconds on
an S25 and expects the slower S21 to take 8–15 seconds or longer. Duration
alone does not establish whether this run succeeded. The available native log
for this S21 record says the chain's five-second handoff wait expired without
`/dev/dfm0` or `/dev/dfm1`, and the log has no positive root reading. The old
verdict logic treated return code 2 as reaching the daemon, which explains how
the success card could appear without that evidence. Treat the saved success
label as unverified and likely misclassified; it does not prove that an
8-second root is impossible. The history record is retained for comparison.

### Fresh-boot diagnostic run (20:37–20:39)

After a full reboot, the app was in a clean boot state. Before this run, the
cached P0 offset was cleared in RMG Next **Settings → System → Trash**; the
panel was reopened and showed “Nothing cached.” The historical run records
were left intact. The run used RMG Next `0.13+local.7e54c39` (`30050143`),
KernelSU, and the exact **Device** tier for “Galaxy S21 FE 5G (SM-G990B) |
Kernel 5.4.289.” No KernelSU modules were installed. The run record is
`58b24af5-1b07-4521-be7e-bf2879f42b8c`.

RMG verified and staged the 4,849,960-byte KernelSU service, then reported
patching `crash_dump64`, the 13,952-byte `libstagefrighthw.so` payload, and
the `libc++.so` shellcode and trampoline. It reached
`libc++: mutex acquired, loading custom module`, then printed
`***FAILED***: check logs`. It restored the trampoline and shellcode and
dropped the cache. The native monitor's five-second wait expired without
either `/dev/dfm0` or `/dev/dfm1`.

The revised helper's `/data/local/tmp/dfroot-ksud-started` marker and
`/data/local/tmp/dfroot-ksud.log` were both absent after the run. This does
not tell us whether module initialization never began, the usermode helper
did not start, or the helper failed before it could create its diagnostic
files. No readable kernel log was available to distinguish those cases.
`/data/local/tmp/.ksud-stage` existed, but its 4,849,960-byte file timestamp
was 2026-12-13 23:36 +01:00, before this attempt; it is stale residue, not
evidence that this run copied the daemon.
The helper source clears the verified SELinux enforcing byte immediately
before it invokes the usermode helper, but `getenforce` still returned
`Enforcing` afterward. Along with the missing start marker and unchanged
stage-file time, this is consistent with the helper not reaching that point;
without kernel logs it is not proof of where execution stopped.
RMG waited its full 120-second root-confirmation window and recorded a
failure at the kernel-exploit step, rather than repeating the earlier
unverified success label.

![RMG Next result after the fresh-boot run](screenshots/SM-G990B-G990BXXSLIZH2-DirtyFrag-RMG-result-20261214.png)

![Earlier success card without positive handoff evidence](screenshots/SM-G990B-G990BXXSLIZH2-DirtyFrag-prior-8s-success-card-20261214.png)

![KernelSU Manager after the fresh-boot run](screenshots/SM-G990B-G990BXXSLIZH2-DirtyFrag-KSU-manager-20261214.png)

Post-run shell checks found no `/dev/ksu`, `/dev/dfm0`, `/dev/dfm1`, or
`/system/bin/su`; `/sys/module/kernelsu` and `/sys/module/ksu` were absent,
and `/proc/modules` had no KernelSU entry. `getenforce` still reported
`Enforcing`. RMG Home showed “Not installed” and “KernelSU — Not loaded.”
KernelSU Manager v3.3.0 (32601-2) showed “Not supported” for the exact
5.4.289 kernel.

## Handoff boundary from source and live properties

The `libc++: mutex acquired, loading custom module` line corresponds to the
native `/dev/df` marker. It shows the trigger reached its custom-module launch
path. The Android bug report captured the kernel line below for the same
attempt:

```text
[   63.556219] [3: insmod:13741] dirtyfrag: sprint_symbol anchor check failed (sprint_symbol.cfi_jt+0x0/0x4)
```

This confirms `insmod` entered `dirtyfrag_init()`. Its initial self-check
resolved the exported `sprint_symbol` address to the four-byte Clang CFI
jump-table entry `sprint_symbol.cfi_jt`, while the code required the function
body's exact symbol name. The module returned `-ENODEV` there, before scanning
for `kallsyms_lookup_name`, registering either kprobe, clearing SELinux
enforcement, or calling the usermode helper. That precisely explains the
absent helper marker/log, unchanged staged daemon, missing KSU paths, and
KernelSU Manager's “Not supported” state in this attempt. This is the first
confirmed fault in the S21 rooting path.

The exact target kernel config has `CONFIG_MODULES=y`,
`CONFIG_MODULE_SIG` unset, `CONFIG_CFI_CLANG=y`,
`CONFIG_CFI_CLANG_SHADOW=y`, `CONFIG_STATIC_USERMODEHELPER=y`, and
`CONFIG_SECURITY_DEFEX=y`. The module-signature check is not the failure here:
the bug report proves module initialization reached our code. The kernel's
static helper path is
`/system/bin/umh/usermode-helper-replica`, which was absent on the phone, but
the port explicitly changes `subprocess_info.path` to `/system/bin/sh` before
calling `call_usermodehelper_exec()`. The missing replica path did not block
this attempt because execution stopped earlier.

Samsung DEFEX remains a later handoff gate. The target DEFEX Makefile sets
`UMH_RESTRICTION_ENABLE=true` and `OEM_UNLOCK_DEPENDENCY=true`. Its
`task_defex_user_exec()` allows the helper immediately when
`boot_state_unlocked` is true; otherwise it checks the DEFEX rules and can
deny the path. A read-only ADB property snapshot from this connected phone
reported `ro.boot.verifiedbootstate=green`,
`ro.boot.flash.locked=1`, `ro.boot.vbmeta.device_state=locked`, and
`ro.boot.warranty_bit=0`. These properties report the S21 bootloader as
locked. The port tries to skip `task_defex_user_exec()` with a kprobe, but
this attempt failed before registering it. After the CFI-anchor fix, probe
registration and the helper launch will be the next gates to inspect.

The target `call_usermodehelper_exec()` calls DEFEX before queueing work. Its
DEFEX-denial branch jumps out while the return value is still zero, so a zero
return by itself would not prove that the shell launched if the kprobe did not
bypass the check. The follow-up helper writes both probe return codes as its
first transcript entry after the shell starts; failed kprobe registrations are
also logged by the module. The next run should correlate those entries with
the CFI-resolution line and the start marker.

The S21's expected 8–15+ second duration is plausible, but timing was not the
cause of this attempt's failure: the module explicitly rejected the CFI
jump-table anchor before it reached the helper.

The RMG run log labels the route “no helper, no Shizuku, no temporary root.”
The saved run metadata nevertheless has `usedShizuku=true`; that flag does
not match the flow's own description and should not be used as evidence that
Shizuku participated. A separate earlier Manager logcat event at 17:52 showed
`libksud.so debug su` killed by Android seccomp on arm64 syscall 142
(`reboot`); that clue concerns the Manager control path and does not explain
this run's missing helper marker. No partition flash occurred.

## CFI anchor fix build and install

The follow-up module now accepts either a direct `sprint_symbol` body address
or the target's four-byte `sprint_symbol.cfi_jt` entry. For the CFI entry it
decodes the AArch64 unconditional-branch immediate and verifies the target
resolves back to the exact `sprint_symbol` body before scanning for
`kallsyms_lookup_name`.

The rebuilt module is 12,696 bytes with SHA-256
`1E0CC36A3FC623CDA90C5BD6F19D816AF1AE792A696A14565EBFF832B68CE1A8` and the
same exact SLIZH2 vermagic. The RMG Next app and DFR APK builds both succeeded.
The app debug APK SHA-256 is
`A9BA915D6EEFAA333530908EE73731EED5022110D743D46057C67E1FD9EEA9C2`; the DFR
debug APK SHA-256 is
`7A5EBCB65EE3FB0F32C58D636519B90ED5638DE532F34E5205BDB1A1B507A0C0`.
Binary checks confirmed that each APK embeds the exact new module bytes in
`lib/arm64-v8a/libdfroot.so` and `lib/arm64-v8a/libexp.so` respectively.

The updated app APK was installed with `adb install -r`; Package Manager
reports `0.13+local.7e54c39` (`versionCode=30054916`), and the installed
`base.apk` SHA-256 matches the app debug APK. The DFR APK was built but not
installed. A later V79 diagnostic did not reach the helper/module handoff, so
this fix has not yet been validated on the phone. Gradle completed with
existing C/C++ and Kotlin warnings. The module build reported
`llvm-nm: not found` but completed LTO, MODPOST, and linking without
unresolved symbols or CRC errors; no tests were run.

## Follow-up V79 diagnostic after the CFI fix install (22:00–22:03)

After an ADB reboot, Android reported `sys.boot_completed=1` on the expected
SLIZH2 fingerprint. I started one RMG Next **Device**-tier run with record ID
`a7a17fa3-2249-4956-9f88-70d95a614e73`. The app was set to Shizuku transport,
KernelSU, and the exact `r9q-G990BXXSLIZH2` profile. The run record identifies
the local payload as `rmg-v79-cache-marker-root-disabled.so`. The phone's
stored `files/local-payload/local-exploit.so` was 197,168 bytes with
SHA-256 `0dd8e27f2c195313414b554dea75554c72efe1c73c77c239cfc06f087be2c88f`,
matching the V79 diagnostic artifact in the Payloads repository.

This was a root-disabled V79 diagnostic, not a run of the built-in
`sprint_symbol` helper-module handoff. The V79 build stops before physical
read/write, Android root, and KernelSU loading. It therefore could not verify
the newly installed `sprint_symbol.cfi_jt` resolver.

The run lasted 214.3 seconds and failed at `Running kernel exploit` with
payload code 255. Its log shows one outer exploit attempt and two readiness
route attempts:

```text
[*] readiness-cow walk attempt=1/3 calls=0 success=0
[*] readiness-cow cfi miss attempt=1/3 step=33 errno=0
[*] readiness-cow walk attempt=2/3 calls=1 success=1
[*] fops probe: open fd=10 errno=0
[*] cfi write ret=-1 errno=22
[*] readiness-cow route done calls=1 success=1 step=1 errno=22
[+] pipe-physrw-summary ... done=0 root=0 kaslr=1
[-] exploit attempt=1/1 failed status=1
RMG backing keeper started; reboot releases retained pages
```

The second route reached the V79 CFI write stage, but the write failed with
`EINVAL`; pipe physical read/write and root remained false. This `cfi write`
is the payload's attempted configfs/ashmem write primitive. It is separate
from the Clang CFI jump-table resolution in `dirtyfrag_init()`. The record
contains no helper-start or module-init line. Post-run checks found no
`dfroot-ksud-started`, `dfroot-ksud.log`, `/dev/dfm0`, `/dev/dfm1`,
`/dev/ksu`, `/sys/module/kernelsu`, `/sys/module/ksu`, or `/system/bin/su`;
SELinux remained `Enforcing`.

The V79 code uses the PI-futex route. Its log includes
`CMP_REQUEUE_PI ret=-1 errno=35 (EDEADLK=35)`, so do not repeat this artifact
unchanged. After recording the run, I rebooted as the payload requested to
release retained pages. ADB then reported `boot_completed=1`,
`sys.boot.reason=reboot,shell`, and the expected firmware fingerprint. The
reboot was clean; this run did not panic. No partition was flashed.

## Revised helper handoff and result contract

At the time of the fresh-boot run, the installed app APK was pulled read-only.
Its SHA-256 matches the debug APK above:
`E07DD467A4A5E8487C566E8AD2CF511DFFE521C01394F397AEC118C1A5D632E0`.
The embedded `lib/arm64-v8a/libdfroot.so` contains the exact 13,952-byte
module whose SHA-256 is
`CB9B6D472BD89AD120FC4884CBEE41308787B89769DC45B172ADD9378A9D5117`.

This module revision implements the native loader's handoff contract:
`package_name` is a validated module parameter; the helper copies and
chmods the staged `ksud`, invokes `late-load --package-name`, records
DEFEX-probe results in `dfroot-ksud.log`, and writes `/dev/dfm0` on a
successful return or `/dev/dfm1` on an error. It also creates
`dfroot-ksud-started` immediately before those steps. The build script checks
that the expected diagnostic and handoff strings are present. This corrects
the source/artifact mismatch noted for the earlier 9,272-byte build, but the
current live attempt still did not observe the new marker, log, or result
markers. The handoff is therefore implemented in the artifact, not proven
to execute on this phone.

RMG Next's verdict logic now treats only code 0 (the positive `/dev/dfm0`
marker) as “chain reached the daemon.” Code 2 is explicitly the five-second
handoff timeout, and the 20:37 run was correctly recorded as failed. The
updated `UniversalVerdictTest.kt` was not run; the debug APK build and the
on-device behavior were checked.

The target kernel log identified the earlier module-init failure, and the
corrected APK is installed. The later V79 diagnostic stopped before the
module handoff, so it did not test that fix. Do not repeat V79 unchanged; the
current blocker is its earlier CFI write failure and PI-futex route. Continue
with offline source review of the ashmem/configfs write path and the waiter
invariant risk. A future phone run should use a reviewed candidate that can
reach the helper safely; only then can its CFI-resolution line, DEFEX kprobe,
and helper marker validate the module fix. KernelSU source references
for the separate manager
handshake remain [`ksucalls.rs`](https://github.com/tiann/KernelSU/blob/b0bc817b4e966aa6aa830834eaf6ef765d821d40/userspace/ksud/src/ksucalls.rs#L32-L45)
and [`setuid_hook.c`](https://github.com/tiann/KernelSU/blob/b0bc817b4e966aa6aa830834eaf6ef765d821d40/kernel/hook/setuid_hook.c#L25-L46).

Evidence: [shellcode parameter and `insmod` call](../app/src/main/cpp/dfroot/libcxx.S),
[marker monitor](../app/src/main/cpp/dfroot/exp.c), and
[target helper source](../dirtyfrag-lkm/dirtyfrag.c). The upstream Linux 5.4
module-loader behavior for unknown parameters is visible in
[`unknown_module_param_cb()` and `parse_args()`](https://github.com/torvalds/linux/blob/v5.4/kernel/module.c#L3528-L3544)
and the following `do_init_module()` path
([source](https://github.com/torvalds/linux/blob/v5.4/kernel/module.c#L3659-L3687)).

## Offline symbol-lookup bound review (2026-12-14)

The earlier helper used an unlogged four-byte scan up to 4 MiB below
`sprint_symbol`, followed by another scan up to 4 MiB above it. That allowed
as many as 2,097,152 `sprint_symbol()` calls if the name was not found. The
last live kernel-log line only proves that the helper resolved the CFI entry
to the `sprint_symbol` body; it does not prove whether the following lookup
validated or completed.

I checked the recovered SLIZH2 kernel ELF directly. Its SHA-256 is
`AC26E724175922F9C893685927D5D866C42DA2FB0F4A8C9F601E84FF76C642DB`. Its
symbol values are:

```text
ffffffc0103e1cd8 T kallsyms_lookup_name
ffffffc0103e277c T sprint_symbol
ffffffc0117b5010 t sprint_symbol.cfi_jt
```

The live log recorded
`sprint_symbol.cfi_jt ffffffc011875010 -> ffffffc0104a277c`. Both live
addresses are `+0xc0000` from the corresponding recovered-image addresses,
so the relocation does not change their spacing. The runtime candidate for
`kallsyms_lookup_name` is therefore `ffffffc0104a1cd8`, exactly `0xaa4` bytes
(681 aligned four-byte steps) below the runtime `sprint_symbol` body. The
earlier report's `0xaa4` spacing was correct; the apparent discrepancy came
from comparing runtime addresses to the unrelocated recovered-image map.

The target helper now computes only `sprint_symbol - 0xaa4`, asks
`sprint_symbol()` to confirm that exact address names
`kallsyms_lookup_name+0x0`, and fails closed if it does not. This removes the
multi-megabyte fallback and logs the validated candidate. It also logs
successful resolution of `selinux_state` and the usermode-helper symbols so a
future diagnostic can distinguish those init stages. The exact firmware
release gate and target kernel build checks remain in place. This is an
offline source change; it has not been run on the phone.

The revised LKM compiled against the SLIZH2 kernel source/output with Android
NDK r27c Clang 18.0.3. The build script passed the exact release, config,
CRC, source-offset, handoff-string, and vermagic checks. The resulting module
is 18,944 bytes with SHA-256
`f3cb701db4f8dfc66fc934588a4108238ba3ac68b7137a7aa8979515b5cd897a`; both
temporary output copies had the same hash. They were kept outside the repo;
the APKs were not rebuilt and the phone was not touched.
