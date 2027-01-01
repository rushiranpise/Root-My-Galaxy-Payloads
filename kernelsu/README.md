# Samsung KernelSU late-load builds

## Contents

| Version | Patch | State |
| --- | --- | --- |
| `v3.2.5` (`b0bc817b4e966aa6aa830834eaf6ef765d821d40`) | [`patches/KernelSU-v3.2.5-samsung-kdp-rkp-defex.patch`](patches/KernelSU-v3.2.5-samsung-kdp-rkp-defex.patch) | **The published pairs below.** Device-tested across nine profiles. |
| `v3.3.0` (`932014a`) | [`patches/KernelSU-v3.3.0-samsung-kdp-rkp-defex.patch`](patches/KernelSU-v3.3.0-samsung-kdp-rkp-defex.patch) | Rebased, compiling in CI, and built for one target: `android15-6.6_kernelsu-pa3q-S938USQSCCZF9-kdp.ko` and `ksud-pa3q-S938USQSCCZF9-kdp` were the 3.3.0 pair published for testing, and 3.3.2 now serves that target. **Not device-confirmed.** See [`../docs/KERNELSU-3.3.0-UPGRADE.md`](../docs/KERNELSU-3.3.0-UPGRADE.md) before using it - it records the five conflicts and how each was resolved, the `Kernel-SU` → `KernelSU2` dependency migration this upgrade now requires, and what is still owed. |
| `v3.3.1` (`0c0fdb96`) | [`patches/KernelSU-v3.3.1-samsung-kdp-rkp-defex.patch`](patches/KernelSU-v3.3.1-samsung-kdp-rkp-defex.patch) | The v3.3.0 delta carried forward onto v3.3.1, which moved most of the files it touches, so this one went through `tools/rebase_patch.py` rather than an apply: two regions were the two sides' additions and one was a decision - `late_load.rs` now imports `time::Instant`, and this delta drops the manager-restart step that was `process::Command`'s only use. Compiled for all four KMIs by `ksu-build.yml`. **Not device-confirmed.** |
| `v3.3.2` (upstream `fdd2012b`) | [`patches/KernelSU-v3.3.2-samsung-kdp-rkp-defex.patch`](patches/KernelSU-v3.3.2-samsung-kdp-rkp-defex.patch) | Rebased from v3.3.1 onto upstream v3.3.2. The patch applies strictly to a fresh v3.3.2 checkout; the Android 15 6.6 no-patch-text module compiles in the DDK. CI rebuilt and published 23 target pairs, then rebuilt and republished all 23 pairs and the generic daemon with the DEFEX fix; the feed serves `pa3q-S938USQSCCZF9` at this version along with all six KernelSU entries for the CVE-2026-98260 S25 payloads. Its **generic daemon is published** as `ksud-generic-kdp`, which is this feed's `kernelsu` entry at `3.3.2` - the daemon `support/kernelsu-generic.json` offers the DirtyFrag chain. The reported Samsung test loaded the rebuilt payload and Hide SELinux Modification worked; this confirms that test, not every target pair. |
| `v3.3.0` (`3b18216f`), KernelSU-Next | [`patches/KernelSU-Next-v3.3.0-samsung-kdp-rkp-defex.patch`](patches/KernelSU-Next-v3.3.0-samsung-kdp-rkp-defex.patch) | Rebased and built for one target: `android15-6.6_kernelsu-next-pa3q-S938USQSCCZF9-kdp.ko` and `ksud-next-pa3q-S938USQSCCZF9-kdp`, the pair the feed serves as `pa3q-S938USQSCCZF9-ksun330`. **Not device-confirmed.** |
| `v3.4.0` (`1a879d6a`), KernelSU-Next | [`patches/KernelSU-Next-v3.4.0-samsung-kdp-rkp-defex.patch`](patches/KernelSU-Next-v3.4.0-samsung-kdp-rkp-defex.patch) | Rebased and verified against the tag; **not compiled, nothing published.** See [`../docs/KERNELSU-NEXT-3.4.0-UPGRADE.md`](../docs/KERNELSU-NEXT-3.4.0-UPGRADE.md) — the three conflicts and their resolutions, the version that is derived from the tag rather than set by hand, and the readings a device run has to produce. |
| `v3.4.2` (`4c706b59`), KernelSU-Next | [`patches/KernelSU-Next-v3.4.2-samsung-kdp-rkp-defex.patch`](patches/KernelSU-Next-v3.4.2-samsung-kdp-rkp-defex.patch) | Carried onto v3.4.2 by the merge, with nothing to decide: upstream moved five of the files the delta touches, and every file's delta was checked line for line against the v3.4.1 patch. Compiled for all four KMIs by `ksu-build.yml`; its **generic daemon is published** as `ksud-next-generic-kdp` at `3.4.2`, and the fused hiding build as `ksud-next-generic-susfs-android15-6.6` at `3.4.2` - the two rows the DirtyFrag chain offers for this flavour. v3.4.2 also vendors its own `kernel/susfs/` tree, which the KernelSU module does not build; the `ksu-susfs.yml` merge now empties that directory before copying the pin in, because the tag's own `patch_memory.c` stayed behind otherwise and the link found `phys_from_virt` and `ksu_patch_text` twice. Pairs are published for the 17 feed targets still on this version (six moved to v3.5.0); all 17 pairs, the generic daemon and the fused build were rebuilt with the GFP_ATOMIC fix, and it is **not device-confirmed.** |
| `v3.5.0` (`11c5ff88`), KernelSU-Next | [`patches/KernelSU-Next-v3.5.0-samsung-kdp-rkp-defex.patch`](patches/KernelSU-Next-v3.5.0-samsung-kdp-rkp-defex.patch) | Rebased onto v3.5.0, compiled in CI on `android15-6.6`, and published as pairs for the six CVE-2026-98260 S25 targets. Keeps upstream's new `inode_setxattr` LSM hook and adds kprobe fallback routes for it and for the new `sel_read_sidtab_hash_stats` hook, alongside the existing SELinux hide, syscall and patch-memory fallbacks. The feed entries for those six targets serve their v3.5.0 pairs; **not device-confirmed.** See [`../docs/KERNELSU-NEXT-3.5.0-UPGRADE.md`](../docs/KERNELSU-NEXT-3.5.0-UPGRADE.md). |
| `test` (`931f97d6`), KernelSU-Next | [`patches/KernelSU-Next-test-samsung-kdp-rkp-defex.patch`](patches/KernelSU-Next-test-samsung-kdp-rkp-defex.patch) | The line whose tree carries the Samsung delta itself, so this patch is only what that tree gets wrong on hardware: its Samsung reading asks the device tree for a `samsung,` compatible entry, which a Qualcomm-based Galaxy does not have - an SM-S938U1 (`S938USQUCDZIF`) reads `qcom,sun-mtp`, `qcom,sun`, `qcom,sunp-mtp`, `qcom,sunp`, `qcom,mtp` as its whole compatible list while its model node says `Samsung PA3Q PROJECT (board-id,11)` - and its late-load path never arms the AVC-spoof hook. Read as non-Samsung, a module attempts the live text write the guard exists to refuse and then skips the kprobe fallback, which is a boot with the module loaded, no manager ever crowned and no `su` for any app; the manager reads that as not installed. Written against `931f97d6` and has to be re-carried when that branch moves; its **generic daemon is published** as `ksud-next-test-generic-kdp`, the row the DirtyFrag chain offers as KernelSU-Next test. **Not device-confirmed** - the run that found both faults was made without this patch. |
| `v4.2.0-rc2`, ReSukiSU | [`patches/ReSukiSU-v4.2.0-rc2-samsung-kdp-rkp-defex.patch`](patches/ReSukiSU-v4.2.0-rc2-samsung-kdp-rkp-defex.patch) | The third flavour: ReSukiSU is a SukiSU-Ultra fork on KernelSU's lineage. Its own tracepoint mode writes `sys_call_table` through `ksu_patch_text`, which Samsung's RKP refuses, so the same guard the other two carry is applied here. Built for one target: `android15-6.6_kernelsu-rsksu-pa3q-S938USQSCCZF9-kdp.ko` and `ksud-rsksu-pa3q-S938USQSCCZF9-kdp`, the pair the feed serves as `pa3q-S938USQSCCZF9-rsksu420`. **Not device-confirmed.** See [`../docs/RESUKISU-4.2.0-RC2-PORT.md`](../docs/RESUKISU-4.2.0-RC2-PORT.md) — what was ported, what the first compile found, what this flavour does not have (no `avc_spoof`), and why its version is `30700 + commits` rather than `30000 + commits`. |
| `v4.2.0-rc3` (`239e1e88`), ReSukiSU | [`patches/ReSukiSU-v4.2.0-rc3-samsung-kdp-rkp-defex.patch`](patches/ReSukiSU-v4.2.0-rc3-samsung-kdp-rkp-defex.patch) | The rc2 delta carried forward onto rc3; the kernel half is byte-identical and only the two userspace files disagree with upstream's rework of the staged-daemon split. Compiled and published as 23 target pairs plus the generic daemon, rebuilt with the GFP_ATOMIC fix. Upstream later deleted the v4.2.0-rc3 tag, so `source_ref` in ksu-build.yml checks out commit `239e1e88` and restores the tag locally for rebuilds. **Not device-confirmed.** See [`../docs/RESUKISU-4.2.0-RC3-PORT.md`](../docs/RESUKISU-4.2.0-RC3-PORT.md). |

The files in this directory are built from KernelSU `v3.2.5`, commit
`b0bc817b4e966aa6aa830834eaf6ef765d821d40`. They are not interchangeable
between KMIs.

Three flavours are carried - KernelSU, KernelSU-Next and ReSukiSU - and a pair names which one it
belongs to: `ksud-<target>-kdp` is KernelSU, `-next` is KernelSU-Next and `-rsksu` is ReSukiSU. The
kernel half is named `<kmi>_kernelsu<suffix>-<target>-kdp.ko` in every flavour, because all three
load it from their daemon's own asset directory as `<kmi>_kernelsu.ko`; the suffix distinguishes
the published files, not the embedded one. Their version arithmetic differs - KernelSU and
KernelSU-Next count `30000 + commits`, ReSukiSU `30700 + commits` - which is why every check that
reads a version takes the flavour as an input.

## Versioned artifacts

| File | Target | KMI | Purpose |
| --- | --- | --- | --- |
| `android15-6.6_kernelsu-s25u-kdp.ko` | `SM-S938N`, `S938NKSUACZF1` | `android15-6.6` | Standalone reference module from the previously deployed S25U build |
| `ksud-s25u-kdp` | `SM-S938N`, `S938NKSUACZF1` | `android15-6.6` | Late-load binary embedding the 6.6 module |
| `android15-6.6_kernelsu-A566EXXSCCZG6-kdp.ko` | `SM-A566E`, `A566EXXSCCZG6` | `android15-6.6` | Exact A56 module with target `vermagic`, audited for manual relocation; live text patching disabled for Exynos EL2 |
| `ksud-A566EXXSCCZG6-kdp` | Same exact A56 build | `android15-6.6` | Device-tested late-load binary embedding the A56 6.6 no-patch-text module |
| `android15-6.6_kernelsu-A366WVLS3AYG1-kdp.ko` | `SM-A366W`, `A366WVLS3AYG1` | `android15-6.6` | Exact A36 module with target `vermagic`, audited for manual relocation; live text patching disabled for Samsung KDP/RKP |
| `ksud-A366WVLS3AYG1-kdp` | Same exact A36 build | `android15-6.6` | Device-tested late-load binary embedding the exact A36 no-patch-text module |
| `android14-6.1_kernelsu-e3q-S928USQS6DZF2-kdp.ko` | `SM-S928U/SM-S928U1`, `S928USQS6DZF2` | `android14-6.1` | Exact E3Q module with target `vermagic`, audited for manual relocation |
| `ksud-e3q-S928USQS6DZF2-kdp` | Same exact E3Q build | `android14-6.1` | Device-tested late-load binary embedding the E3Q module |
| `android14-6.1_kernelsu-e3q-S928BXXS6DZF2-kdp.ko` | `SM-S928B`, `S928BXXS6DZF2` | `android14-6.1` | Exact S928B no-patch-text module with target `vermagic`, audited for manual relocation |
| `ksud-e3q-S928BXXS6DZF2-kdp` | Same exact S928B build | `android14-6.1` | Late-load binary embedding the S928B no-patch-text module; module-load hardware-tested |
| `android14-6.1_kernelsu-e2s-S926BXXUEDZDR-kdp.ko` | `SM-S926B`, `S926BXXUEDZDR` | `android14-6.1` | Exact E2S no-patch-text module with target `vermagic`, audited for manual relocation |
| `ksud-e2s-S926BXXUEDZDR-kdp` | Same exact E2S build | `android14-6.1` | Device-tested late-load binary embedding the E2S no-patch-text module |
| `android14-6.1_kernelsu-e1s-S921NKSSFDZF3-kdp.ko` | `SM-S921N`, `S921NKSSFDZF3` | `android14-6.1` | Exact S921N no-patch-text module with target `vermagic`, audited for manual relocation |
| `ksud-e1s-S921NKSSFDZF3-kdp` | Same exact S921N build | `android14-6.1` | Device-tested late-load binary embedding the S921N no-patch-text module |
| `android14-6.1_kernelsu-e1s-S921BXXSFDZE1-kdp.ko` | `SM-S921B`, `S921BXXSFDZE1` | `android14-6.1` | Exact E1S no-patch-text module with target `vermagic`, audited for manual relocation |
| `ksud-e1s-S921BXXSFDZE1-kdp` | Same exact E1S build | `android14-6.1` | Device-tested late-load binary embedding the E1S no-patch-text module |
| `android14-6.1_kernelsu-samsung-kdp.ko` | `SM-S721N` `S721NKSSCDZF3`; `SM-S921B` `S921BXXSFDZF2` | `android14-6.1` | Standalone Samsung KDP/RKP/DEFEX module with target `vermagic` |
| `ksud-samsung-android14-6.1-kdp` | Same verified 6.1 targets | `android14-6.1`, `android15-6.6` | Late-load binary carrying **two** KMIs (`android14-6.1_kernelsu.ko` and `android15-6.6_kernelsu.ko`), the same shape as the 5.10 one below |
| `android12-5.10_kernelsu-samsung-kdp.ko` | `SM-A155N` `A155NKSS6BYH1` | `android12-5.10` | Standalone Samsung KDP/RKP/DEFEX module built against the exact A15 kernel |
| `ksud-samsung-android12-5.10-kdp` | `SM-A155N` `A155NKSS6BYH1` | `android12-5.10`, `android14-6.1`, `android15-6.6` | Late-load binary carrying a module for **three** KMIs, not one: its asset table offers `android12-5.10_kernelsu.ko`, `android14-6.1_kernelsu.ko` and `android15-6.6_kernelsu.ko`, and `ksud` picks by the running phone's KMI. This row said "the 5.10 module" until `tools/generic_daemon.py` read the table back out of the binary; that tool's self-test now holds it to this list |
| `android12-5.10_kernelsu-F9360ZCSAIZF1-c12-nolto.ko` | `SM-F9360` `F9360ZCSAIZF1` | `android12-5.10` | Exact Z Fold4 module for auditing; no-LTO clang-12 (stock THIN-LTO function-sections layout panics on load for this kernel), 201-symbol manual relocation, loaded via `init_module` outside `ksud`; device-tested 2026-08-12 and 2026-09-01. A matching `ksud-F9360ZCSAIZF1-kdp` embedding this module is pending |
| `android13-5.15.189_kernelsu-dm2q-S916BXXSAFZG1.ko` | `SM-S916B`, `S916BXXSAFZG1` | `android13-5.15` | Exact-source FZG1 module; RKP syscall-table and live text patching disabled; hardware load untested |
| `ksud-dm2q-S916BXXSAFZG1-kdp` | Same exact S916B build | `android13-5.15` | Kallsyms-aware late-load binary embedding the exact-source FZG1 module; hardware load untested |
| `android13-5.15.189_kernelsu-gts9-X710XXS6EZF1.ko` | `SM-X710`, `X710XXS6EZF1` | `android13-5.15` | Exact-source module with target `vermagic`; RKP syscall-table and live text patching disabled; audited against the recovered X710 vmlinux (200 undefined imports, zero missing, zero CRC mismatches) |
| `ksud-gts9-X710XXS6EZF1-kdp` | Same exact X710 build | `android13-5.15` | Device-tested late-load binary embedding the exact X710 no-patch-text module; KernelSU Manager reports `Working <LKM> [Jailbreak mode]` |
| `android13-5.15.153_kernelsu-dm1q-S911U1UES6DYI3-kdp.ko` | `SM-S911U1`, `S911U1UES6DYI3` | `android13-5.15.153` | Exact DYI3 module with target `vermagic`, audited for manual relocation; no-patch-text build (RKP) with kretprobe fallback hooks |
| `ksud-dm1q-S911U1UES6DYI3-kdp` | Same exact DYI3 build | `android13-5.15.153` | Device-tested late-load binary embedding the exact DYI3 no-patch-text module |
| `android12-5.10_kernelsu-A536EXXSNGZG3-kdp.ko` | `SM-A536E`, `A536EXXSNGZG3` | `android12-5.10` | Device-tested exact A53 module with Samsung KDP/RKP/DEFEX support and live text/table patching disabled |
| `ksud-A536EXXSNGZG3-kdp` | Same exact A53 build | `android12-5.10` | Device-tested late-load binary embedding the exact A53 module |

The standalone `.ko` files are retained for auditing. Root My Galaxy downloads
the corresponding `ksud-*` file because `ksud late-load` loads its embedded
`<kmi>_kernelsu.ko` asset.

The S916B FZG1 pair is built from Samsung's released `SM-S916B_16_Opensource` tree with the live FZG1 config and Android clang `r450784e`. Its zero-length `__versions` section and retained symbol tables are intended for KernelSU's kallsyms-aware manual loader. Audit against the exact recovered FZG1 `vmlinux.elf` found all 200 undefined names. Plain `insmod` is not supported. The target patch [`KernelSU-v3.2.5-dm2q-fzg1.patch`](patches/KernelSU-v3.2.5-dm2q-fzg1.patch) selects the exact FZG1 `enum ucount_type` ABI and hard-stops RKP syscall-table writes; the build also sets `CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT=y`. Use the root helper's guarded `--late-load` operation so the loader's security-domain and stdio transition can complete safely. Module initialization is not yet confirmed on S916B hardware.

The generic 6.1 files remain build-verified only. The E3Q pair is
device-tested and tied to the full S928U DZF2 release string; it must not be replaced
with the generic 6.1 pair. The S928B pair is tied to the full S928B DZF2 release,
uses the no-patch-text Samsung path, is statically audited, and has now been
hardware-tested through module load: the exact `ksud` loaded `kernelsu.ko`,
entered `u:r:ksu:s0`, and survived without a reboot. KernelSU Manager and
Root Checker were then verified: Manager reported `Working <LKM> [Jailbreak
mode]`, version `32525-2`, and one superuser, while Root Checker reported root
access installed. The root remains per-boot because no boot image was
modified; reboot survival is untested.
The E2S pair is tied to the S926B DZDR release,
static-audited, and device-tested: late-load reports version code `32525`, and
the loader runs in `u:r:ksu:s0`. The E1S pair is tied to the S921B DZE1 release,
static-audited against the recovered DZE1 `vmlinux` (202 undefined symbols, zero
missing, zero CRC mismatches, no `stop_machine`), and device-tested: the
no-patch-text module late-loads cleanly and reports KernelSU active. On the same
Exynos 2400 the generic 6.1 module panics in Samsung/Exynos EL2 while attempting
live text patching, so DZE1 uses the no-patch-text build. The A56 CCZG6 pair is
exact-release,
static-audited, and
device-tested. Its first hardware late-load builds panicked in Samsung/Exynos
EL2 while KernelSU tried live text patching; the current A56 build disables
that path, uses the Samsung fallback hooks, loads successfully, and reports
KernelSU version code `32525` for manager compatibility. The A36 AYG1 pair
uses the same fail-closed Samsung path, reports the exact A36 kernel release,
passes the recovered-target symbol audit, and was loaded on hardware with
KernelSU Manager reporting `Working <LKM> [Jailbreak mode]` and version
`32525-2`. The A536E GZG3 5.10 pair was also loaded from the normal Root My
Galaxy app flow; KernelSU Manager reported `Working <LKM> [Jailbreak mode]`
and version `32525-2`. The older A15 5.10 pair remains device-untested. The exact F9360ZCSAIZF1 no-LTO module above is device-tested (full-chain root and KernelSU Manager recognition on hardware, 2026-08-12 and 2026-09-01).

## Why the stock module crashes on Samsung

The original S25U failure was captured in
`ksu_mark_running_process_locked+0x154`: a generic inline `put_cred()` wrote
directly to a KDP-protected credential reference count. Samsung's kernel uses
`kdp_usecount_inc_not_zero()` and `kdp_usecount_dec_and_test()` for those
objects; bypassing that path caused a synchronous external abort.

Three other Samsung-specific conflicts were confirmed during the 6.6 port:

1. RKP rejected KernelSU's write to an unused syscall-table slot. The generic
   code nevertheless treated the dispatcher as installed, which redirected
   marked syscalls to the unchanged `ni_syscall` entry.
2. DEFEX retained its own task credential tuple. A KernelSU UID transition
   without synchronizing that tuple triggered credential violations, while
   Safeplace/Immutable-root killed KSU-domain helpers.
3. Late-load could not write a new `/data/adb/ksud` after the module changed the
   loader's security context. The failed destination remained a zero-byte file.

## Patch contents

[`patches/KernelSU-v3.2.5-samsung-kdp-rkp-defex.patch`](patches/KernelSU-v3.2.5-samsung-kdp-rkp-defex.patch)
contains the complete source delta from the tagged v3.2.5 tree:

- resolve Samsung KDP credential helpers and release protected credentials with
  `kdp_usecount_dec_and_test()` plus `__put_cred()`;
- install KDP credentials through `prepare_ro_creds()` on a root workqueue and
  update the target task with the firmware-native `kdp_assign_pgd()` path;
- synchronize the DEFEX task credential record after every transition that
  installs root credentials - the su escape, the init escape and the adb-root
  escape alike, because a path that skips it leaves DEFEX enforcing against a
  task it still reads as root;
- limit the DEFEX allow path to the current task already in `u:r:ksu:s0`,
  whatever its UID there in the v3.3.2 patch (the others ask for UID 0 too),
  with the wider class - any UID-0 task outside that domain - allowed as well by
  default, because that is what a working Samsung temp root ships; writing 0 to
  `samsung_defex_broad_root` under
  `/sys/module/kernelsu/parameters/` narrows it back to that domain without a
  rebuild, and the wider path logs pid and comm when it fires;
- record a syscall-table hook only if the RKP-protected write succeeds;
- when the dispatcher is unavailable, preserve Manager FD delivery with a
  `__arm64_sys_setresuid` kretprobe that hands the entry point the uid the process
  moved *to* in the position that tree declares for it - the trees disagree, and
  KernelSU and KernelSU-Next take `(old_uid, new_uid)` while ReSukiSU's legacy
  wrapper takes the new uid first - and provide sucompat through address-based
  syscall kprobes without modifying the syscall table;
- mark nested sucompat calls so a handler invoking the original syscall cannot
  recursively enter the same kprobe;
- in v3.2.5, route the four `selinux_hide` hook slots through the pointer write
  first and a kprobe second; in v3.3.2, route five slots, preserving the four
  from v3.2.5 and adding `selinux_inode_setxattr`;
  The v3.3.2 slots are `sel_handle_status_ops.open`, `write_op[SEL_CONTEXT]`,
  `write_op[SEL_ACCESS]`, `selinux_setprocattr`, and `selinux_inode_setxattr`;
  all are protected on KDP/RKP targets, so a kprobe on each original handler is
  the fallback when `ksu_patch_text()` or the LSM slot patch is refused;
- stage `ksud` at `/data/local/tmp/.ksud-stage`, rename it onto the same
  `/data` filesystem before loading the module, then finish labels/assets after
  the module is active.

### The `selinux_hide` fallback

The v3.2.5 patch hides KernelSU's SELinux labels through four hooks. The
v3.3.2 patch preserves those four and redirects five hooks overall:
`sel_handle_status_ops.open` (the fake status page), `write_op[SEL_CONTEXT]`,
`write_op[SEL_ACCESS]` (the context/access oracles), `selinux_setprocattr`, and
`selinux_inode_setxattr` (the SELinux label validation hook added in KernelSU
3.3.2). The stock code writes a new function pointer into each slot. On a
KDP/RKP target those slots are inside the rodata range the hypervisor is told
about at init, the write is refused. Before the 3.3.2 LSM fallback covered
`selinux_inode_setxattr`, its failure was masked as `-ENOSYS` (`error -38`).

A kprobe reaches the same call site from the other side. Kprobe instruction
pages are whitelisted with the hypervisor, so `register_kprobe()` is accepted
where a plain write is not - a breakpoint is a `BRK` written into kernel text,
which is how `avc_spoof` and the DEFEX enforce hook already work on this
hardware. `ksu_patch_text` is therefore tried first and the kprobe registered
only when it fails, which also makes a `CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT`
build work unchanged: there `ksu_patch_text` returns `-EOPNOTSUPP` outright and
the probe route is the one taken.

Each replacement is reached by setting the instruction pointer from the probe's
pre-handler, and calls the original through the captured pointer. That call is
the probed address, so it re-enters the same probe; a per-task xarray guard
lets the nested call fall through. The guard is keyed on the task rather than a
global latch, so unrelated tasks never block each other, and a task that dies
inside a replacement leaks one small entry instead of wedging later calls into
fail-open. Because the guard runs in the kprobe pre-handler, its XArray store
uses `GFP_ATOMIC`: a blocking `GFP_KERNEL` store is unsafe there because the
allocator may sleep while preemption is disabled, not because it always fails.
A `GFP_ATOMIC` store cannot sleep, but it may fail under memory pressure; on
that failure the guard stays unset and the pre-handler falls through to the
stock SELinux handler without hiding anything.

The route each slot takes is in the log, one line per slot:

```sh
su -c 'dmesg | grep -E "selinux_hide: (context_write|access_write|setprocattr|inode_setxattr|sel_open_handle_status):"'
```

`slot patched` is the stock path, `kprobe route active` is the fallback, and a
`kprobe err:` line is a slot that could not be diverted at all. In particular,
KernelSU 3.3.2 added the `inode_setxattr` hook; it must use the kprobe fallback
as well on no-patch-text Samsung builds. `ksud feature get selinux_hide`
reports 0 after a refused enable.

## 6.1 generalization

The first 6.6 implementation invoked an S25U-specific secure monitor command to
assign the task PGD and linked directly against the 6.6 DDK's
`kdp_usecount_dec_and_test` export. The 6.1 build removes both target-specific
assumptions:

- `kdp_assign_pgd(struct task_struct *)` is resolved from the running kernel and
  used as the firmware-native PGD update entry point;
- `kdp_usecount_dec_and_test(struct cred *)` is resolved at runtime, avoiding a
  dependency on a DDK-specific exported-symbol CRC.

Both function prototypes were verified against each target's own BTF before
building. SM-S921B is an Exynos 2400 target and is not compatibility evidence
for Snapdragon E3Q. The E3Q module was therefore rebuilt with the exact
S928U DZF2 release and audited independently against its recovered
`vmlinux.elf`.

## 5.10 generalization

Samsung 5.10 predates the `cred->ucounts` RLIMIT conversion used by the 6.1
build. Its native `commit_creds()` updates `cred->user->processes` directly.
The patch selects that sequence below Linux 5.11 and keeps the existing
`inc_rlimit_ucounts()` / `dec_rlimit_ucounts()` path for later kernels.

The A15 kernel also enables `CONFIG_TRIM_UNUSED_KSYMS`. The matching `ksud`
uses KernelSU's existing manual-relocation loader: it replaces undefined ELF
symbols with absolute `/proc/kallsyms` addresses before `init_module`. The KO
therefore has a zero-length `__versions` section, as required by
`kernel/check_symbol`, while preserving `.symtab` and `.strtab`. All 208
undefined imports were checked against the recovered A15 `vmlinux`; the KDP,
DEFEX, syscall-table, and kprobe symbols resolved by name were checked
separately.

## Rebuild

Apply the patch to a clean v3.2.5 checkout:

```sh
git checkout v3.2.5
git apply KernelSU-v3.2.5-samsung-kdp-rkp-defex.patch
```

For `v3.3.0`, apply that tag's patch instead — and first repoint the dependencies, because the
`Kernel-SU` organisation is suspended and `cargo` cannot resolve them as the tag ships:

```sh
git checkout v3.3.0
sed -i 's#github\.com/Kernel-SU/#github.com/KernelSU2/#g' \
  Cargo.toml Cargo.lock userspace/ksud/Cargo.toml userspace/ksuinit/Cargo.toml
git apply KernelSU-v3.3.0-samsung-kdp-rkp-defex.patch
```

[`.github/workflows/ksu-build.yml`](../.github/workflows/ksu-build.yml) does exactly this for both
halves of the patch and is the shortest way to get a compile without a local DDK container.

For the Samsung 6.1 module, use DDK image
`ghcr.io/ylarod/ddk-min:android14-6.1-20260313` and set:

```sh
CONFIG_KSU=m
CONFIG_KSU_SAMSUNG_KDP=y
CONFIG_KSU_SAMSUNG_RKP=y
CONFIG_KSU_SAMSUNG_DEFEX=y
```

The DDK image defaults to `6.1.166-dirty`, but the target has
`CONFIG_MODULE_FORCE_LOAD=n`. Before building, replace the DDK's generated
`UTS_RELEASE` and `include/config/kernel.release` with the exact target release
`6.1.157-android14-11`. The resulting module must report:

```text
vermagic: 6.1.157-android14-11 SMP preempt mod_unload modversions aarch64
```

The exact container build used here was:

```sh
docker run --rm \
  -v "$PWD:/workspace" \
  -w /workspace/kernel \
  ghcr.io/ylarod/ddk-min:android14-6.1-20260313 \
  bash -lc '
    sed -i "s/6.1.166-dirty/6.1.157-android14-11/g" \
      "$KDIR/include/generated/utsrelease.h" \
      "$KDIR/include/config/kernel.release"
    make clean
    CONFIG_KSU=m \
    CONFIG_KSU_SAMSUNG_KDP=y \
    CONFIG_KSU_SAMSUNG_RKP=y \
    CONFIG_KSU_SAMSUNG_DEFEX=y \
    CC=clang make -j$(nproc)
    modinfo ./kernelsu.ko
  '
```

Run the generated symbol checker against the recovered target ELF before
stripping:

```sh
kernel/check_symbol kernel/kernelsu.ko /path/to/S721NKSSCDZF3/vmlinux.elf
kernel/check_symbol kernel/kernelsu.ko /path/to/S921BXXSFDZF2/vmlinux.elf
llvm-strip -d kernel/kernelsu.ko
```

For E3Q DZF2, replace the generated DDK release with the full exact target
release before building:

```text
6.1.145-android14-11-33419968-abS928USQS6DZF2
```

After `check_symbol`, audit the manual-relocation contract against the exact
E3Q ELF and the target-derived symbol-version list:

```sh
python3 kernelsu/tools/audit_module_against_target.py \
  kernel/kernelsu.ko \
  /path/to/S928USQS6DZF2/vmlinux.elf \
  /path/to/S928USQS6DZF2/Module.symvers \
  --manual-relocation
```

This must report zero symbols missing from the target symbol table, zero
module version entries, and zero CRC mismatches. The E3Q audit has 209
undefined imports, all present in the target ELF; 50 are intentionally
resolved through kallsyms rather than conventional exports.

The E2S module uses the same upstream Samsung no-patch-text source as the A56
build, but is rebuilt for the exact 6.1 target release. Its manual-relocation
audit reports 202 undefined imports, zero missing target symbols, an empty
`__versions` section, zero target CRC mismatches, and no `stop_machine`
imports. The published artifacts are:

```text
android14-6.1_kernelsu-e2s-S926BXXUEDZDR-kdp.ko
size: 398368
SHA-256: a6c521a2f660f595f4ea359c243e27b85142cbcd832c84340dac0994f8d12135

ksud-e2s-S926BXXUEDZDR-kdp
size: 4780056
SHA-256: dc3eb02640492a8d6f78f8515c6ae5c75ddbfa593f53cd0f3efdfc82a29c4219
```

Copy the stripped module to:

```text
userspace/ksud/bin/aarch64/android14-6.1_kernelsu.ko
```

Then rebuild `ksud` for `aarch64-linux-android`. The late-load binary and its
embedded module must always be published together.

On Windows with NDK r29, the build environment used was:

```powershell
$ndkBin = "$env:LOCALAPPDATA\Android\Sdk\ndk\29.0.14206865\toolchains\llvm\prebuilt\windows-x86_64\bin"
$env:PATH = "$ndkBin;C:\Program Files\Eclipse Adoptium\jdk-17.0.18.8-hotspot\bin;$env:PATH"
$env:LIBCLANG_PATH = $ndkBin
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = "$ndkBin\aarch64-linux-android35-clang.cmd"
$env:CC_aarch64_linux_android = "$ndkBin\aarch64-linux-android35-clang.cmd"
$env:AR_aarch64_linux_android = "$ndkBin\llvm-ar.exe"
cargo build --release --target aarch64-linux-android -p ksud
```

## Rebuild the A155N 5.10 artifact

Use the exact `A155NKSS6BYH1` IKCONFIG and Samsung source commit
`5074ff414f1b835fba113b71175d4f217b1cdc39`. Prepare the target tree with the
same compiler target from the first configuration step:

```sh
cp target.config out/.config
scripts/config --file out/.config \
  --set-str UNUSED_KSYMS_WHITELIST /path/to/abi_symbollist.raw
make O=out ARCH=arm64 LLVM=1 LLVM_IAS=1 \
  CROSS_COMPILE=aarch64-linux-gnu- \
  CLANG_TRIPLE=aarch64-linux-gnu- olddefconfig modules_prepare
```

Generate SELinux headers for the external module and set the literal target
release in `out/include/config/kernel.release` and
`out/include/generated/utsrelease.h`. Do not import another device's
`Module.symvers`; the late loader requires an empty `__versions` section.

```sh
mkdir -p out/security/selinux
out/scripts/selinux/genheaders/genheaders \
  out/security/selinux/flask.h \
  out/security/selinux/av_permissions.h

make -C out M="$PWD/KernelSU/kernel" src="$PWD/KernelSU/kernel" \
  ARCH=arm64 LLVM=1 LLVM_IAS=1 \
  CROSS_COMPILE=aarch64-linux-gnu- \
  CLANG_TRIPLE=aarch64-linux-gnu- \
  CONFIG_KSU=m \
  CONFIG_KSU_SAMSUNG_KDP=y \
  CONFIG_KSU_SAMSUNG_RKP=y \
  CONFIG_KSU_SAMSUNG_DEFEX=y \
  KBUILD_MODPOST_WARN=1 modules
```

Validate and strip only debug sections:

```sh
KernelSU/kernel/check_symbol \
  KernelSU/kernel/kernelsu.ko /path/to/A155NKSS6BYH1/vmlinux
modinfo KernelSU/kernel/kernelsu.ko | grep vermagic
readelf -SW KernelSU/kernel/kernelsu.ko | grep __versions
llvm-strip -d KernelSU/kernel/kernelsu.ko
```

Expected metadata:

```text
vermagic: 5.10.226-android12-9-31117096 SMP preempt mod_unload modversions aarch64
__versions size: 0
```

Copy the stripped KO to
`userspace/ksud/bin/aarch64/android12-5.10_kernelsu.ko`, force `ksud` to
recompile after the asset changes, and publish the KO and late-load binary as
one versioned pair.

## A daemon that carries more than one KMI

`ksud` loads its kernel module from its **own asset directory**, asking for
`<kmi>_kernelsu.ko` after reading the running kernel's version. Nothing about
that is device-specific: a daemon with a module staged for each KMI serves every
phone whose KMI is in that set, which is what the `ksud-samsung-*` bundles above
have always done by hand.

`ksu-build.yml` builds that shape as `ksud<suffix>-generic-kdp` - one per
flavour - and `tools/generic_daemon.py` publishes it to
`support/kernelsu-generic.json`, which is a **separate feed** from the one the
app's per-device entries live in. Dispatch the workflow with `generic_kmis` set
to the KMI array, e.g.

```text
generic_kmis = ["android12-5.10","android13-5.15","android14-6.1","android15-6.6"]
publish      = true
```

The same list decides two things that have to agree: which KMIs the `module` job
builds, and which ones the daemon embeds. The daemon job stages each built module
as `<kmi>_kernelsu.ko`, builds once, and then reads the asset table back out of
the binary - neither the file size nor the name can say what a daemon carries,
which is why those three hand-built bundles above were for years described as
carrying one module each.

Two deliberate choices in that path:

- **The modules are the `module` job's, so they keep the DDK's own `UTS_RELEASE`
in `vermagic`.** A *pair* substitutes the target's exact release so the loader
accepts it as-is; a generic daemon does not, because
`ksuinit::load_module()` rewrites `vermagic` to the kernel-required value and
retries (`Kernel requires vermagic X; replacing and retrying`). That rewrite is
what lets one module cover a KMI family.
- **The no-patch-text variant is the one embedded.** It is the variant that
survived hardware where live text patching panicked
([`../docs/SM-S921B-S921BXXSFDZE1.md`](../docs/SM-S921B-S921BXXSFDZE1.md)), and
it is the default for a daemon whose module cannot be chosen for the device it
lands on.

A generic daemon does **not** replace a pair. A pair's module claims the exact
kernel release its device runs and its entry in `support/targets-v3.json` names
the artifact that device was tested with; the generic tier is for devices with no
entry of their own, and the two feeds are written by different jobs so neither
can move the other.
