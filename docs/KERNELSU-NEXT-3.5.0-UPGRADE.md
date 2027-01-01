# KernelSU-Next v3.5.0 upgrade

**Status: rebased, compiled in CI on all four KMIs, published for all 23 KernelSU-Next target pairs and both generic daemons, not device-tested.**

KernelSU-Next released `v3.5.0` on 2026-12-31 (tag `11c5ff88ed5da6dde1ffef055335352a37c36ae6`,
"New Crowdin updates (#1835)"). The Samsung patch has been rebased onto that tag and verified with
`git apply --check` against a fresh checkout of the tag. `ksu-build.yml` compiled the patch on all
four KMIs and published pairs for all 23 KernelSU-Next feed targets; the patch is committed as:

```
kernelsu/patches/KernelSU-Next-v3.5.0-samsung-kdp-rkp-defex.patch
```

The tag has 3808 commits, so the module reports `30000 + 3808 = 33808` and the daemon reports
`3.5.0`. All 23 KernelSU-Next target entries now point at v3.5.0 daemon artifacts, with matching
module files published beside them: the six CVE-2026-98260 S25 entries keep their stable ids, and
the other 17 entries moved from `-ksun342` ids to `-ksun350`. The generic daemon
`ksud-next-generic-kdp` (four KMIs) and the fused SUSFS daemon
`ksud-next-generic-susfs-android15-6.6` are also v3.5.0. The pairs and daemons are **not
device-tested**.

## New upstream hooks and fallback coverage

Upstream v3.5.0 adds two SELinux hide hooks that the v3.4.2 delta did not cover. Both are valid
for KernelSU-Next and are kept.

| upstream change | handling in this patch |
| --- | --- |
| `feat(kernel): Add LSM hook for inode_setxattr` (`7ccf6147`) | The hook and `my_inode_setxattr` are preserved. The LSM table patch still goes through `ksu_lsm_hook()`, and when that write is refused the patch registers a kprobe on `selinux_inode_setxattr_hook.original` and diverts to `my_inode_setxattr` through a trampoline. The original callback stays in `hook->original` for the nested call. |
| `sel_read_sidtab_hash_stats` hook (`my_sel_read_sidtab_hash_stats`) | The new read slot is routed through `sel_hide_route_slot()`: direct `ksu_patch_text()` first, then a kprobe on the original handler with the same task-keyed recursion guard. This avoids aborting `selinux_hide` enable when Samsung RKP refuses the slot write. |
| `hook_selinux_write` helper and `keep_backup` handling | Context and access write slots now use a fallback-aware `hook_selinux_write()` that calls `sel_hide_route_slot()`. The upstream `ksu_selinux_hide_keep_backup = true` placement is preserved. |
| `Preserve original SELinux callbacks across hook rollback` (`5f62366c`) | `ksu_selinux_hide_unhook()` unregisters active kprobes or restores patched slots but keeps `orig_*` pointers and `hook->original`. The upstream save-original-once behavior in `hook_selinux_status_open()` is also preserved. |

The status-open kprobe path is idempotent across the init-time arm and the later explicit enable,
and `ksu_selinux_hide_exit()` now unhooks and clears the enabled flag. Guard allocation uses
`GFP_ATOMIC`. Probe teardown clears `KPROBE_FLAG_DISABLED` together with `.addr`, so a
Hide SELinux Modification disable/enable cycle can re-arm the same `struct kprobe`; the shared
`ksu_syscall_table_hook()` return type is also brought in line on x86_64 and riscv64.

## Conflicts resolved

Five files conflicted when the v3.4.2 delta was applied with a three-way merge:

1. `kernel/core/init.c`: kept upstream's `preinit/preinit.h`, symbol-resolver log,
   `ksu_selinux_inode_init()` failure cleanup, `ksu_preinit_init()` / `ksu_preinit_exit()` calls,
   and late-load `ksu_avc_spoof_late_init()`. The Samsung KDP/DEFEX init and teardown run around
   the same order as the v3.4.2 patch, with `ksu_put_cred()` used on every error path.
2. `kernel/hook/tp_marker.c`: kept upstream's `ksu_mark_task()` call and `ksu_put_cred()`, and
   included `ksu_samsung_kdp.h` without restoring the removed `klog.h` include.
3. `kernel/hook/arm64/patch_memory.c`: kept upstream's error log and return inside the
   `CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT` guard.
4. `kernel/hook/syscall_hook_manager.c`: kept upstream's tracepoint registration and teardown,
   including `sys_enter_registered` handling. The Samsung branch when `ksu_dispatcher_nr < 0`
   registers the sucompat/setresuid kprobes and AVC spoof, and its exit branch unregisters them.
   The removed `syscall_regfunc` kretprobes from v3.4.2 were not reintroduced.
5. `kernel/feature/selinux_hide.c`: merged the new upstream hooks and fallback routes above,
   kept the v3.4.2 fallback routes for status, context, access and setprocattr, and kept
   upstream's original-pointer preservation on rollback.

All other patch files applied cleanly, including the userspace staged-daemon changes.

## Checks and remaining work

- `git apply --check` on a clean v3.5.0 checkout: exit 0, all 20 files.
- `python tools/check_rkp_branch.py --tree <clean checkout with patch applied>`: exit 0. Its
  informational notes are the same late-load/setuid observations as the earlier Next trees.
- Self-tests for `check_rkp_branch.py`, `check_pair_version.py`, `pairs.py` and `update_feed.py`
  pass.
- Six initial `ksu-build.yml` runs compiled the patch for `android15-6.6`; 17 further pair runs
  covered the remaining targets across all four KMIs. The module compile checks, `ksud` build,
  pair module, pair daemon, and publish job passed for all 23 targets.
- The generic `ksu-build.yml` run built the four-KMI `ksud-next-generic-kdp` daemon. The fused
  `ksu-susfs.yml` build first failed because KernelSU-Next v3.5.0 ships `kernel/susfs/HooKern`
  and `kallrecon` as directories, which `rm -f` could not clear; `efb3cc6` changed the cleanup to
  `rm -rf`, and the retry built and published `ksud-next-generic-susfs-android15-6.6`.
- The feed points all 23 target entries at their v3.5.0 daemons, and both generic feeds at their
  3.5.0 daemons. Each entry's size and SHA-256 match the committed file, and each pair has its
  matching module file committed beside it. The six CVE entries previously had their display
  names corrected to 3.5.0 in `1853691`; the 17 republishes retitled their own ids and labels.
- The first publish batch's queue cancelled three publish jobs while they waited behind other
  publishes; those jobs were re-run one at a time and succeeded. The pairs did not rebuild.

Remaining work: device-test all 23 v3.5.0 pairs and the two generic daemons, including SELinux
hide enable/disable with the new `inode_setxattr` and `sel_read_sidtab_hash_stats` hooks.
