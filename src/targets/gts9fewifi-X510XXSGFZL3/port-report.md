# gts9fewifi-X510XXSGFZL3 CVE-2026-98260 port report

## Target

- Device: Samsung Galaxy Tab S9 FE (SM-X510, `gts9fewifi`)
- Build: `X510XXSGFZL3` (FUS `X510XXSGFZL3/X510OXMGFZL3/X510XXSGFZL3/X510XXSGFZL3`)
- Android 17 / SDK 37, fingerprint `samsung/gts9fewifixx/gts9fewifi:17/CP2A.260605.016/X510XXSGFZL3:user/release-keys`
- Kernel: `5.15.197-android13-3-34492332`, KMI `android13-5.15`
- SoC: Exynos 1380 (`s5e8835`), arm64, 39-bit VA, SELinux enforcing

## Firmware source and artifact hashes

The exact kernel was extracted by the porter CI workflow (`rootmygalaxy-device-porter`, `Device Port PR`, run `53239678218`, profile `gts9fewifi-X510XXSGFZL3`, source target `gts9-X710XXS6EZF1`). No firmware was downloaded locally.

- `kernel` SHA256: `713c74ad70a962ad65b1adebe5db59dbfd636e4ed04edd9722c960715f22c1db` (39,356,928 bytes)
- `vmlinux.elf` SHA256: `5ca7bff8e363debbedc94503aef3f0709d63521f14e692ffe00701ae99aa545a` (45,669,421 bytes)
- `vmlinux.btf` SHA256: `46caba525ca0dd8ea212645e433c42b3788426e4bcbd73c8f0458c7706a98268` (6,048,582 bytes)

## Vulnerability verification

Extracted ELF (`vmlinux.elf`) has link base `0xffffffc008000000`.

- `begin_new_exec` at `0xffffffc0083bef24`.
- `bl exec_mmap` at `0xffffffc0083bf3bc`; return value is checked, then execution continues.
- `bl posix_cpu_timers_exit` at `0xffffffc0083bf3d8`, after `exec_mmap`.
- No earlier call to `posix_cpu_timers_exit` exists on the success path.

The vulnerable order is present: the new `mm` is installed before the old `posix_cpu_timers` state is released. The source image is vulnerable to CVE-2026-98260.

## Derived constants (X510 5.15.197)

All addresses below are link-time values from `vmlinux.nm` / `vmlinux.elf`; all struct layouts are from `vmlinux.btf`.

### Call sites and allocation sizes

| Name | Value | Basis |
| --- | --- | --- |
| `STATIC_TIMER_SITE` | `0xffffffc0081ba338` | Return after `bl kmem_cache_alloc` in `do_timer_create` at `0xffffffc0081ba298` (`+0xa0`) |
| `TIMER_SITE_LOW21` | `0x1ba338` | Low 21 bits of timer call site |
| `TIMER_ALLOC` | `0x108` | `sizeof(struct k_itimer)`; cache has no `SLAB_HWCACHE_ALIGN` |
| `CRED_REQ` | `0xb0` | `sizeof(struct cred)` |
| `CRED_ALLOC` | `0xc0` | `cred_jar` HWCACHE_ALIGN allocation |
| `CRED_REQ_KDP` | `0xd0` | `cred_jar_ro` object size in `kdp_cred_init` |
| `CRED_ALLOC_KDP` | `0x100` | `cred_jar_ro` has `cred_ctor` (free pointer after object, `0xd8`) and `SLAB_HWCACHE_ALIGN` (rounds to `0x100`) |
| `CRED_SITE_STATIC` | `0xffffffc008113204` | Return after `bl kmem_cache_alloc` in `prepare_creds`; slot is `(0xa58f000 + 0xe68)` = `cred_jar` |
| `TASK_SITE_STATIC` | `0xffffffc0080dab98` | Return after `bl kmem_cache_alloc` in `dup_task_struct`; slot is `(0xa58f000 + 0x88)` = `task_struct_cachep` |
| `k_itimer::it` node | `0x78` | BTF union `it` offset in `struct k_itimer` (size `0x108`) |
| `TASK_ALLOC_LOW21` | `0xdab98` | Low 21 bits of task call site |
| `TASK_ALLOC_BYTES` | `0x1200` | `sizeof(struct task_struct)`, 64-byte aligned |

### Symbols

| Name | Value | Notes |
| --- | --- | --- |
| `SELINUX_STATE_STATIC` | `0xffffffc00a665538` | `selinux_state`; `enforcing` at `+0` |
| `PANIC_ON_WARN_STATIC` | `0xffffffc00a38adc8` | `panic_on_warn` |
| `KDP_ENABLE_STATIC` | `0xffffffc009bbff48` | `kdp_enable` |
| `SYSTEM_UNBOUND_WQ_STATIC` | `0xffffffc00a38ae20` | `system_unbound_wq` pointer read at run time |
| `UMH_EXEC_WORK_STATIC` | `0xffffffc008101248` | `call_usermodehelper_exec_work` |
| `ANON_PIPE_BUF_OPS_STATIC` | `0xffffffc0099157a0` | `anon_pipe_buf_ops` |
| `CREDS_FAST_HASH_STATIC` | `0xffffffc00a6e9a68` | `creds_fast_hash` in `.bss`, writable |
| `ROOT_USER_STATIC` | `0xffffffc00a3b8a70` | `root_user` |
| `INIT_USER_NS_STATIC` | `0xffffffc00a3b8738` | `init_user_ns` |
| `INIT_UCOUNTS_STATIC` | `0xffffffc00a3b9fa0` | `init_ucounts` |
| `INIT_GROUPS_STATIC` | `0xffffffc00a3b9c10` | `init_groups` |

`creds_hash` is at `0xffffffc00a6a9a68`; the DEFEX bypass uses `creds_fast_hash` at `0xffffffc00a6e9a68`.

### Memory layout

| Name | Value | Notes |
| --- | --- | --- |
| `KERNEL_VA_BASE` | `0xffffffc008000000` | ELF link base |
| `KERNEL_PHYS_LOAD` | `0x80000000` | Exynos physical load address; same as `e1s-S921B`, `e2s-S926B`, `essi-A566E` and `r12s-S721B` |
| `LINEAR_MAP_BASE` | `0xffffff7f80000000` | `PAGE_OFFSET - memstart_addr`; `LINEAR_MAP_BASE + phys` gives direct map |
| `VMEMMAP_BASE` | `0xfffffffe00000000` | `VMEMMAP_START` for 39-bit VA |
| `MEMSTART_ADDR` | `0x80000000` | `memstart_addr` |
| `STRUCT_PAGE_SIZE` | `0x40` | `sizeof(struct page)` |
| `OFF_TASK_CRED` | `0x798` | `task_struct::cred`; `real_cred` at `0x790` |

### Cred and task offsets

- `CRED_UID_OFF 0x4`, `CRED_EUID_OFF 0x14`, `CRED_SECUREBITS_OFF 0x24`
- Caps: `0x28`, `0x30`, `0x38`, `0x40`, `0x48`
- `CRED_SECURITY_OFF 0x78`, `CRED_USER_OFF 0x80`, `CRED_USER_NS_OFF 0x88`, `CRED_UCOUNTS_OFF 0x90`, `CRED_GROUP_INFO_OFF 0x98`
- `FULLCAP 0x1ffffffffff`
- `SELINUX_BLOB_OFF 0`, `SELINUX_SID_KERNEL 1`

### Pipe offsets

- `PIPE_INFO_REQ 0xb8`, `PIPE_INFO_ALLOC 0x100`, `PIPE_BUFS_REQ 0x280` (this kernel has no kmalloc-192 cache; kmalloc requests from 129 to 256 bytes use the 0x100 bucket, so the 0xb8 pipe inode request shows `bytes_alloc=0x100`)
- `PIPE_INFO_BUF_OFF 0xa8`, `PIPE_BUF_FAKE_OFF 0x28`

### Workqueue and UMH offsets

- `workqueue_struct::dfl_pwq 0xb0`
- `pool_workqueue`: `pool 0`, `wq 8`, `work_color 0x10`, `refcnt 0x18`, `nr_in_flight 0x1c`, `nr_active 0x5c`, `max_active 0x60`, `inactive_works 0x68`, `pwqs_node 0x78`, `mayday_node 0x88`
- `worker_pool`: `worklist 0x20`, `nr_workers 0x30`, `nr_idle 0x34` (the copied 6.6 code used `0x38`/`0x3c` for the last two; fixed for 5.15)
- `work_struct`: size `0x30`; `data 0`, `entry 8`, `func 0x18`
- `subprocess_info`: `complete 0x30`, `path 0x38`, `argv 0x40`, `envp 0x48`, `wait 0x50`; size `0x70`
- `completion`: `done 0`, `wait 8`; `swait_queue_head`: `lock 0`, `task_list 8`

## Port notes

- Source `timer.c`, `payload.c` and `uhexec` come from `pa3q-S938U1UESEDZL3` (6.6.127); all target-specific addresses and struct offsets were replaced with the derived X510 values.
- `dup_task_struct` calls `kmem_cache_alloc` (`0xffffffc0080dab94`), not `kmem_cache_alloc_node`; only `kmem_cache_alloc` is enabled for tracing.
- The tracepoint field offsets were confirmed from `kmem_cache_alloc`: `bytes_req` is `kmem_cache::object_size` (`0x1c`) and `bytes_alloc` is `kmem_cache::size` (`0x18`). On the `kmalloc` tracepoint, `bytes_req` is the requested length and `bytes_alloc` is the selected bucket size. KDP ro-cred records are matched as `0xd0`/`0x100`; normal cred records as `0xb0`/`0xc0`.
- Hardcoded `0x38`/`0x3c` reads of `worker_pool.nr_workers`/`nr_idle` were replaced with `POOL_NR_WORKERS_OFF`/`POOL_NR_IDLE_OFF`.
- `user_pipe_write` now converts kernel-image VAs using the runtime slide and a 128 MB window; `umhpipe` uses it for the 1-byte `selinux_state.enforcing` write. The fake/ksu paths use separate linear-map alias writes for `kdp_enable` and a -7-window zero plant for `selinux_state.enforcing`.
- `selinux_state` layout on this build: `enforcing` at `+0`, `initialized` at `+2`; `-8` is `selinux_secmark_refcount` (`+0xffffffc00a665530`) and `-4` is a zero-size lockdep key. The 8-byte zero plants target `SELINUX_STATE_STATIC - 7` so `initialized` survives.
- The legacy fixed-address `"umh"` mode is disabled because its workqueue heap addresses came from a 6.1 EZIF image. `"umhpipe"`, which discovers `system_unbound_wq`, its `pwq` and its pool at run time, is the supported path.
- `KERNEL_PHYS_LOAD` is inferred from the Exynos target family (`0x80000000`); the boot chain (`sboot.bin`) was not extracted by the porter artifact, so this value is not independently confirmed from `sboot`. Direct-map aliases add the runtime `g_slide` to `KERNEL_PHYS_LOAD`, matching the repo `data_direct_addr` path; this physical-slide assumption is not yet verified on hardware.
- `p0_fingerprint.h` is the CI-generated scaffold file. The timer target builds `cve-2026-98260-timer` and the app supervisor `.so`; no CVE-2026-43499 P0 exploit is built here.
- The first hardware run of the app payload (KernelSU-Next pair) stopped at `pipe addr leak failed`: the trace showed the `0xb8` pipe_inode_info request allocated from kmalloc-256 (`0x100`), but the port checked `0xc0`. `PIPE_INFO_ALLOC` is now `0x100` (commit `cee7147`).
- The post-fix hardware run passed the pipe leak and marker-plant stage, then hung in the marker read: `run_plant` returned `ok=1` for mode 6, but its success path called `drain_spray(0)` and freed the spray page that held the fake `pipe_buffer` before the read. `FIONREAD` on the pipe was 0 and the process was blocked in `pipe_read()`. Mode 6 now keeps its spray page alive until the caller finishes the pipe read or bootstrap write; the read end is also non-blocking so a malformed fake buffer returns `EAGAIN` instead of blocking.
- The next hardware run (same boot, before reboot) still failed at `marker pfn verify failed`: the first candidate read consumed the original pipe byte and the next read returned `EAGAIN`. Disassembly showed why the trigger could not fail the exec on this kernel: X510 5.15 `exec_mmap` uses `down_read()` (not `mmap_read_lock_killable()`), and its `down_write_killable(&exec_update_lock)` takes the uncontended fast path even with SIGKILL pending. The SIGKILL-only trigger therefore let exec complete, so `posix_cpu_timers_exit()` removed the victim node before it was freed and no stale node existed to overwrite `pipe->bufs`.
- The trigger now fails `exec_mmap()` through `old_mm->core_state` instead. After `de_thread()` has already released the old leader, the `CLONE_VM` helper detects the original exec TID is gone and crashes into `do_coredump()`. Its `coredump_wait()` sets `core_state` and sends SIGKILL to the other mm users; `exec_mmap()` then returns `-EINTR` from its `core_state` check after taking the mmap read lock. The helper uses `CLONE_FILES`, the trigger opens up to 16384 distinct `/dev/null` fds before creating the exec thread and closes 32 of them to keep free descriptors, and `RLIMIT_CORE=1` (when the hard limit allows it) makes the dump abort right after `coredump_wait()`. The helper and its shared file table stay alive in `coredump_wait()` while the old leader is released, so the fd-table copy in `unshare_files()` (after `de_thread()`, before `exec_mmap()`) is still done and gives the coredump helper time to queue on `old_mm->mmap_lock` first. The marker read also logs `errno`. Hardware retest is pending.
- Three KernelSU pairs were built by `ksu-build.yml` with `publish=false`, `target_release=5.15.197-android13-3-34492332`, `pair_kmi=android13-5.15.197` and `ddk_kmi=android13-5.15`. Each module carries vermagic `5.15.197-android13-3-34492332` and each daemon is AArch64. None are hardware-tested on SM-X510. The app supervisor and `timer.c` look for the staged daemon at `/data/local/tmp/ksud-s25u-kdp`, matching `su_daemon.c` and the other timer targets.
  - KernelSU `3.3.2` (run `53246065170`): module `android13-5.15.197_kernelsu-gts9fewifi-X510XXSGFZL3-kdp.ko` (523,672 bytes, SHA256 `a2c37ebad82508dc24224f02a215e9ff2866ce4d0683b6f6018c97bf2eb1d43a`); daemon `ksud-gts9fewifi-X510XXSGFZL3-kdp` (4,007,192 bytes, SHA256 `7f887e5fdc850b1ab47a85afc4269ac5ee0cc90b13df3884709acc1faf00eb91`).
  - KernelSU-Next `3.5.0` (run `53247685937`): module `android13-5.15.197_kernelsu-next-gts9fewifi-X510XXSGFZL3-kdp.ko` (646,368 bytes, SHA256 `ab6c9e42da7af7acf99ee75f8e74304593c2a7bddbb2e4d4855c7fda6a9c4206`); daemon `ksud-next-gts9fewifi-X510XXSGFZL3-kdp` (4,415,088 bytes, SHA256 `2a067d7d3053d8ac4a2533ae6fe3a0be99f152411d78eb05cd6c31a95c6d79f2`).
  - BakaSU `4.2.0-rc3` (run `53247701440`): module `android13-5.15.197_kernelsu-rsksu-gts9fewifi-X510XXSGFZL3-kdp.ko` (460,952 bytes, SHA256 `cdd7bdfec907123b71ff839706a05536dea8a81abf8da1d797df5bef7f891010`); daemon `ksud-rsksu-gts9fewifi-X510XXSGFZL3-kdp` (4,398,400 bytes, SHA256 `c04310ec2e3c5eebe1c912d79b90dad8b21191056f38a45652bf59ae89e34824`).
- The feed rows `gts9fewifi-X510XXSGFZL3-cve-2026-98260-ksu`, `-ksun` and `-rsksu` in `support/targets-v3.json` serve `SM-X510` at release `5.15.197-android13-3-34492332`, with app artifact `artifacts/gts9fewifi-X510XXSGFZL3/cve-2026-98260-app.so` (4,448,280 bytes, SHA256 `5ff837a31f578d424aa9850ccb17d5528595b1953adc603f92deeb69be9d7544`).

## Build

Built with NDK 29 (`aarch64-linux-android35-clang`) and NDK GNU make:

```
make TARGET=gts9fewifi-X510XXSGFZL3 all
```

Outputs under `build/gts9fewifi-X510XXSGFZL3/`: `cve-2026-98260-timer` (static aarch64 ELF, 2,213,496 bytes, SHA256 `c8358e23bfb7a992c5421c3d4ef216b809e3a31c4ea2ccd61cd6ea87c7f39f32`), `cve-2026-43499-app.so` (4,448,280 bytes), `cve-2026-43499` and `cve-2026-43499-root`. The build passes with the same 8 existing pointer-type warnings in `timer.c`.
