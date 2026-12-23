# S9380ZHSFDZL1 CVE-2026-98260 payload

This is the DZL1 timer payload for the Hong Kong and Taiwan Galaxy S25 Ultra
(`SM-S9380`, codename `pa3q`). It carries the SamTimer chain: timer UAF ->
pipe read/write -> fake `system_unbound_wq` work -> `call_usermodehelper` ->
`uhexec` -> KSud late-load.

- `cve-2026-98260-app.so`: the app payload. Its constructor stages the
  embedded timer binary and `uhexec`, writes the late-load action for the
  manager package named by `CVE98260_KSU_PACKAGE`, then waits for the
  `kernelsu` module and prints the success markers the app reads.
- The timer process parks after the UMH handoff, by design. It must not be
  killed. A second run in one boot is refused, and a reboot clears it.

Kernel release: `6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`.
Artifact size: `4448408` bytes.
SHA-256: `9cd1958da90053d5a7acc7f305ddaff49494611d0b020900ee12477537f674e5`.

The timer binary is the same build as the S938B DZL1 pair: its offsets come
from the runtime profile, and the S9380 kernel resolves to the same sites
(`do_timer_create`, `prepare_creds`, `dup_task_struct`), the same BTF layouts,
and the same text base. Not run on a device.

## CVE-2026-143466 UAR payload

`cve-2026-143466-app.so` is the CVE-2026-143466 (UAR) payload for this build.
Its Shizuku-only constructor stages the embedded `pwn_stage` engine and
`root_payload` helper under `/data/local/tmp/uar466`, writes the late-load
action for the manager package named by `CVE143466_KSU_PACKAGE`, then waits
for the `kernelsu` module and prints the app's success markers. It uses the
safe PFN-verified path, not the legacy oops path.

Kernel release: `6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`.
Artifact size: `4378904` bytes.
SHA-256: `4487250496383c4a05dfa5b6dd7f48743bdc75b0f501d1825b846e7522d44f73`.

Derived offsets, engine changes and credits are in
[`../../docs/CVE-2026-143466.md`](../../docs/CVE-2026-143466.md). Not run on a
device.
