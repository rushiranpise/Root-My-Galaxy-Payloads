# S936BXXSEDZL1 CVE-2026-98260 payload

This is the DZL1 timer payload for the international Galaxy S25+
(`SM-S936B`, codename `pa2q`). It carries the SamTimer chain: timer UAF ->
pipe read/write -> fake `system_unbound_wq` work -> `call_usermodehelper` ->
`uhexec` -> KSud late-load.

- `cve-2026-98260-app.so`: the app payload. Its constructor stages the
  embedded timer binary and `uhexec`, writes the late-load action for the
  manager package named by `CVE98260_KSU_PACKAGE`, then waits for the
  `kernelsu` module and prints the success markers the app reads.
- The timer process parks after the UMH handoff, by design. It must not be
  killed. A second run in one boot is refused, and a reboot clears it.

Kernel release: `6.6.127-android15-8-p51d15ae-abogkiS936BXXSEDZL1-4k`.
Artifact size: `4448408` bytes.
SHA-256: `9cd1958da90053d5a7acc7f305ddaff49494611d0b020900ee12477537f674e5`.

The same build and kernel release serve the EUX and INS CSCs. The feed row
lists `SM-S936B` and the full kernel release, so both regions match it.

## CVE-2026-143466 UAR payload

`cve-2026-143466-app.so` is the CVE-2026-143466 (UAR) payload for this build.
Its Shizuku-only constructor stages the embedded `pwn_stage` engine and
`root_payload` helper under `/data/local/tmp/uar466`, writes the late-load
action for the manager package named by `CVE143466_KSU_PACKAGE`, then waits
for the `kernelsu` module and prints the app's success markers. It uses the
safe PFN-verified path, not the legacy oops path.

Kernel release: `6.6.127-android15-8-p51d15ae-abogkiS936BXXSEDZL1-4k`.
Artifact size: `4379752` bytes.
SHA-256: `ac5f35b223cdf2b0ff242de9f35942ee4d8f0a9bf4f7d1ae02c956b03d62af5a`.

Derived offsets, engine changes and credits are in
[`../../docs/CVE-2026-143466.md`](../../docs/CVE-2026-143466.md). Not run on a
device.
