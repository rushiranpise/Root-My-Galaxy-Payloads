# S938U1UESEDZL3 payloads

This directory carries the payloads for the US Galaxy S25 Ultra
(`SM-S938U1`, codename `pa3q`).

## CVE-2026-98260 timer payload

`cve-2026-98260-app.so` carries the SamTimer chain: timer UAF -> pipe
read/write -> fake `system_unbound_wq` work -> `call_usermodehelper` ->
`uhexec` -> KSud late-load.

Kernel release: `6.6.127-android15-8-p51d15ae-abogkiS938USQSEDZL3-4k`.
Artifact size: `4448408` bytes.
SHA-256: `e14c3a9f0dd6fff21e8600aac1931d7a64fa0c68ad4c6f17068b7a0ff6847a75`.

## CVE-2026-143466 UAR payload

`cve-2026-143466-app.so` is the CVE-2026-143466 (UAR) payload for this build.
Its Shizuku-only constructor stages the embedded `pwn_stage` engine and
`root_payload` helper under `/data/local/tmp/uar466`, writes the late-load
action for the manager package named by `CVE143466_KSU_PACKAGE`, then waits
for the `kernelsu` module and prints the app's success markers. It uses the
safe PFN-verified path, not the legacy oops path.

Kernel release: `6.6.127-android15-8-p51d15ae-abogkiS938USQSEDZL3-4k`.
Artifact size: `4378920` bytes.
SHA-256: `6e6ac7c757a83e3deb3047738339b41414a74a25d53e86dbf8bf0bb7ff54f713`.

Derived offsets, engine changes and credits are in
[`../../docs/CVE-2026-143466.md`](../../docs/CVE-2026-143466.md). Not run on a
device.
