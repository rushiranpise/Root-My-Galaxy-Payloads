# S938U1UESEDZK6 CVE-2026-98260 payload

This is the DZK6 timer payload. It carries the SamTimer chain for
`S938U1UESEDZK6`: timer UAF -> pipe read/write -> fake
`system_unbound_wq` work -> `call_usermodehelper` -> `uhexec` -> KSud
late-load.

- `cve-2026-98260-app.so`: the app payload. Its constructor stages the
  embedded standalone timer binary and `uhexec`, writes the late-load action
  for the manager package named by `CVE98260_KSU_PACKAGE`, then waits for the
  `kernelsu` module and prints the success markers the app reads.
- The timer process parks after the UMH handoff, by design: it holds the freed
  page and its zombie triggers. It must not be killed. A second attempt in the
  same boot is refused, and a reboot clears it.

Kernel release: `6.6.127-android15-8-pe50fe77-abogkiS938USQSEDZK6-4k`.
Artifact size: `4448408` bytes.
SHA-256: `3334f04fcf4537c86e9bc9bc298d5797699f8b78f41853ee96c0eb562789025f`.

The three feed rows point at the DZK6 `ksud` daemons built by the KernelSU
workflow, each embedding its own DZK6 kernel module.
