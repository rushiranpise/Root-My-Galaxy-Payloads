# X510XXSGFZL3 CVE-2026-98260 payload

This is the FZL3 timer payload for the Wi-Fi Galaxy Tab S9 FE
(`SM-X510`, codename `gts9fewifi`). It carries the SamTimer chain: timer UAF ->
pipe read/write -> fake `system_unbound_wq` work -> `call_usermodehelper` ->
`uhexec` -> KSud late-load.

- `cve-2026-98260-app.so`: the app payload. Its constructor stages the
  embedded timer binary and `uhexec`, writes the late-load action for the
  manager package named by `CVE98260_KSU_PACKAGE`, then waits for the
  `kernelsu` module and prints the success markers the app reads.
- The timer process parks after the UMH handoff, by design. It must not be
  killed. A second run in one boot is refused, and a reboot clears it.

Built as `build/gts9fewifi-X510XXSGFZL3/cve-2026-43499-app.so` and copied to the
name the timer feed serves, `cve-2026-98260-app.so`.

Kernel release: `5.15.197-android13-3-34492332`.
Artifact size: `4448280` bytes.
SHA-256: `5ff837a31f578d424aa9850ccb17d5528595b1953adc603f92deeb69be9d7544`.
