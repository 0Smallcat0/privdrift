<!-- privdrift-report -->
## privdrift: FAIL: 1 privilege change blocks the merge

Baseline `base-config.policy` vs observed `pathtrust/ (union of 4 phases)`; gate fails on widening at `elevated` or above.

- Privileges gained: 16 (1 elevated, 15 routine)
- Privileges no longer exercised: 0
- Test phases observed: `00-boot`, `01-start`, `02-dashboard`, `03-stop`
- Other unsuccessful calls logged by secpolgenerate: 3 (no rule suggested; see below)

### Blocking changes

| | Type | Change | Needed by phase | Source |
|---|---|---|---|---|
| elevated | `dhcpcd_t` | setuid now also granted when non-root: +38; change real/effective user ID | `00-boot` | `00-boot/policy.txt:171` |

<details><summary>Other gained privileges, below the gate level (15)</summary>

| | Type | Change | Needed by phase | Source |
|---|---|---|---|---|
| routine | `devc_pty_t` | untrusted_exec granted (root and non-root); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `00-boot` | `00-boot/policy.txt:146` |
| routine | `dhcpcd_t` | untrusted_exec granted (root and non-root); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `00-boot` | `00-boot/policy.txt:178` |
| routine | `dumper_t` | untrusted_exec granted (root and non-root); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `00-boot` | `00-boot/policy.txt:199` |
| routine | `io_sock_t` | untrusted_exec granted (root and non-root); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `00-boot` | `00-boot/policy.txt:259` |
| routine | `io_usb_t` | untrusted_exec granted (root and non-root); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `00-boot` | `00-boot/policy.txt:288` |
| routine | `mqueue_t` | untrusted_exec granted (root and non-root); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `00-boot` | `00-boot/policy.txt:304` |
| routine | `pipe_t` | untrusted_exec granted (root and non-root); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `00-boot` | `00-boot/policy.txt:339` |
| routine | `qconn_t` | untrusted_exec granted (root and non-root); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `00-boot` | `00-boot/policy.txt:356` |
| routine | `random_t` | untrusted_exec granted (root only); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `00-boot` | `00-boot/policy.txt:380` |
| routine | `sshd_t` | untrusted_exec granted (root and non-root); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | `00-boot/policy.txt:428` |
| routine | `user_root_t` | gain_priv range widened (root only): +untrusted_exec -- non-privileged abilities only; may gain these privileges by switching to another type (secpolcompile demands this declaration) | `01-start`, `02-dashboard` | `01-start/policy.txt:185` |
| routine | `user_root_t` | becoming vsig_dash_t (via user_root_t -> vsig_dash_t) now also yields untrusted_exec | `02-dashboard` | `02-dashboard/policy.txt:195` |
| routine | `user_root_t` | becoming vsigd_t (via user_root_t -> vsigd_t) now also yields untrusted_exec | `01-start` | `01-start/policy.txt:199` |
| routine | `vsig_dash_t` | untrusted_exec granted (root and non-root); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `02-dashboard` | `02-dashboard/policy.txt:195` |
| routine | `vsigd_t` | untrusted_exec granted (root and non-root); execute files from untrusted filesystems when pathtrust is on (non-privileged) | `01-start` | `01-start/policy.txt:199` |

</details>

<details><summary>Other unsuccessful calls (3)</summary>

secpolgenerate suggested no rule for these, so a policy change would not fix them. They are listed so a new failure is not missed.

| Type | Process | Failed to | Phases | Log lines |
|---|---|---|---|---|
| `dumper_t` | dumper | access /dev/slog2/stderr | `00-boot` | 1 |
| `dumper_t` | dumper | access /dev/slog2/stdout | `00-boot` | 1 |
| `io_sock_t__run` | io-sock | access /dev/usb/io-usb-otg | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | 42 |

</details>

Remove the need for these privileges, or review them and update the baseline:

```
python -m privdrift accept evidence/2026-11-05-configs/base-config.policy --phases evidence/2026-11-05-configs/pathtrust --out evidence/2026-11-05-configs/base-config.policy
```
