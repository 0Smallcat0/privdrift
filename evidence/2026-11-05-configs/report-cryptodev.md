<!-- privdrift-report -->
## privdrift: FAIL: 7 privilege changes block the merge

Baseline `base-config.policy` vs observed `cryptodev/ (union of 4 phases)`; gate fails on widening at `elevated` or above.

- Privileges gained: 10 (7 elevated, 3 routine)
- Privileges no longer exercised: 0
- New security types: `devcrypto_t`
- Test phases observed: `00-boot`, `01-start`, `02-dashboard`, `03-stop`
- Other unsuccessful calls logged by secpolgenerate: 3 (no rule suggested; see below)

### Blocking changes

| | Type | Change | Needed by phase | Source |
|---|---|---|---|---|
| elevated | `devcrypto_t` | channel_connect granted (root and non-root): +devb_t,slogger_t; connect to channels of other processes whose type is not 0 (message passing to servers) | `00-boot` | `00-boot/policy.txt:178` |
| elevated | `devcrypto_t` | pathspace granted (root and non-root); add names to the pathname space (resmgr_attach, procmgr symlinks) | `00-boot` | `00-boot/policy.txt:174` |
| elevated | `devcrypto_t` | may attach a channel at /dev/crypto | `00-boot` | `00-boot/policy.txt:170` |
| elevated | `slogger_t` | xprocess_query range widened (root and non-root): +41; query other processes' /proc info and timers | `00-boot` | `00-boot/policy.txt:412` |
| elevated | `slogger_t__run` | xprocess_query range widened (root and non-root): +41; query other processes' /proc info and timers | `00-boot` | `00-boot/policy.txt:421` |
| elevated | `sshd_t` | becoming user_root_t (via sshd_t -> user_root_t) now also yields xprocess_query:41 | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | `03-stop/policy.txt:181` |
| elevated | `user_root_t` | xprocess_query range widened (root only): +41; query other processes' /proc info and timers | `03-stop` | `03-stop/policy.txt:181` |

<details><summary>Other gained privileges, below the gate level (3)</summary>

| | Type | Change | Needed by phase | Source |
|---|---|---|---|---|
| routine | `devcrypto_t` | map_fixed granted (root and non-root) -- with no subrange (any virtual addresses); mmap() at fixed virtual addresses | `00-boot` | `00-boot/policy.txt:176` |
| routine | `devcrypto_t` | prot_exec granted (root and non-root) -- with no subrange (any virtual addresses); map files executable (PROT_EXEC without PROT_WRITE) | `00-boot` | `00-boot/policy.txt:175` |
| routine | `devcrypto_t` | public_channel granted (root and non-root); create public channels (resource managers, name_attach) | `00-boot` | `00-boot/policy.txt:177` |

</details>

<details><summary>Other unsuccessful calls (3)</summary>

secpolgenerate suggested no rule for these, so a policy change would not fix them. They are listed so a new failure is not missed.

| Type | Process | Failed to | Phases | Log lines |
|---|---|---|---|---|
| `dumper_t` | dumper | access /dev/slog2/stderr | `00-boot` | 1 |
| `dumper_t` | dumper | access /dev/slog2/stdout | `00-boot` | 1 |
| `io_sock_t__run` | io-sock | access /dev/usb/io-usb-otg | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | 48 |

</details>

Remove the need for these privileges, or review them and update the baseline:

```
python -m privdrift accept evidence/2026-11-05-configs/base-config.policy --phases evidence/2026-11-05-configs/cryptodev --out evidence/2026-11-05-configs/base-config.policy
```
