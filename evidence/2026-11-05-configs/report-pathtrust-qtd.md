<!-- privdrift-report -->
## privdrift: FAIL: 5 privilege changes block the merge

Baseline `base-config.policy` vs observed `pathtrust-qtd/ (union of 4 phases)`; gate fails on widening at `elevated` or above.

- Privileges gained: 5 (2 critical, 3 elevated)
- Privileges no longer exercised: 1
- Test phases observed: `00-boot`, `01-start`, `02-dashboard`, `03-stop`
- Other unsuccessful calls logged by secpolgenerate: 3 (no rule suggested; see below)

### Blocking changes

| | Type | Change | Needed by phase | Source |
|---|---|---|---|---|
| CRITICAL | `devb_t` | path_trust granted (root and non-root); mark filesystems as trusted for execution (pathtrust) | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | `00-boot/policy.txt:86` |
| CRITICAL | `devb_t__run` | path_trust granted (root and non-root); mark filesystems as trusted for execution (pathtrust) | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | `00-boot/policy.txt:113` |
| elevated | `devb_t` | may attach a channel at /dev/hd0t185 | `00-boot` | `00-boot/policy.txt:73` |
| elevated | `devb_t` | may attach a channel at /dev/hd0t185-fs | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | `00-boot/policy.txt:76` |
| elevated | `devb_t__run` | may attach a channel at /dev/hd0t185-fs | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | `00-boot/policy.txt:102` |

<details><summary>Privileges in the baseline that this run did not use (1)</summary>

Not exercising a privilege in one run does not prove it is unnecessary.

- `devb_t`: attach at /dev/hd0t178 no longer needed `base-config.policy:87`

</details>

<details><summary>Other unsuccessful calls (3)</summary>

secpolgenerate suggested no rule for these, so a policy change would not fix them. They are listed so a new failure is not missed.

| Type | Process | Failed to | Phases | Log lines |
|---|---|---|---|---|
| `dumper_t` | dumper | access /dev/slog2/stderr | `00-boot` | 1 |
| `dumper_t` | dumper | access /dev/slog2/stdout | `00-boot` | 1 |
| `io_sock_t__run` | io-sock | access /dev/usb/io-usb-otg | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | 44 |

</details>

Remove the need for these privileges, or review them and update the baseline:

```
python -m privdrift accept evidence/2026-11-05-configs/base-config.policy --phases evidence/2026-11-05-configs/pathtrust-qtd --out evidence/2026-11-05-configs/base-config.policy
```
