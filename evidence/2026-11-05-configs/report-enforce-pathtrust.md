<!-- privdrift-report -->
## privdrift: FAIL: 1 call refused by the policy

Baseline `base-config.policy` vs observed `enforce-pathtrust/ (union of 4 phases)`; gate fails on widening at `elevated` or above.

- Privileges gained: 0
- Privileges no longer exercised: 0
- Test phases observed: `00-boot`, `01-start`, `02-dashboard`, `03-stop`
- Refused by the policy during the run: 1
- Other unsuccessful calls logged by secpolgenerate: 1 (no rule suggested; see below)

### Refused by the policy during the run

secpolgenerate suggested a rule for each of these, so the baseline policy is what refused them.

| Type | Process | Refused | Phases | Log lines |
|---|---|---|---|---|
| `dhcpcd_t` | (log line not kept) | use ability setuid:38 as non-root | `00-boot` | 0 |

<details><summary>Other unsuccessful calls (1)</summary>

secpolgenerate suggested no rule for these, so a policy change would not fix them. They are listed so a new failure is not missed.

| Type | Process | Failed to | Phases | Log lines |
|---|---|---|---|---|
| `io_sock_t__run` | io-sock | access /dev/usb/io-usb-otg | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | 124 |

</details>

The tests needed privileges the baseline does not grant; review them and update the baseline:

```
python -m privdrift accept evidence/2026-11-05-configs/base-config.policy --phases evidence/2026-11-05-configs/enforce-pathtrust --out evidence/2026-11-05-configs/base-config.policy
```
