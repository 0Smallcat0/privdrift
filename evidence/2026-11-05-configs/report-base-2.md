<!-- privdrift-report -->
## privdrift: PASS

Baseline `base-config.policy` vs observed `base-2/ (union of 4 phases)`; gate fails on widening at `elevated` or above.

- Privileges gained: 0
- Privileges no longer exercised: 0
- Test phases observed: `00-boot`, `01-start`, `02-dashboard`, `03-stop`
- Other unsuccessful calls logged by secpolgenerate: 3 (no rule suggested; see below)

<details><summary>Other unsuccessful calls (3)</summary>

secpolgenerate suggested no rule for these, so a policy change would not fix them. They are listed so a new failure is not missed.

| Type | Process | Failed to | Phases | Log lines |
|---|---|---|---|---|
| `dumper_t` | dumper | access /dev/slog2/stderr | `00-boot` | 1 |
| `dumper_t` | dumper | access /dev/slog2/stdout | `00-boot` | 1 |
| `io_sock_t__run` | io-sock | access /dev/usb/io-usb-otg | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | 96 |

</details>

No blocking privilege changes.
