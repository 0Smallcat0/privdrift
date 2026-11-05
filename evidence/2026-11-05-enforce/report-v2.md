## privdrift: FAIL

Baseline `system-baseline.policy` vs observed `v2/ (union of 4 phases)`; gate fails on widening at `elevated` or above.

- Privileges gained: 0
- Privileges no longer exercised: 0
- Test phases observed: `01-start`, `02-dashboard`, `03-debug-node`, `04-stop`
- Refused by the kernel during the run: 2

### Refused by the kernel during the run

| Phase | Type | Process | Refused |
|---|---|---|---|
| `01-start` | `vsigd_t` | vsigd-v2 | attach to path /dev/vsig-debug: no rule |
| `01-start` | `vsigd_t` | vsigd-v2 | use ability mem_phys:4275044352-4275048447 as non-root |

**2 kernel refusal(s) block the merge:** the tests needed privileges the baseline does not grant.
