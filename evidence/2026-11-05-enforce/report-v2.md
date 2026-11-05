<!-- privdrift-report -->
## privdrift: FAIL: 2 calls refused by the policy

Baseline `system-baseline.policy` vs observed `v2/ (union of 4 phases)`; gate fails on widening at `elevated` or above.

- Privileges gained: 0
- Privileges no longer exercised: 0
- Test phases observed: `01-start`, `02-dashboard`, `03-debug-node`, `04-stop`
- Refused by the policy during the run: 2

### Refused by the policy during the run

secpolgenerate suggested a rule for each of these, so the baseline policy is what refused them.

| Type | Process | Refused | Phases | Log lines |
|---|---|---|---|---|
| `vsigd_t` | vsigd-v2 | attach to path /dev/vsig-debug: no rule | `01-start` | 1 |
| `vsigd_t` | vsigd-v2 | use ability mem_phys:4275044352-4275048447 as non-root | `01-start` | 1 |

The tests needed privileges the baseline does not grant; review them and update the baseline:

```
python -m privdrift accept evidence/2026-11-05-enforce/system-baseline.policy --phases evidence/2026-11-05-enforce/v2 --types 'vsig*' --out evidence/2026-11-05-enforce/system-baseline.policy
```
