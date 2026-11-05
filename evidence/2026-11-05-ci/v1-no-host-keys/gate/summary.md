<!-- privdrift-report -->
## privdrift: FAIL: 1 privilege change blocks the merge

Baseline `system-baseline.policy` vs observed `captures/ (union of 4 phases)`; gate fails on widening at `elevated` or above.

- Privileges gained: 1 (1 critical)
- Privileges no longer exercised: 0
- Test phases observed: `00-boot`, `01-start`, `02-dashboard`, `03-stop`

### Blocking changes

| | Type | Change | Needed by phase | Source |
|---|---|---|---|---|
| CRITICAL | `(all types)` | custom ability iofunc/chown now allowed by default for root | `00-boot`, `01-start`, `02-dashboard`, `03-stop` | `00-boot/policy.txt:43` |

Remove the need for these privileges, or review them and update the baseline:

```
python -m privdrift accept demo/vsig/system-baseline.policy --phases captures --types 'vsig*' --out demo/vsig/system-baseline.policy
```
