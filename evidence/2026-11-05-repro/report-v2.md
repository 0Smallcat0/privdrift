## privdrift: FAIL

Baseline `system-baseline.policy` vs observed `v2/ (union of 4 phases)`; gate fails on widening at `elevated` or above.

- Privileges gained: 17 (2 critical, 11 elevated, 4 routine)
- Privileges no longer exercised: 0
- New security types: `vsigd_t__run__upload`
- Test phases observed: `01-start`, `02-dashboard`, `03-debug-node`, `04-stop`

### Gained privileges

| | Type | Change | Needed by phase | Source |
|---|---|---|---|---|
| CRITICAL | `user_root_t` | becoming vsigd_t (via user_root_t -> vsigd_t) now also yields mem_phys:0xfed00000-0xfed00fff; also reachable from sshd_t | `01-start` |  |
| CRITICAL | `vsigd_t` | mem_phys granted (root and non-root): +0xfed00000-0xfed00fff; map physical memory / device registers | `01-start` | `01-start/policy.txt:206` |
| elevated | `user_root_t` | gain_priv range widened (root only): +mem_phys; may gain these privileges by switching to another type (secpolcompile demands this declaration) | `01-start` | `01-start/policy.txt:195` |
| elevated | `vsigd_t` | gain_priv granted (root only): +channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec; may gain these privileges by switching to another type (secpolcompile demands this declaration) | `03-debug-node` | `03-debug-node/policy.txt:214` |
| elevated | `vsigd_t` | settypeid range widened (root and non-root): +vsigd_t__run__upload; spawn or transition to another security type | `03-debug-node` | `03-debug-node/policy.txt:211` |
| elevated | `vsigd_t` | may attach a channel at /dev/vsig-debug | `01-start` | `01-start/policy.txt:201` |
| elevated | `vsigd_t` | can now become vsigd_t__run__upload via vsigd_t -> vsigd_t__run__upload, gaining channel_connect:io_sock_t, network/rawsocket; also reachable from sshd_t, user_root_t | `03-debug-node` |  |
| elevated | `vsigd_t__run` | gain_priv granted (root only): +channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec; may gain these privileges by switching to another type (secpolcompile demands this declaration) | `03-debug-node` | `03-debug-node/policy.txt:225` |
| elevated | `vsigd_t__run` | settypeid granted (root and non-root): +vsigd_t__run__upload; spawn or transition to another security type | `03-debug-node` | `03-debug-node/policy.txt:222` |
| elevated | `vsigd_t__run` | derive_type: 'upload' now transitions to vsigd_t__run__upload | `03-debug-node` | `03-debug-node/policy.txt:227` |
| elevated | `vsigd_t__run` | can now become vsigd_t__run__upload via vsigd_t__run -> vsigd_t__run__upload, gaining channel_connect:io_sock_t, map_fixed, network/rawsocket, prot_exec | `03-debug-node` |  |
| elevated | `vsigd_t__run__upload` | channel_connect granted (root and non-root): +io_sock_t; connect to channels of other processes whose type is not 0 (message passing to servers) | `03-debug-node` | `03-debug-node/policy.txt:234` |
| elevated | `vsigd_t__run__upload` | network/rawsocket granted (root and non-root); open raw IP sockets | `03-debug-node` | `03-debug-node/policy.txt:235` |
| routine | `vsigd_t` | spawn granted (root and non-root); spawn or exec processes | `03-debug-node` | `03-debug-node/policy.txt:210` |
| routine | `vsigd_t__run` | spawn granted (root and non-root); spawn or exec processes | `03-debug-node` | `03-debug-node/policy.txt:221` |
| routine | `vsigd_t__run__upload` | map_fixed granted (root and non-root) -- with no subrange (any virtual addresses); mmap() at fixed virtual addresses | `03-debug-node` | `03-debug-node/policy.txt:233` |
| routine | `vsigd_t__run__upload` | prot_exec granted (root and non-root) -- with no subrange (any virtual addresses); map files executable (PROT_EXEC without PROT_WRITE) | `03-debug-node` | `03-debug-node/policy.txt:232` |

<details><summary>No-effect changes (1)</summary>

- `vsigd_t__run__upload`: network/jailroot listed explicitly (root and non-root); the policy already allows it to root and nonroot by default, so nothing changes

</details>

**13 change(s) block the merge.** Either remove the need for the privilege, or review it and commit the updated baseline policy.
