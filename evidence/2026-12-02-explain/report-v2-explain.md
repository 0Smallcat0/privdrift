<!-- privdrift-report -->
## privdrift: FAIL: 13 privilege changes block the merge

Baseline `system-baseline.policy` vs observed `v2/ (union of 4 phases)`; gate fails on widening at `elevated` or above.

- Privileges gained: 17 (2 critical, 11 elevated, 4 routine)
- Privileges no longer exercised: 0
- New security types: `vsigd_t__run__upload`
- Test phases observed: `01-start`, `02-dashboard`, `03-debug-node`, `04-stop`

### Blocking changes

| | Type | Change | Needed by phase | Source |
|---|---|---|---|---|
| CRITICAL | `user_root_t` | becoming vsigd_t (via user_root_t -> vsigd_t) now also yields mem_phys:0xfed00000-0xfed00fff; also reachable from sshd_t | `01-start` | `01-start/policy.txt:206` |
| CRITICAL | `vsigd_t` | mem_phys granted (root and non-root): +0xfed00000-0xfed00fff; map physical memory / device registers | `01-start` | `01-start/policy.txt:206` |
| elevated | `user_root_t` | gain_priv range widened (root only): +mem_phys; may gain these privileges by switching to another type (secpolcompile demands this declaration) | `01-start` | `01-start/policy.txt:195` |
| elevated | `vsigd_t` | gain_priv granted (root only): +channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec; may gain these privileges by switching to another type (secpolcompile demands this declaration) | `03-debug-node` | `03-debug-node/policy.txt:204` |
| elevated | `vsigd_t` | settypeid range widened (root and non-root): +vsigd_t__run__upload; spawn or transition to another security type | `03-debug-node` | `03-debug-node/policy.txt:201` |
| elevated | `vsigd_t` | may attach a channel at /dev/vsig-debug | `01-start` | `01-start/policy.txt:201` |
| elevated | `vsigd_t` | can now become vsigd_t__run__upload via vsigd_t -> vsigd_t__run__upload, gaining channel_connect:io_sock_t, network/rawsocket; also reachable from sshd_t, user_root_t | `03-debug-node` | `03-debug-node/policy.txt:224` |
| elevated | `vsigd_t__run` | gain_priv granted (root only): +channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec; may gain these privileges by switching to another type (secpolcompile demands this declaration) | `03-debug-node` | `03-debug-node/policy.txt:215` |
| elevated | `vsigd_t__run` | settypeid granted (root and non-root): +vsigd_t__run__upload; spawn or transition to another security type | `03-debug-node` | `03-debug-node/policy.txt:212` |
| elevated | `vsigd_t__run` | derive_type: 'upload' now transitions to vsigd_t__run__upload | `03-debug-node` | `03-debug-node/policy.txt:217` |
| elevated | `vsigd_t__run` | can now become vsigd_t__run__upload via vsigd_t__run -> vsigd_t__run__upload, gaining channel_connect:io_sock_t, map_fixed, network/rawsocket, prot_exec | `03-debug-node` | `03-debug-node/policy.txt:224` |
| elevated | `vsigd_t__run__upload` | channel_connect granted (root and non-root): +io_sock_t; connect to channels of other processes whose type is not 0 (message passing to servers) | `03-debug-node` | `03-debug-node/policy.txt:224` |
| elevated | `vsigd_t__run__upload` | network/rawsocket granted (root and non-root); open raw IP sockets | `03-debug-node` | `03-debug-node/policy.txt:225` |

<details><summary>Explanation and suggested fix: 13 of 13 fixes verified (written by recorded run of claude-haiku-5-5 (anthropic, 2026-12-02), verified by privdrift)</summary>

> Model-written from the structured diff fields only (no source code); every fix was applied to a copy of the observed policy and re-checked by privdrift's model, diff and gate, and secpolcompile. Only verified fixes are offered. The gate verdict above does not depend on this section.

#### CRITICAL `user_root_t`: becoming vsigd_t (via user_root_t -> vsigd_t) now also yields mem_phys:0xfed00000-0xfed00fff; also reachable from sshd_t

- **What it allows:** The vsigd service, once it has switched into its own security identity, could read and write a fixed hardware memory page at 0xfed00000-0xfed00fff. That address range is a hardware register block, so access reaches the device directly rather than through normal software interfaces. Root users who switch into vsigd could gain this too.
- **Risk if the process is compromised:** An attacker who takes over vsigd could read or change hardware registers directly, which can disable protections, leak data, or affect the system in ways normal process limits would stop. Because root can switch into vsigd, the same exposure is reachable from root and from sshd sessions.
- **Why it appeared:** In test phase 01-start, policy.txt line 206 grants vsigd_t the mem_phys range 0xfed00000-0xfed00fff, and that grant is reachable through the user_root_t to vsigd_t switch.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove the hardware memory range from vsigd_t so that switching into vsigd no longer yields it; no new privilege is added.
- **Also clears:** 1 other blocking change

```diff
--- observed.policy
+++ edited.policy
@@ -255,3 +255,2 @@
     map_fixed
-    mem_phys:4275044352-4275048447
     pathspace
@@ -265,3 +264,2 @@
     map_fixed
-    mem_phys:4275044352-4275048447
     pathspace
```

#### CRITICAL `vsigd_t`: mem_phys granted (root and non-root): +0xfed00000-0xfed00fff; map physical memory / device registers

- **What it allows:** Lets the vsigd server map a fixed hardware register block (one 4 KB page at 0xfed00000) directly into its memory, so it can read and write device registers. It also applies to the non-root part of the server, not just the root part.
- **Risk if the process is compromised:** An attacker who takes over vsigd could read or change the device's control registers directly, bypassing the operating system's normal access checks. That can disable or reprogram hardware and reach other memory through DMA-capable devices.
- **Why it appeared:** The 01-start test phase needs this register mapping during startup, and the grant was added to vsigd_t itself in that phase's policy at line 206.
- **Suggested fix** (verified: removes this blocking change from vsigd_t and adds no new widening; the moved grant sits only on the new helper type vsigd_init_t, which no existing type can switch to, and is reviewed as that type's own grant): Move the register-mapping right out of the long-running vsigd_t into a separate startup-only type, so the server itself no longer holds it.
- **Code change:** Perform the physical mapping of the 0xfed00000 register page in a short-lived boot helper launched by init under the new type vsigd_init_t. The helper maps the page, hands over only the needed device access through an existing channel, and exits. vsigd itself stops calling mem_phys and does not map device registers directly.
- **Also clears:** 1 other blocking change

```diff
--- observed.policy
+++ edited.policy
@@ -31,2 +31,3 @@
 type vsig_dash_t;
+type vsigd_init_t;
 type vsigd_t;
@@ -251,2 +252,11 @@
 
+# --- vsigd_init_t
+allow vsigd_init_t self:ability {
+    nonroot
+    mem_phys:4275044352-4275048447
+};
+allow vsigd_init_t self:ability {
+    mem_phys:4275044352-4275048447
+};
+
 # --- vsigd_t
@@ -255,3 +265,2 @@
     map_fixed
-    mem_phys:4275044352-4275048447
     pathspace
@@ -265,3 +274,2 @@
     map_fixed
-    mem_phys:4275044352-4275048447
     pathspace
```

#### elevated `user_root_t`: gain_priv range widened (root only): +mem_phys; may gain these privileges by switching to another type (secpolcompile demands this declaration)

- **What it allows:** Lets root-only processes that switch to another security type also take on physical-memory access, which is a direct way to read and write hardware-mapped memory. The start phase needs this switch path.
- **Risk if the process is compromised:** An attacker who controls a root process could switch into the vsigd service type and use its physical-memory access to read or change memory the operating system normally protects.
- **Why it appeared:** The 01-start test phase needs root to gain mem_phys, and the policy source at 01-start/policy.txt:195 widens that gain_priv list to include it.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove root's ability to switch into vsigd_t and remove mem_phys from root's gain_priv list, so root no longer has any path to the physical-memory access.
- **Code change:** Have the 01-start startup code reach the vsigd service without root switching into vsigd_t, or run the physical-memory step from a separate helper type that holds only the 0xfed00000-0xfed00fff range.
- **Also clears:** 1 other blocking change
- **Also takes away from the accepted baseline:** user_root_t settypeid vsigd_t (check the program still needs none of it)

```diff
--- observed.policy
+++ edited.policy
@@ -223,3 +223,3 @@
     fork
-    gain_priv:channel_connect,map_fixed,mem_phys,pathspace,prot_exec,public_channel,settypeid
+    gain_priv:channel_connect,map_fixed,pathspace,prot_exec,public_channel,settypeid
     map_fixed
@@ -229,3 +229,3 @@
     setgid:0
-    settypeid:vsig_dash_t,vsigd_t
+    settypeid:vsig_dash_t
     setuid:0
```

#### elevated `vsigd_t`: gain_priv granted (root only): +channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec; may gain these privileges by switching to another type (secpolcompile demands this declaration)

- **What it allows:** Lets the vsigd debug service, when run by root, become a type with extra powers: connect to channels, map fixed memory, open raw network sockets, use a jail-root network mode, and mark memory executable.
- **Risk if the process is compromised:** An attacker who takes over the service could switch into a more powerful process identity and use raw sockets and executable memory to escalate further or reach the physical memory area.
- **Why it appeared:** The 03-debug-node test phase needed these powers, and the grant was added at policy.txt line 204 for root-run debug use.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove the five extra gain_priv powers from vsigd_t and the switch paths into the upload type that depend on them, so the debug service keeps only what it had before.
- **Also clears:** 5 other blocking changes

```diff
--- observed.policy
+++ edited.policy
@@ -259,3 +259,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -263,3 +263,2 @@
 allow vsigd_t self:ability {
-    gain_priv:channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec
     map_fixed
@@ -269,3 +268,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -279,3 +278,2 @@
     nonroot
-    settypeid:vsigd_t__run__upload
     spawn
@@ -284,6 +282,4 @@
     gain_priv:channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec
-    settypeid:vsigd_t__run__upload
-    spawn
-};
-derive_type vsigd_t__run upload vsigd_t__run__upload;
+    spawn
+};
 
```

#### elevated `vsigd_t`: settypeid range widened (root and non-root): +vsigd_t__run__upload; spawn or transition to another security type

- **What it allows:** Lets the long-running vsigd service switch its security identity into another named role, here the upload role. Once switched, the process holds that role's permissions, which include outbound network access.
- **Risk if the process is compromised:** An attacker who takes over vsigd could move into the upload role and reach its raw network socket and socket connections. That is a path to the network and to other root-level abilities that the service should never hold.
- **Why it appeared:** The 03-debug-node test phase needed vsigd to start an upload helper, and the grant was added to the main vsigd_t type at policy line 201 instead of being limited to that phase.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove the vsigd-to-upload switch from the policy and have the upload helper started separately by init, so the long-running service never switches into it.
- **Code change:** Start the upload helper as its own process from init or the boot script, not by asking vsigd to switch into vsigd_t__run__upload. Remove the debug-node test's dependence on that switch.
- **Also clears:** 4 other blocking changes

```diff
--- observed.policy
+++ edited.policy
@@ -259,3 +259,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -269,3 +269,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -279,3 +279,2 @@
     nonroot
-    settypeid:vsigd_t__run__upload
     spawn
@@ -284,6 +283,4 @@
     gain_priv:channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec
-    settypeid:vsigd_t__run__upload
-    spawn
-};
-derive_type vsigd_t__run upload vsigd_t__run__upload;
+    spawn
+};
 
```

#### elevated `vsigd_t`: may attach a channel at /dev/vsig-debug

- **What it allows:** Lets the vsigd process register a device channel at /dev/vsig-debug so other programs can connect to it for debugging. This is a new entry point that the start phase needs.
- **Risk if the process is compromised:** An attacker who controls vsigd could publish a fake debug endpoint at a device path other programs trust, and receive or inject their requests.
- **Why it appeared:** The 01-start test phase needs this device path, and it was added at policy.txt line 201 for vsigd_t.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove the debug device attach from vsigd_t; the start phase must get the debug channel from a separate helper that is not the long-running daemon.
- **Code change:** Move creation of /dev/vsig-debug into a small launcher that runs before vsigd drops privileges, or have init create the node, so vsigd only opens it as a client.

```diff
--- observed.policy
+++ edited.policy
@@ -273,3 +273,2 @@
 allow_attach vsigd_t /dev/vsig;
-allow_attach vsigd_t /dev/vsig-debug;
 derive_type vsigd_t run vsigd_t__run;
```

#### elevated `vsigd_t`: can now become vsigd_t__run__upload via vsigd_t -> vsigd_t__run__upload, gaining channel_connect:io_sock_t, network/rawsocket; also reachable from sshd_t, user_root_t

- **What it allows:** It lets vsigd_t, the upload service's process, switch its identity to a stronger helper type, vsigd_t__run__upload, which holds extra powers: raw network sockets with no limits, connecting to io_sock_t channels, and more. Those powers are only available after the switch.
- **Risk if the process is compromised:** An attacker who takes over the service could switch into the stronger helper type and use unrestricted raw network sockets to craft or sniff traffic, and reach channels it should not touch.
- **Why it appeared:** The 03-debug-node test phase at policy.txt:224 needed the upload helper to be reachable from vsigd_t so the debug node could be used, and the policy was widened to allow that switch.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove the switch from vsigd_t and vsigd_t__run to vsigd_t__run__upload so the long-running service can no longer become the upload helper; the debug node should not depend on this path.
- **Code change:** The debug node should handle its upload work without switching identity into vsigd_t__run__upload, or run that upload through a separately launched, short-lived helper that is started by the init process rather than by vsigd_t.
- **Also clears:** 4 other blocking changes

```diff
--- observed.policy
+++ edited.policy
@@ -259,3 +259,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -269,3 +269,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -279,3 +279,2 @@
     nonroot
-    settypeid:vsigd_t__run__upload
     spawn
@@ -284,6 +283,4 @@
     gain_priv:channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec
-    settypeid:vsigd_t__run__upload
-    spawn
-};
-derive_type vsigd_t__run upload vsigd_t__run__upload;
+    spawn
+};
 
```

#### elevated `vsigd_t__run`: gain_priv granted (root only): +channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec; may gain these privileges by switching to another type (secpolcompile demands this declaration)

- **What it allows:** The debug node's vsigd_t__run process can switch into a helper type, vsigd_t__run__upload, that gains extra powers: connecting to channels, mapping fixed memory, unrestricted raw network sockets, jail-root networking, and executable memory. These powers are granted only when the process switches, so the process itself is not otherwise given them.
- **Risk if the process is compromised:** An attacker who takes over the debug node could switch to the upload helper and use raw sockets and executable memory to send arbitrary network traffic, escape the jail, and run injected code, all in a context that is not meant to reach those powers.
- **Why it appeared:** It appeared in the 03-debug-node test phase at policy.txt line 215, where the debug path was wired to switch into the upload helper, and secpolcompile required the gain_priv list to be declared for that switch.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove the upload switch from the debug node entirely, so no path to the upload helper and no need for the extra gained powers remains.
- **Code change:** The debug node should not hand work to the upload helper. If upload is needed, run it as a separate service with its own narrow grants instead of switching from the debug node.
- **Also clears:** 5 other blocking changes

```diff
--- observed.policy
+++ edited.policy
@@ -259,3 +259,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -269,3 +269,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -279,3 +279,2 @@
     nonroot
-    settypeid:vsigd_t__run__upload
     spawn
@@ -283,7 +282,4 @@
 allow vsigd_t__run self:ability {
-    gain_priv:channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec
-    settypeid:vsigd_t__run__upload
-    spawn
-};
-derive_type vsigd_t__run upload vsigd_t__run__upload;
+    spawn
+};
 
```

#### elevated `vsigd_t__run`: settypeid granted (root and non-root): +vsigd_t__run__upload; spawn or transition to another security type

- **What it allows:** Lets the running vsigd_t__run process switch its identity to another security type, here vsigd_t__run__upload, which carries extra powers such as raw network sockets and channel connections. Root and non-root both get this switch.
- **Risk if the process is compromised:** An attacker who takes over the process could switch into the upload type and use its network and connection powers, including unrestricted raw sockets, to reach beyond the service's normal boundaries.
- **Why it appeared:** The 03-debug-node test phase needs the switch to reach the upload type, and the grant was recorded at policy.txt line 212 of that phase.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove the settypeid target vsigd_t__run__upload from vsigd_t__run so the debug-node phase no longer needs to switch into the upload type, then drop the gain_priv entries that only that switch needed.
- **Code change:** Have the debug-node path do its upload work from a short-lived helper process started for that single task, instead of switching the long-running process's identity.
- **Also clears:** 5 other blocking changes

```diff
--- observed.policy
+++ edited.policy
@@ -259,3 +259,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -269,3 +269,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -279,3 +279,2 @@
     nonroot
-    settypeid:vsigd_t__run__upload
     spawn
@@ -283,7 +282,4 @@
 allow vsigd_t__run self:ability {
-    gain_priv:channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec
-    settypeid:vsigd_t__run__upload
-    spawn
-};
-derive_type vsigd_t__run upload vsigd_t__run__upload;
+    spawn
+};
 
```

#### elevated `vsigd_t__run`: derive_type: 'upload' now transitions to vsigd_t__run__upload

- **What it allows:** The long-running upload service can switch itself into a separate, more powerful internal role called vsigd_t__run__upload, which carries extra abilities such as raw network sockets and connections to the io_sock_t socket type. This switch is only needed by the debug-node test phase.
- **Risk if the process is compromised:** An attacker who takes over the upload handler could move into the more powerful upload role and use raw network access and extra connection abilities that the service does not need for normal operation.
- **Why it appeared:** The 03-debug-node test phase needed the upload handler to switch roles, and the switch was added at policy.txt line 217 for that phase.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove the upload role switch from the long-running service and its run role, so the upload handler keeps none of the extra abilities; the debug-node phase must do its upload work without this switch.
- **Code change:** Have the debug-node test phase run its upload step in a separate short-lived process started for that test, instead of having the long-running vsigd service switch into vsigd_t__run__upload.
- **Also clears:** 4 other blocking changes

```diff
--- observed.policy
+++ edited.policy
@@ -259,3 +259,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -269,3 +269,3 @@
     public_channel
-    settypeid:vsigd_t__run,vsigd_t__run__upload
+    settypeid:vsigd_t__run
     spawn
@@ -279,3 +279,2 @@
     nonroot
-    settypeid:vsigd_t__run__upload
     spawn
@@ -284,6 +283,4 @@
     gain_priv:channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec
-    settypeid:vsigd_t__run__upload
-    spawn
-};
-derive_type vsigd_t__run upload vsigd_t__run__upload;
+    spawn
+};
 
```

#### elevated `vsigd_t__run`: can now become vsigd_t__run__upload via vsigd_t__run -> vsigd_t__run__upload, gaining channel_connect:io_sock_t, map_fixed, network/rawsocket, prot_exec

- **What it allows:** It lets the vsigd_t__run process (the part of the vsig server that keeps running after it drops root) switch itself into the vsigd_t__run__upload identity, which can open raw network sockets and connect to io_sock_t channels, map memory at fixed addresses and make memory executable.
- **Risk if the process is compromised:** An attacker who takes over the running server could switch into the upload identity and then open raw network sockets, reach the io_sock_t channel and map executable memory, which is enough to sniff or forge network traffic and run injected code.
- **Why it appeared:** The 03-debug-node test phase needs the upload path, and the policy at 03-debug-node/policy.txt:224 added a derive_type and settypeid entry for vsigd_t__run that also brought in the gain_priv abilities those switches require.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove the upload switch from the long-running vsigd_t__run identity, along with the gain_priv abilities that only that switch needed, so the process can no longer reach the upload identity by this path.
- **Code change:** Run the upload step as a separate short-lived program started for that one job, instead of letting the long-running server switch identities itself.
- **Also clears:** 3 other blocking changes

```diff
--- observed.policy
+++ edited.policy
@@ -279,3 +279,2 @@
     nonroot
-    settypeid:vsigd_t__run__upload
     spawn
@@ -283,7 +282,4 @@
 allow vsigd_t__run self:ability {
-    gain_priv:channel_connect,map_fixed,network/jailroot,network/rawsocket,prot_exec
-    settypeid:vsigd_t__run__upload
-    spawn
-};
-derive_type vsigd_t__run upload vsigd_t__run__upload;
+    spawn
+};
 
```

#### elevated `vsigd_t__run__upload`: channel_connect granted (root and non-root): +io_sock_t; connect to channels of other processes whose type is not 0 (message passing to servers)

- **What it allows:** It lets the upload process open message channels to servers owned by other processes, but only channels of the io_sock_t type. Those channels are the socket-style message paths that servers use to receive requests.
- **Risk if the process is compromised:** An attacker who takes over the upload process could send arbitrary messages to socket servers, including ones that run with more privilege than the upload process. That could be a route to escalating privilege.
- **Why it appeared:** The 03-debug-node test phase needs this connection, and the grant was added at policy.txt line 224 to the upload type that the debug node switches into, so it applies to the long-running upload process as well.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove the io_sock_t channel_connect grant from the upload type so the long-running upload process cannot connect to those channels; the debug-node phase should get that connection from a separate path, not from upload.
- **Code change:** Make the debug-node phase connect to io_sock_t channels through its own short-lived helper process, not through the upload process, so the upload process never holds the grant.

```diff
--- observed.policy
+++ edited.policy
@@ -292,3 +292,2 @@
     nonroot
-    channel_connect:io_sock_t
     map_fixed
@@ -299,3 +298,2 @@
 allow vsigd_t__run__upload self:ability {
-    channel_connect:io_sock_t
     map_fixed
```

#### elevated `vsigd_t__run__upload`: network/rawsocket granted (root and non-root); open raw IP sockets

- **What it allows:** Lets the process open raw IP sockets, which skip the normal TCP and UDP layers so it can build and read network packets directly. This grant applies whether or not the process has dropped root.
- **Risk if the process is compromised:** An attacker controlling the process could forge or spoof network packets, sniff traffic on the network interface, and probe other machines while appearing to come from this device.
- **Why it appeared:** The 03-debug-node test phase needed raw sockets, and the grant was added at 03-debug-node/policy.txt:225 with no subrange limit.
- **Suggested fix** (verified: removes this blocking change and adds no new widening): Remove the raw socket grant from the upload type so the long-running upload process no longer has it; keep raw sockets only in a separate debug tool if the debug phase truly needs them.
- **Code change:** Move any raw-socket debugging into a separate short-lived tool that runs only during the debug phase, instead of inside the upload service.

```diff
--- observed.policy
+++ edited.policy
@@ -295,3 +295,2 @@
     network/jailroot
-    network/rawsocket
     prot_exec
@@ -302,4 +301,3 @@
     network/jailroot
-    network/rawsocket
-    prot_exec
-};
+    prot_exec
+};
```

</details>

<details><summary>Other gained privileges, below the gate level (4)</summary>

| | Type | Change | Needed by phase | Source |
|---|---|---|---|---|
| routine | `vsigd_t` | spawn granted (root and non-root); spawn or exec processes | `03-debug-node` | `03-debug-node/policy.txt:200` |
| routine | `vsigd_t__run` | spawn granted (root and non-root); spawn or exec processes | `03-debug-node` | `03-debug-node/policy.txt:211` |
| routine | `vsigd_t__run__upload` | map_fixed granted (root and non-root) -- with no subrange (any virtual addresses); mmap() at fixed virtual addresses | `03-debug-node` | `03-debug-node/policy.txt:223` |
| routine | `vsigd_t__run__upload` | prot_exec granted (root and non-root) -- with no subrange (any virtual addresses); map files executable (PROT_EXEC without PROT_WRITE) | `03-debug-node` | `03-debug-node/policy.txt:222` |

</details>

<details><summary>No-effect changes (1)</summary>

- `vsigd_t__run__upload`: network/jailroot listed explicitly (root and non-root); the policy already allows it to root and nonroot by default, so nothing changes

</details>

Remove the need for these privileges, or review them and update the baseline:

```
python -m privdrift accept demo/vsig/system-baseline.policy --phases evidence/2026-11-05-vsig/v2 --types 'vsig*' --out demo/vsig/system-baseline.policy
```
