## privdrift explain: FAIL, 13 blocking changes (system-baseline.policy -> v2/ (union of 4 phases))

### Explanation and suggested fix: 1 of 1 fixes verified (written by recorded run of claude-haiku-5-5 (anthropic, 2026-12-02), verified by privdrift)

> Model-written from the structured diff fields only (no source code); every fix was applied to a copy of the observed policy and re-checked by privdrift's model, diff and gate, and secpolcompile. Only verified fixes are offered. The gate verdict above does not depend on this section.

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
