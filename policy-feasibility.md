# Policy comparison: feasibility notes (2026-11-04)

QNX OS 8.0 documents `type`, `allow`, `allow_attach` and `allow_link` rules. Policies can also contain sets, attributes, wildcards, defaults and other constructs, so comparing text lines is not a sound way to claim an effective-permission change. A useful tool must either expand those semantics correctly or explicitly mark unsupported constructs as unknown. A textual diff can be offered as an aid, but cannot prove that privileges are unchanged.

- Official language and examples: https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html
- Official policy guidance: https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/using_security_policies.html
- Official `secpol` utility: https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html

`secpolgenerate` already derives policy from observed system behavior and `secpol` can filter policies. Before proposing a distinct tool, test what their actual output and comparison capabilities cover in a real SDP installation. A candidate differentiator is a review workflow for two versions with source locations and a reproducible, compiler-checked test fixture; its value remains unproven. Do not represent static comparisons as security certification. Real QNX execution, examples from generated policies, and a decision on feasibility are blocked until the free SDP can be obtained.
