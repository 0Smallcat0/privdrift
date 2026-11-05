# Policy comparison: feasibility notes (2026-11-05)

A sound comparison has to expand the policy language, not compare lines. QNX OS 8.0 policies use `type`, `allow`, `allow_attach`, `allow_link`, attributes, ranges, `nonroot` blocks, `derive_type`, `gain_priv`, defaults and `mount_point` (https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html). privdrift's parser handles every statement in the boot policy of a QNX 8.0 open image. Statements it does not model are compared as text and reported as UNANALYZED, which always blocks.

Verified on QNX 8.0 in QEMU (2026-11-05, evidence in `evidence/`):

- `secpolgenerate -C clear used` between phases gives a separate snapshot per phase, so each change can be tied to the test that needed it.
- On an enforcing image (`mkqnximage --secpol=develop`), `/dev/secpolgenerate/policy` holds only the rules the loaded policy lacks, and `/dev/secpolgenerate/errors` logs each refusal by process, type and ability.
- A `nonroot` block also grants root (procnto allowed it), but secpolgenerate on top of such a policy still lists those root uses as missing rules. Generated baselines repeat them in the root block.
- `secpolcompile` requires a type that may `settypeid` into a more privileged type to declare the difference in `gain_priv`. A per-application subset of a policy can therefore fail to compile. Diffs run on the whole policy, and accepted baselines are compiled before they are written.
- `secpol` (https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html) dumps, filters and validates a single compiled policy. It has no compare option.

Not claimed: that unexercised privileges are unnecessary, or that a static comparison certifies security.
