# QNX Global Hackathon: working brief — 2026-11-04

Audience: QNX 8.0 developers reviewing changes to an embedded system's security policy; judges need a reproducible, working tool and evidence of its QNX connection. Submission is in English.

The official theme is “The power to shape the world”. Stage two has four equally weighted criteria: technological implementation, design, potential impact, and innovation & AI creativity. The official rules explicitly allow a host-based tool that builds, tests, analyzes, or otherwise supports QNX 8.0 software. A public open-source repository, build and run instructions, and a public YouTube demo under three minutes are required. Deadline: 2026-12-15 14:00 Eastern, 2026-12-16 03:00 Taiwan; last scheduled 10:07 round is December 15.

## Candidate: policy-change review, not automatic policy generation

QNX's own `secpolgenerate` already observes a system and generates or updates rules; reimplementing that or making a generic AI chatbot is the baseline to avoid. Candidate: a host-side review tool that compares observed privileges and policy revisions across two runs, groups changes by process type, and presents source lines and unobserved or broadened permissions for a human to inspect. The possible advantage is review across versions and test scenarios, where one generated policy alone may obscure why a privilege appeared. This is a hypothesis, not demonstrated novelty or a safety guarantee.

Before implementation, obtain actual QNX 8.0 outputs and syntax, check existing public tools and build a small ground-truth fixture. Test handling of additions, removals, ranges, comments and unsupported syntax; never silently treat an unsupported rule as safe. A real QNX run must confirm compatibility. No automatic deployment or claims that unobserved privileges are unnecessary.

## Sources and access

- Rules: https://qnx.devpost.com/rules (snapshot `rules/devpost-2026-11-04.html`, fetched 2026-11-04).
- QNX's security policy process and distinction between generated and deployed policy: https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/security_policies.html
- `secpolgenerate` behavior and outputs: https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolgenerate.html
- Secure monitoring: https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/using_secpolgenerate_secure_system.html

Registration is complete on Devpost. On 2026-11-04, My projects had no submissions and project creation reported reCAPTCHA service unavailable; submission fields and any further verification remain uninspected. The myQNX account creation page is prepared for the owner; SDP access and real-device or QEMU validation are pending. Recheck both on 2026-11-05. Until actual outputs are available, work on the host-side idea is exploratory.
