# RustyNail

Cloud firewall: Rust eBPF data plane and agent, Rust (Axum) console with a React UI and PostgreSQL. Status: M0 to M3 built (node agent, Docker labs, console backend with enrollment, rollout and commit-confirm, web UI; M3 browser tests pass); committed on branch `m0-m3`; eBPF data plane kept for now (owner, 8 December 2026); owner review of `docs/HANDOFF.md` outstanding.

Read before changing anything:

1. `docs/PLAN.md`: the approved plan and milestones.
2. `docs/DESIGN-NOTES.md`: mechanisms (unverified) and hazards the code must handle.
3. `docs/HANDOFF.md`: owner's request and decisions, Debian setup, next steps.

## Rules

- The decisions table in the plan is settled. Raise a conflict with the owner before departing from it.
- Apply firewall rules and eBPF programs only inside lab network namespaces, never to the development machine's real interfaces.
- Fail closed: an error, restart or missing component must not forward unapproved traffic.
- Commit and push only when asked. Ask before creating billable cloud resources.
- Keep the status line above and `docs/HANDOFF.md` current as milestones finish.
