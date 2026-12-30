# Imperialism (1997)

- [decomp/](decomp/AGENTS.md) reconstructs the Windows retail executable.
- [rust/](rust/AGENTS.md) is an independent Rust implementation.

Retail `Imperialism.exe`, its observable behavior and its data, file and network formats are ground
truth. Follow the nearest scoped `AGENTS.md` and run commands from that subproject.

## Rules

- Implement the smallest clear solution that reproduces retail behavior. Connect it to the
  production caller and keep one authoritative representation of each fact.
- Prefer changing an existing path. Add abstractions or infrastructure only for a concrete need.
- Repository-owned APIs and formats have no compatibility contract. Update producers, consumers,
  fixtures and tests together without compatibility shims. Remove superseded code and tooling.
- Validate changes in proportion to their impact. Do not weaken checks or rewrite baselines to
  make them pass.
- Preserve unrelated work, keep diffs scoped and publish only when requested.

## Project knowledge

Keep durable invariants in the nearest `AGENTS.md`, repeatable procedures in skills, recovered
evidence in focused docs or Ghidra, and history in Git. Keep worklogs, plans and review-specific
rules out of agent guidance.
