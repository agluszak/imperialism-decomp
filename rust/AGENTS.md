# Imperialism Rust workspace

Follow [the repository rules](../AGENTS.md). Port observable retail behavior. Use C++ classes,
ABI layout and compiler control flow as evidence when designing semantic Rust types.

## Ownership

- `imperialism-model` owns gameplay state: components, relationships, resources, identifiers, and
  calculations on them that need no rule outside the value. Of Bevy it uses only `bevy_ecs`.
- `imperialism-simulation` owns deterministic rules, sequencing and mutation, on the model. It may
  depend on `bevy_ecs` and `bevy_app`, not on the rest of Bevy. Rules are systems, or functions
  that take queries of exactly the components they use; no type stands for every object of a kind.
  Only an operation that creates, removes or relinks entities, or that can reach the whole game,
  takes `&mut World`. Objects refer to each other by `Entity`; serialized identifiers are for
  saves, captures and tests. Game order comes from a roster or a sort key, never from a query. A
  player command is an event that `SimulationPlugin` observes. A turn phase is a system in the
  `AdvanceTurn` schedule, which stops while a `TurnContinuation` waits for an answer. Immutable
  simulation catalogs are the `GameData` resource, which saves exclude.
- `imperialism-formats` owns retail file decoding and representation quirks. Keep opaque values
  there until their gameplay meaning is known.
- `imperialism-app` owns Bevy presentation, input, media, screen routing and lifecycle. Project
  gameplay state into UI entities without duplicating it or its sequencing. Map semantic actions to
  retail resource IDs here.
- `imperialism-testkit` owns access to the C++ oracle in a separate process and compares semantic
  results.

[The ECS migration](docs/ecs-migration.md) explains how simulation state is represented.

## Fidelity

- Use direct typed simulation operations in production. Preserve stable identity, iteration order, RNG
  state and consumption, ordered effects, results and rejection behavior across supported games.
- A test starts a game with `GameSnapshot::start` and works on that world with the real systems and
  queries. `GameSnapshot` is for loading, saving and whole-game comparisons, not for running rules.
- For uncertain rules or fidelity claims, follow [port-behavior](.agents/skills/port-behavior/SKILL.md).
  Reserve `retail_differential` for comparisons with the original executable.
- Follow the [UI architecture](docs/ui-architecture.md) and [ui-recovery](.agents/skills/ui-recovery/SKILL.md).
  Generate scene hierarchies from committed evidence. Keep presentation state separate from gameplay.

Run the [Rust CI checks](../.github/workflows/rust.yml) before completing a Rust change.
