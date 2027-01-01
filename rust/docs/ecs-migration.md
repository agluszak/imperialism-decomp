# Migrating the simulation to Bevy ECS

The simulation inherited its shape from the retail game: one `GameState` value, with
the rules implemented on it in dozens of `impl GameState` modules. Every rule could read
and write everything, and the app could only observe that "the game" had changed. This
plan moves that state into a Bevy `World`: things with identity become entities, global
facts become resources, and rules declare what they use.

Retail behavior does not change. Save files, iteration order, random draws and every
result that the C++ parity tests compare stay the same after each stage.

## Target

| State | Representation |
| --- | --- |
| Military units, civilians, ships, admirals, task forces, missions | entities |
| Nations, cities, provinces, towns | entities |
| Turn, random streams, catalog, market, diplomacy, technology, news, pending turn decision | resources |
| Terrain tiles, sea zones and other dense grids | arrays inside a resource |

- A tactical battle stays one value inside the pending decision. It works on copies of
  the units that fight, reads nothing else, and writes the result back to their entities
  when it ends. Spawning the copies would put two entities in the world for one unit.
- Components hold facts about one entity. States that exclude each other, such as a
  unit's order, stay one enum. Relationships between entities use Bevy relationships
  where both directions are needed.
- Rules are systems, or functions that take queries of exactly the components they use.
  No type stands for "all ships" or "all units", and no rule copies a whole object to
  read one fact about it.
- Entities refer to each other by `Entity`. A roster of entities records retail order.
  It is not a way to look objects up.
- A player command is an event. `SimulationPlugin` observes it, validates it and applies
  it in one system. The UI submits the intent and does not know which state a rule writes.
- Screens redraw when the components and resources they show change, using Bevy's own
  filters and conditions.
- The simulation runs without the app. Headless tests, the parity tests and the app run
  the same systems and schedules.

## Rules for every stage

- A stage removes the previous owner of the state it moves. There are no synchronized
  copies, shadow entities or adapters between two models.
- Query order is never gameplay order. Anything ordered in retail has an explicit order:
  a roster of entities, a dense array or a sort key.
- `Entity` values never leave the world. The stable game identifiers appear only in
  saves, captures and tests. Loading spawns everything first and resolves references second.
- A rule validates before it writes. Work that has to happen together is one function
  or one exclusive system, not a chain of observers.
- Tests start a world and run the real systems in it. Nothing copies the game to run a rule.
- The simulation runs single threaded, in a declared order.
- A stage is done when the workspace checks, the C++ parity suite, the retail asset
  tests and the recorded campaigns all agree with the stage before it.

## Stages

Each stage is one pull request on top of the previous one.

1. **One world.** `GameState` becomes a resource of the app's world. `GameSession`,
   `GameActions`, `PlayerActions` and `Change` go away, so rules have ordinary results
   again and Bevy tracks mutation.
2. **Resources and explicit dependencies.** `GameState` is split into one resource per
   subsystem, and its methods become functions that name the state they read and write.
   A record form remains for decoding saves and comparing results.
3. **Navy.** Ships, admirals and task forces become entities, with fleet membership and
   admiral postings as relationships.
4. **Army.** Military units, missions and provinces become entities.
5. **Civilians.** Civilian units and their assignments become entities.
6. **Nations.** Nations, cities and towns become entities with separate components for
   treasury, production, workforce and stockpile. Player commands on the management
   screens become events, and every screen names the components and resources it shows.
7. **Turn schedule.** Turn processing becomes the `AdvanceTurn` schedule, with one system
   for each phase. The saved phase says which one is due, and a pending decision suspends
   the schedule.
8. **Crates.** The model and the simulation become separate crates. `imperialism-formats`
   needs only the model, and a headless run needs only the simulation.

The order differs from a strictly subsystem-first migration in one way. The mutation
wrapper and `GameState` go first, because every later stage would otherwise have to
carry a bridge between them and the entities it introduces.
