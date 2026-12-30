# Imperialism C++ reconstruction

Follow [the repository rules](../AGENTS.md). Reconstruct the Windows program as plausible
Visual C++ 5.0 source.

## Evidence and fidelity

- Windows code, resources and observed behavior take precedence over decompiler output, recovered
  names and comparison scores. Mac CodeWarrior evidence can establish period names and UI facts.
  Verify Windows layout, addresses, virtual slots and calling conventions independently.
- Preserve demonstrated retail quirks, bugs and undefined behavior. Investigate differences in
  control flow, state, RNG, serialization and resource indexing.
- Use reccmp to diagnose mismatches. Never force a match with inline assembly, compiler pragmas,
  dummy locals, manual inlining, raw vtable calls or instruction-order tricks.
- Resolve ILT thunks to their targets. Keep MFC, CRT and other library code separate from game
  source. Record compiler emissions in `config/compiler_emissions.csv`.

## Source model

- Use VC5-compatible syntax and source-level types. Verify the receiver, field widths and padding,
  inheritance, virtual dispatch, and construction and destruction order against the retail ABI.
- Give each function and global one owner. Put methods on their owning classes and include their
  headers. An offset or coincident storage alone cannot establish a name, field, union or base class.
- Place `// FUNCTION: IMPERIALISM 0x...` immediately before the recovered declaration.
- Treat `include/game/` and `src/game/` as handwritten unless a generated-file banner says otherwise.
  Change generated code through its inputs.

## Tools and checks

Keep reviewed binary analysis in [Ghidra](docs/ghidra-db.md) and the reconstructed model in source
declarations and the source index. Use reccmp and Ghidriff for pairing and diffs.

Find commands with `just --list`. Build and compare affected code, run focused checks and run
`just precommit` for substantial changes. Fix failures at their source instead of adding waivers.
