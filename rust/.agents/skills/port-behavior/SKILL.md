---
name: port-behavior
description: Port a retail gameplay operation into the Rust simulation and compare it with the C++ oracle.
---

# Port gameplay behavior

1. Identify the recovered C++ operation, its inputs and observable results. Implement a typed
   operation in `imperialism-simulation` and connect it to its production caller.
2. Add a native case and a matching `native!` test in the domain module under
   `crates/imperialism-testkit/tests/native/`. Extend `NativeTransition` only for missing evidence.
3. Compare the full relevant state, result, ordered effects, rejection behavior and RNG consumption.
   Label agreement with reconstructed C++ on a retail-derived fixture `retail_fixture_oracle`.

Run from `rust/`. Build the native executable if missing or if its C++ inputs changed. Substitute the
exact domain and case name for the example below.

```sh
(cd ../decomp && just runtime-test-build)
cargo test --locked -p imperialism-testkit --test native -- --ignored --exact \
  turn_tail::elimination_phase_with_landed_great_powers
```

Confirm the selected test ran. The default workspace suite skips live comparisons.
